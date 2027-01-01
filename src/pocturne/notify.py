"""Alert delivery. A message leaves the outbox only after the service confirms it."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
from datetime import timedelta
from urllib.parse import quote_plus

import httpx

from .config import Config
from .fix import crowd_of, short, urgency
from .models import Finding, parse_ts, utcnow
from .store import Store


def defang(url: str) -> str:
    return url.replace("https://", "hxxps://").replace("github.com", "github[.]com")


def plain(text: str) -> str:
    """Repo text is written by strangers: stop it pinging people or making links in our chat."""
    return re.sub(r"https?://", lambda m: m[0].replace("tt", "xx"), text).replace("@", "@\u2060")


def wants(f: Finding, cfg: Config) -> bool:
    if f.verdict == "LIKELY BAIT" and not cfg.include_bait:
        return False
    return f.heat >= cfg.min_heat or (cfg.always_kev and f.kev)


EARLY_DAYS = 7  # how long a bug counts as brand new
SPRAY = 5  # an account naming this many CVEs in 3 days publishes everything, so it says nothing about one bug


def has_record(repos: list[Finding]) -> bool:
    return any(f.intel and f.intel.state == "PUBLISHED" for f in repos)


def early_reason(repos: list[Finding], sprayers: set[str], cfg: Config, now=None) -> str:
    """Why a brand-new bug deserves an alert before its heat does, or "" if it does not.

    `repos` all name the same CVE and were seen in the last 3 days. EPSS and KEV know nothing about
    a bug on its first day, so heat stays low. Several people working on it is the earliest sign.
    """
    now = now or utcnow()
    accounts = len({f.repo.owner for f in repos if f.verdict != "LIKELY BAIT"} - sprayers)
    if not cfg.early_accounts or accounts < cfg.early_accounts:
        return ""
    who = f"{accounts} separate account{'s' * (accounts != 1)}"
    if has_record(repos):
        dates = [parse_ts(f.intel.published) for f in repos if f.intel and f.intel.state == "PUBLISHED"]
        if not all(dates) or now - min(dates) > timedelta(days=EARLY_DAYS):
            return ""
        hours = max(0, int((now - min(dates)).total_seconds() // 3600))
        age = "less than an hour" if not hours else f"{hours} hour{'s' * (hours != 1)}" if hours < 48 else f"{hours // 24} days"
        return f"{who} on a bug published {age} ago"
    # "No record" has to be a real answer, not a failed question, and a typo in an old ID is not a new bug.
    missing = any(f.intel and f.intel.state == "NOT_FOUND" for f in repos)
    return f"{who} on a bug with no public record yet" if missing and int(repos[0].cve[4:8]) >= now.year - 1 else ""


def patch_line(f: Finding) -> list[str]:
    if not f.intel or f.intel.state != "PUBLISHED":
        return []
    when, why = urgency(f.intel, crowd_of(f))
    return [plain(f"Patch {when}: {why}" if when != "unknown" else "Patch priority unknown: no severity score yet"),
            plain(f"Fix: {short(f.intel)}")]


def message(f: Finding) -> dict:
    tag = {"LIKELY BAIT": "[LIKELY BAIT] ", "SUSPICIOUS": "[SUSPICIOUS] "}.get(f.verdict, "")
    lines = [plain(f.intel.title or f.intel.description[:200])] if f.intel and (f.intel.title or f.intel.description) else []
    lines += [
        f"Heat {f.heat}/100: " + (", ".join(s.title for s in f.heat_reasons) or "nothing notable"),
        f"Bait {f.bait}/100, {f.verdict.lower()}" + (": " + ", ".join(s.title for s in f.signals) if f.signals else ""),
        *patch_line(f),
        f"Repo: {defang(f.repo.url)}",
        "Treat the code as hostile. Open it only in an isolated VM.",
    ]
    return {"title": f"{tag}{f.cve or plain(f.repo.name)}", "lines": lines}


CROWD_STEPS = (3, 5, 10, 25, 50, 100)


def crowd_step(accounts: int) -> int:
    """The last milestone reached. A bug is only news again when it passes the next one."""
    return max((s for s in CROWD_STEPS if s <= accounts), default=0)


def bug_message(repos: list[Finding], why: str = "", early: str = "") -> dict:
    """One message for every repo that names the same CVE. `why` is set when it is an update."""
    repos = sorted(repos, key=lambda f: (-f.heat, f.bait, -f.repo.stars, f.repo.id))
    if len(repos) == 1 and not why and not early:
        return message(repos[0])
    top, accounts = repos[0], len({f.repo.owner for f in repos})
    flagged = sum(f.bait >= 30 for f in repos)
    unseen = sum(f.verdict == "NOT INSPECTED" for f in repos)
    lines = [plain(top.intel.title or top.intel.description[:200])] if top.intel and (top.intel.title or top.intel.description) else []
    lines += [f"Early warning: {early}"] if early else []
    lines += [
        f"Heat {top.heat}/100: " + (", ".join(s.title for s in top.heat_reasons) or "nothing notable"),
        f"{len(repos)} repos from {accounts} account{'s' * (accounts != 1)} in the last 3 days",
        f"Bait check: {flagged} flagged, {unseen} not inspected yet, {len(repos) - flagged - unseen} with no red flags",
        *(patch_line(top) or ["No fix is listed yet. Watch for the vendor's own notice."] * bool(early)),
    ]
    lines += [f"Repo: {defang(f.repo.url)} ({f.verdict.lower()})" for f in repos[:3]]
    if len(repos) > 3:
        lines.append(f"and {len(repos) - 3} more: pocturne cve {top.cve}")
    lines.append("Treat the code as hostile. Open it only in an isolated VM.")
    return {"title": f"{top.cve}: {why}" if why else top.cve, "lines": lines}


def release_message(tool: str, tag: str, url: str) -> dict:
    return {"title": f"New release: {tool} {tag}", "lines": [url]}


def build(channel: str, opts: dict, msg: dict) -> tuple[str, dict]:
    """The (url, request arguments) for one channel."""
    text = "\n".join([msg["title"], *msg["lines"]])
    if channel == "slack":
        safe = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return opts["webhook"], {"json": {"text": safe}}
    if channel == "discord":
        return opts["webhook"], {"json": {"content": text[:1900], "allowed_mentions": {"parse": []}}}
    if channel == "telegram":
        return (f"https://api.telegram.org/bot{opts['token']}/sendMessage",
                {"json": {"chat_id": opts["chat_id"], "text": text[:4000], "disable_web_page_preview": True}})
    if channel == "dingtalk":
        url = opts["webhook"]
        if opts.get("secret"):
            stamp = str(round(time.time() * 1000))
            mac = hmac.new(opts["secret"].encode(), f"{stamp}\n{opts['secret']}".encode(), hashlib.sha256).digest()
            url += f"&timestamp={stamp}&sign={quote_plus(base64.b64encode(mac))}"
        return url, {"json": {"msgtype": "text", "text": {"content": text}}}
    if channel == "feishu":
        return opts["webhook"], {"json": {"msg_type": "text", "content": {"text": text}}}
    if channel == "ntfy":
        return opts["url"], {"content": "\n".join(msg["lines"]).encode(), "headers": {"Title": msg["title"]}}
    return opts["url"], {"json": {"title": msg["title"], "text": "\n".join(msg["lines"])}}


def refusal(channel: str, r: httpx.Response) -> str | None:
    """Why the service did not accept the message, or None if it did."""
    if r.status_code >= 300:
        return f"HTTP {r.status_code}"
    if channel in ("dingtalk", "feishu"):  # these say "200 OK" even when they refuse
        try:
            body = r.json()
        except ValueError:
            return "answer was not JSON"
        code = body.get("errcode", body.get("code", body.get("StatusCode", 0)))
        return f"refused with code {code}" if code else None
    return None


async def flush(store: Store, cfg: Config, client: httpx.AsyncClient | None = None) -> tuple[int, int]:
    """Try everything that is due. Returns (sent, failed)."""
    due = [r for r in store.due() if r["channel"] in cfg.channels]
    if not due:
        return 0, 0
    import json

    own = client is None
    client = client or httpx.AsyncClient(timeout=15)
    sent = failed = 0
    try:
        for row in due:
            url, kwargs = build(row["channel"], cfg.channels[row["channel"]], json.loads(row["message"]))
            try:
                error = refusal(row["channel"], await client.post(url, **kwargs))
            except httpx.HTTPError as e:
                error = type(e).__name__  # never the full error: webhook URLs contain secrets
            if error:
                failed += 1
                store.failed(row["id"], row["attempts"], error)
            else:
                sent += 1
                store.sent(row["id"])
    finally:
        if own:
            await client.aclose()
    return sent, failed
