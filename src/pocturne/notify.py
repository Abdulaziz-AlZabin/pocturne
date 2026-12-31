"""Alert delivery. A message leaves the outbox only after the service confirms it."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
from urllib.parse import quote_plus

import httpx

from .config import Config
from .fix import crowd_of, short, urgency
from .models import Finding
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


def bug_message(repos: list[Finding], why: str = "") -> dict:
    """One message for every repo that names the same CVE. `why` is set when it is an update."""
    repos = sorted(repos, key=lambda f: (-f.heat, f.bait, -f.repo.stars, f.repo.id))
    if len(repos) == 1 and not why:
        return message(repos[0])
    top, accounts = repos[0], len({f.repo.owner for f in repos})
    flagged = sum(f.bait >= 30 for f in repos)
    unseen = sum(f.verdict == "NOT INSPECTED" for f in repos)
    lines = [plain(top.intel.title or top.intel.description[:200])] if top.intel and (top.intel.title or top.intel.description) else []
    lines += [
        f"Heat {top.heat}/100: " + (", ".join(s.title for s in top.heat_reasons) or "nothing notable"),
        f"{len(repos)} repos from {accounts} account{'s' * (accounts != 1)} in the last 3 days",
        f"Bait check: {flagged} flagged, {unseen} not inspected yet, {len(repos) - flagged - unseen} with no red flags",
        *patch_line(top),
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
