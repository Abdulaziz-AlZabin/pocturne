"""Alert delivery. A message leaves the outbox only after the service confirms it."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import ssl
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote_plus, urlsplit

import httpx

from .config import Config
from .fix import crowd_of, short, urgency
from .models import Finding, clean, parse_ts, utcnow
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


def facts(repos: list[Finding], kind: str = "alert") -> dict:
    """The same alert as plain fields, for tools that sort, search and automate.

    `repos` all name the same CVE, hottest first. Links stay real here, so they can be matched
    against proxy logs. Never open them outside an isolated VM.
    """
    top, i = repos[0], repos[0].intel
    when, why = urgency(i, crowd_of(top)) if i and i.state == "PUBLISHED" else ("unknown", "no public record")
    return {
        "kind": kind, "cve": top.cve, "summary": plain(i.title) if i else "", "vendor": i.vendor if i else "",
        "product": i.product if i else "", "heat": top.heat, "heat_reasons": [s.title for s in top.heat_reasons],
        "exploited": i.kev if i else None, "ransomware": bool(i and i.kev_ransomware),
        "epss": i.epss if i else None, "cvss": i.cvss if i else None, "severity": i.severity if i else "",
        "published": i.published if i else "", "yours": next((s.evidence for s in top.heat_reasons if s.code == "STACK"), ""),
        "patch": when, "patch_why": why, "fix": plain(short(i)),
        "accounts": len({f.repo.owner for f in repos}), "repo_count": len(repos),
        "repos": [{"name": f.repo.full_name, "url": f.repo.url, "stars": f.repo.stars, "verdict": f.verdict.lower(),
                   "bait": f.bait, "bait_reasons": [s.title for s in f.signals]} for f in repos[:10]],
    }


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
    return {"title": f"{tag}{f.cve or plain(f.repo.name)}", "lines": lines, "facts": facts([f])}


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
    kind = "early warning" if early else "update" if why else "alert"
    return {"title": f"{top.cve}: {why}" if why else top.cve, "lines": lines, "facts": facts(repos, kind)}


def release_message(tool: str, tag: str, url: str) -> dict:
    return {"title": f"New release: {tool} {tag}", "lines": [url],
            "facts": {"kind": "release", "tool": tool, "version": tag, "url": url}}


def test_message() -> dict:
    """A harmless example with every field filled in, so the other tool can learn the shape."""
    from .sample import specimen
    made_up = {"summary": "Made-up bug in Example Server", "vendor": "Example", "product": "Example Server", "heat": 90,
               "heat_reasons": ["Known to be exploited", "CVSS 9.8 CRITICAL"], "exploited": True, "epss": 0.42, "cvss": 9.8,
               "severity": "CRITICAL", "published": utcnow().isoformat(timespec="seconds"), "yours": "example server",
               "patch": "now", "patch_why": "attackers already use it", "fix": "1.2.3"}
    return {"title": "Pocturne test alert", "facts": facts([specimen()], "test") | made_up,
            "lines": ["If you can read this, the connection works.", "The values are made up. Nothing needs patching."]}


def record(msg: dict) -> dict:
    """What structured channels receive."""
    when = datetime.fromtimestamp(msg.get("time") or time.time(), timezone.utc).isoformat(timespec="seconds")
    return {"time": when, "title": msg["title"], "text": "\n".join(msg["lines"]), **msg.get("facts", {"kind": "alert"})}


class BadTemplate(ValueError):
    pass


def shape(template, fields: dict):
    """Fill {field} names into a body written for another tool's API. A lone "{heat}" stays a number."""
    if isinstance(template, dict):
        return {k: shape(v, fields) for k, v in template.items()}
    if isinstance(template, list):
        return [shape(v, fields) for v in template]
    if not isinstance(template, str):
        return template
    names = re.findall(r"\{(\w+)\}", template)
    unknown = [n for n in names if n not in fields and n not in test_message()["facts"]]
    if unknown:
        raise BadTemplate(f"body uses {{{unknown[0]}}}, which is not a field")
    if len(names) == 1 and template == f"{{{names[0]}}}":
        return fields.get(names[0], "")
    say = lambda v: "" if v is None else ", ".join(map(str, v)) if isinstance(v, list) else str(v)  # noqa: E731
    return re.sub(r"\{(\w+)\}", lambda m: say(fields.get(m[1])), template)


def base(channel: str) -> str:
    """"webhook-jira" is a webhook: a name after the dash allows several of one kind."""
    return channel.split("-")[0]


def collector(url: str) -> str:
    """The Splunk HTTP Event Collector address, from a host or a full address."""
    return url if urlsplit(url).path.strip("/") else url.rstrip("/") + "/services/collector/event"


def build(channel: str, opts: dict, msg: dict) -> tuple[str, dict]:
    """The (url, request arguments) for one channel."""
    channel = base(channel)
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
    if channel == "splunk":
        # No text, it repeats the fields. No empty fields, so a search for yours=* finds only what is yours.
        fields = {k: v for k, v in record(msg).items() if k not in ("time", "text") and v not in (None, "", [])}
        event = {"time": msg.get("time") or time.time(), "source": "pocturne", "sourcetype": "pocturne:alert", "event": fields}
        event |= {"index": opts["index"]} if opts.get("index") else {}
        # The channel header only matters for tokens with indexer acknowledgment, which refuse events without it.
        return collector(opts["url"]), {"json": event, "headers": {
            "Authorization": f"Splunk {opts['token']}", "X-Splunk-Request-Channel": str(uuid.uuid4())}}
    body = shape(opts["body"], record(msg)) if opts.get("body") else record(msg)
    return opts["url"], {"json": body, "headers": opts.get("headers", {})}


def refusal(channel: str, r: httpx.Response) -> str | None:
    """Why the service did not accept the message, or None if it did."""
    channel = base(channel)
    if channel == "splunk":  # it explains itself in the body: {"text": "Invalid token", "code": 4}
        try:
            body = r.json()
            code, text = body["code"], clean(str(body["text"]), 80)
        except (ValueError, KeyError, TypeError):
            return f"HTTP {r.status_code}, and the answer is not from a Splunk event collector"
        # 24 and 25 mean "accepted, but nearly full". Sending again would only add copies.
        return None if r.status_code == 200 and code in (0, 24, 25) else f"{text} (code {code})"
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


def trust(opts: dict) -> ssl.SSLContext | bool:
    """How to check the other side's certificate. `ca` adds a company's own authority."""
    if opts.get("ca"):
        return ssl.create_default_context(cafile=opts["ca"])
    return opts.get("verify", True)


async def send(channel: str, opts: dict, msg: dict, client: httpx.AsyncClient | None = None) -> str | None:
    """Deliver one message. Returns why it failed, or None once the service has confirmed it."""
    try:
        if base(channel) == "file":
            with open(opts["path"], "a", encoding="utf-8", newline="\n") as out:
                out.write(json.dumps(record(msg), ensure_ascii=False) + "\n")
            return None
        url, kwargs = build(channel, opts, msg)
        if client:
            return refusal(channel, await client.post(url, **kwargs))
        async with httpx.AsyncClient(timeout=15, verify=trust(opts)) as own:
            return refusal(channel, await own.post(url, **kwargs))
    except BadTemplate as e:
        return str(e)
    except (httpx.HTTPError, httpx.InvalidURL, OSError, ValueError) as e:
        if "CERTIFICATE_VERIFY_FAILED" in str(e):
            return "its certificate is not trusted, see ca in the settings"
        return type(e).__name__  # never the full error: webhook URLs contain secrets


async def flush(store: Store, cfg: Config, client: httpx.AsyncClient | None = None) -> tuple[int, int]:
    """Try everything that is due. Returns (sent, failed)."""
    sent = failed = 0
    unreachable = set()  # one timeout per round is enough, the other alerts for that tool just wait
    for row in store.due():
        if row["channel"] not in cfg.channels or row["channel"] in unreachable:
            continue
        error = await send(row["channel"], cfg.channels[row["channel"]], json.loads(row["message"]), client)
        if error:
            failed += 1
            store.failed(row["id"], row["attempts"], error)
            if error.startswith("Connect") or error.endswith("Timeout"):
                unreachable.add(row["channel"])
        else:
            sent += 1
            store.sent(row["id"])
    return sent, failed
