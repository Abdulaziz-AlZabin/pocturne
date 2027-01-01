"""The sweep: find, enrich, rank, look inside, remember, alert."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
from collections import Counter
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from . import notify
from .bait import classify, score_bait
from .config import Config
from .github import GitHub
from .heat import score_heat
from .http import Http, RateLimited, SourceError
from .intel import IntelSource
from .models import Finding, Intel, Repo, find_cves, parse_ts, percent, utcnow
from .store import Store

SEARCH = "CVE in:name,description"
Log = Callable[[str, str], None]  # (level, text); level is info, good, warn or bad


@dataclass
class Sweep:
    since: datetime
    searched: int = 0
    findings: list[Finding] = field(default_factory=list)
    complete: bool = True
    problems: list[str] = field(default_factory=list)


class Engine:
    def __init__(self, cfg: Config, store: Store, http: Http | None = None):
        self.cfg, self.store = cfg, store
        self.http = http or Http(cfg.token)
        self.github = GitHub(self.http)
        self.intel = IntelSource(self.http, store)
        # how log lines name a repo; the screens replace this when names are masked
        self.label: Callable[[Finding], str] = lambda f: f.repo.full_name

    async def close(self) -> None:
        await self.http.close()

    async def sweep(self, on_finding: Callable[[Finding], None] = lambda f: None, log: Log = lambda a, b: None,
                    since: datetime | None = None, inspect: int | None = None, skip_known: bool = True) -> Sweep:
        started = utcnow()
        explicit = since is not None
        mark = parse_ts(self.store.meta("watermark"))
        floor = started - timedelta(hours=self.cfg.lookback_hours)
        since = since or (mark - timedelta(minutes=self.cfg.overlap_minutes) if mark else floor)
        result = Sweep(since)

        log("info", f"sweeping GitHub since {since:%d %b %H:%M} UTC")
        found = await self._discover(result, log)
        result.searched = len(found)
        fresh = [f for f in found if f.repo.owner.lower() not in {o.lower() for o in self.cfg.ignore_owners}]
        spray = Counter(f.repo.owner for f in fresh if f.cve)
        known = {f.repo.id: f for f in self.store.findings(limit=100_000)}
        if skip_known:
            for f in fresh:
                old = known.get(f.repo.id)
                if old and old.inspected and old.repo.pushed_at != f.repo.pushed_at:
                    # Changed since we looked. A repo can start clean and turn nasty: look again.
                    old.repo, old.inspected = f.repo, False
                    self.store.save(old)
            fresh = [f for f in fresh if f.repo.id not in known]
        log("info", f"{len(found)} repos matched, {len(fresh)} new")

        warmed = await self._enrich(fresh, stored=skip_known)
        for f in fresh:
            f.kind = classify(f)
            f.first_seen = started.isoformat(timespec="seconds")
            score_bait(f, None, spray[f.repo.owner])
            old = known.get(f.repo.id)
            if old and old.inspected and old.repo.pushed_at == f.repo.pushed_at:
                f.kind, f.signals, f.bait, f.unchecked = old.kind, old.signals, old.bait, old.unchecked
                f.inspected, f.first_seen = True, old.first_seen
            self.store.save(f)
            on_finding(f)

        # Look inside the hottest first. What does not fit this time is picked up next sweep.
        budget = self.cfg.inspect_per_sweep if inspect is None else inspect
        ids = {f.repo.id for f in fresh}
        backlog = [f for f in self.store.findings(uninspected=True) if f.repo.id not in ids] if skip_known else []
        queue = sorted([f for f in fresh if not f.inspected] + backlog, key=lambda f: -f.heat)
        looked = 0
        if queue and budget:
            await self.github.learn_quota()
        for i in range(0, min(budget, len(queue)), 4):
            group = queue[i : min(i + 4, budget)]
            if not self.github.can_inspect(len(group)):
                log("warn", f"GitHub quota is used up, inspections resume in {self.github.refill_minutes} min")
                result.problems.append("inspection stopped: GitHub quota")
                break
            done = await asyncio.gather(*(self._look_inside(f, spray[f.repo.owner], log) for f in group))
            for f in group:
                if f.inspected:
                    looked += 1
                    on_finding(f)
            if not all(done):
                log("warn", "GitHub quota ran out, inspections continue next sweep")
                result.problems.append("inspection stopped: GitHub quota")
                break
        if looked:
            log("info", f"looked inside {looked} repos, {max(0, len(queue) - looked)} still waiting")

        for f in warmed:  # already known, but the crowd around the CVE has grown
            self.store.save(f)
            on_finding(f)
        self._alert(fresh + warmed)
        await self._releases(log)
        await self._deliver(log)

        if not explicit and result.complete:
            self.store.set_meta("watermark", started.isoformat())
        result.findings = sorted(fresh, key=lambda f: (-f.heat, -f.bait))
        return result

    async def _discover(self, result: Sweep, log: Log) -> list[Finding]:
        found: dict[int, Finding] = {}
        searches = [("cve", SEARCH)]
        searches += [(f"keyword:{k}", f'"{k}" in:name,description' if " " in k else f"{k} in:name,description")
                     for k in self.cfg.keywords]
        if self.cfg.users:
            searches.append(("user", " ".join(f"user:{u}" for u in self.cfg.users) + " fork:false"))
        for via, query in searches:
            try:
                repos, complete = await self.github.search(query, result.since)
            except SourceError as e:
                result.complete = False
                result.problems.append(str(e))
                log("bad", str(e))
                if via == "cve":
                    raise
                continue
            if not complete:
                # Keep the old watermark, so the next sweep covers this window again.
                result.complete = False
                result.problems.append(f"GitHub returned partial results for {via}")
                log("warn", f"GitHub returned partial results for {via}")
            for repo in repos:
                cves = find_cves(repo.name, repo.description)
                if repo.id in found or (via == "cve" and not cves):
                    continue
                label = f"user:{repo.owner}" if via == "user" else via
                found[repo.id] = Finding(repo, cves[0] if cves else "", cves[1:], via=label)
        return list(found.values())

    async def _enrich(self, findings: list[Finding], stored: bool = False) -> list[Finding]:
        """Add intel and heat. Returns stored findings whose heat changed because of the new ones."""
        intel = await self.intel.lookup([c for f in findings for c in [f.cve, *f.other_cves][:6] if c])
        for f in findings:
            options = [c for c in [f.cve, *f.other_cves] if c in intel]
            if options:  # a repo naming several CVEs is filed under the hottest one
                best = max(options, key=lambda c: self._trial_heat(f, c, intel[c]))
                f.other_cves = [c for c in [f.cve, *f.other_cves] if c != best]
                f.cve, f.intel = best, intel[best]
        cves = {f.cve for f in findings if f.cve}
        cutoff = (utcnow() - timedelta(days=3)).isoformat(timespec="seconds")
        old = self.store.recent(cves, cutoff) if stored else []
        owners: dict[str, set[str]] = {}
        for f in findings + old:
            owners.setdefault(f.cve, set()).add(f.repo.owner)
        warmed = []
        for f in old:  # seen before the CVE had a public record: now it has one
            if f.cve in intel and intel[f.cve].state == "PUBLISHED" and (not f.intel or f.intel.state != "PUBLISHED"):
                f.intel = intel[f.cve]
        for f in findings + old:
            before = f.heat
            score_heat(f, self.cfg.products, len(owners[f.cve]) if f.cve else 1)
            if f in old and f.heat != before:
                warmed.append(f)
        return warmed

    def _trial_heat(self, f: Finding, cve: str, intel: Intel) -> int:
        trial = Finding(f.repo, cve, intel=intel, via=f.via)
        score_heat(trial, self.cfg.products)
        return trial.heat

    async def _look_inside(self, f: Finding, spray: int, log: Log) -> bool:
        try:
            # Without a token, spend the second API call only where the answer matters.
            ask_age = self.github.generous or f.heat >= 45 or f.bait > 0
            seen = await self.github.inspect(f.repo, ask_age)
        except RateLimited:
            return False
        except SourceError as e:
            log("warn", f"could not look inside {self.label(f)}: {e.reason}")
            return True
        f.kind = classify(f, seen)
        score_bait(f, seen, spray)
        self.store.save(f)
        if f.bait >= 30:
            log("bad" if f.bait >= 60 else "warn", f"{f.verdict.lower()}: {self.label(f)} ({f.signals[0].title.lower()})")
        return True

    def _alert(self, findings: list[Finding]) -> None:
        """One alert per bug, then an update only when the news about it is bigger."""
        if not self.cfg.channels:
            return
        bugs: dict[str, list[Finding]] = {}
        for f in sorted(findings, key=lambda f: -f.heat):
            bugs.setdefault(f.cve or f"repo:{f.repo.id}", []).append(f)
        cutoff = (utcnow() - timedelta(days=3)).isoformat(timespec="seconds")
        recent: dict[str, list[Finding]] = {}
        named: dict[str, set[str]] = {}
        for f in self.store.findings(cutoff, limit=5000):
            if f.cve:
                recent.setdefault(f.cve, []).append(f)
                named.setdefault(f.repo.owner, set()).add(f.cve)
        sprayers = {owner for owner, cves in named.items() if len(cves) >= notify.SPRAY}
        for key, new in bugs.items():
            hot = any(notify.wants(f, self.cfg) for f in new)
            if not new[0].cve:  # a watchlist repo that names no CVE stands alone
                if hot:
                    self._enqueue(key, notify.message(new[0]))
                continue
            repos = recent.get(key) or new
            told = json.loads(self.store.meta(f"alert:{key}") or "null")
            early = "" if hot else notify.early_reason(repos, sprayers, self.cfg)
            if not hot and not early and not (told and told.get("early")):  # an early warning is followed up
                continue
            accounts = len({f.repo.owner for f in repos})
            step = notify.crowd_step(accounts)
            kev = any(f.kev for f in repos)
            record = notify.has_record(repos)
            described = bool(told) and record and not told.get("record", True)  # the first alert had no facts to give
            if told and step <= told["step"] and kev <= told["kev"] and not described:
                continue
            why = ("early warning" if early else "") if not told else "now known to be exploited" if kev > told["kev"] \
                else "now has a public record" if described else f"now {accounts} accounts"
            self._enqueue(f"bug:{key}:{step}:{int(kev)}:{int(record)}", notify.bug_message(repos, why, early))
            self.store.set_meta(f"alert:{key}", json.dumps({
                "step": max(step, told["step"]) if told else step, "kev": kev or bool(told and told["kev"]),
                "record": record or bool(told and told.get("record", True)),
                "early": bool(told["early"] if told and "early" in told else early)}))

    def _enqueue(self, dedupe: str, message: dict) -> None:
        message["time"] = round(utcnow().timestamp(), 3)  # when it was noticed, even if it is delivered late
        for channel in self.cfg.channels:
            self.store.enqueue(dedupe, channel, message)

    async def _releases(self, log: Log) -> None:
        for tool in self.cfg.tools:
            try:
                latest = await self.github.latest_release(tool)
            except SourceError as e:
                log("warn", f"{tool}: {e.reason}")
                continue
            if not latest or self.store.meta(f"release:{tool}") == latest[0]:
                continue
            if self.store.meta(f"release:{tool}"):  # the first look only sets the baseline
                log("good", f"{tool} released {latest[0]}")
                self._enqueue(f"release:{tool}:{latest[0]}", notify.release_message(tool, *latest))
            self.store.set_meta(f"release:{tool}", latest[0])

    async def _deliver(self, log: Log) -> None:
        sent, failed = await notify.flush(self.store, self.cfg)
        if sent:
            log("good", f"{sent} alerts delivered")
        if failed:
            for channel, waiting, why in self.store.problems():
                if channel in self.cfg.channels:
                    log("bad", f"{channel}: {why}. {waiting} waiting, will try again")

    # one-off questions
    async def dossier(self, cve: str, inspect: int = 6, log: Log = lambda a, b: None) -> tuple[Intel, list[Finding], bool]:
        """Everything public about one CVE: the record, and the repos that name it."""
        intel = (await self.intel.lookup([cve]))[cve]
        repos, complete = await self.github.search(f'"{cve}" in:name,description', datetime(2008, 1, 1), max_pages=1)
        found = [Finding(r, cve, intel=intel) for r in repos if cve in find_cves(r.name, r.description)]
        found.sort(key=lambda f: -f.repo.stars)
        spray = Counter(f.repo.owner for f in found)
        for f in found:
            f.kind = classify(f)
            score_heat(f, self.cfg.products)
            score_bait(f, None, spray[f.repo.owner])
        if found[:inspect]:
            await self.github.learn_quota()
        if found[:inspect] and self.github.can_inspect(len(found[:inspect])):
            await asyncio.gather(*(self._look_inside_quiet(f, log) for f in found[:inspect]))
        return intel, found, complete

    async def _look_inside_quiet(self, f: Finding, log: Log) -> None:
        try:
            seen = await self.github.inspect(f.repo)
            f.kind = classify(f, seen)
            score_bait(f, seen)
        except SourceError as e:
            log("warn", str(e))

    async def examine(self, full_name: str) -> Finding | None:
        repo = await self.github.repo(full_name)
        if not repo:
            return None
        cves = find_cves(repo.name, repo.description)
        f = Finding(repo, cves[0] if cves else "", cves[1:])
        await self._enrich([f])
        f.kind = classify(f)
        seen = await self.github.inspect(repo)
        f.kind = classify(f, seen)
        score_bait(f, seen)
        return f

    async def canaries(self) -> dict[str, tuple[bool, str]]:
        """Ask every source a question whose answer we already know.

        "200 OK" is not proof of life. Log4Shell must resolve, must be in KEV, must have a high
        EPSS score, and GitHub must know repos about it. If not, the source is broken for us.
        """
        probe = "CVE-2021-44228"
        out: dict[str, tuple[bool, str]] = {}

        async def ask(name: str, question) -> None:
            try:
                out[name] = await question()
            except SourceError as e:
                out[name] = (False, e.reason)
            if not out[name][0]:
                self.http.fail(name, out[name][1])

        async def records():
            status, data = await self.http.get_json("cve records", "https://cveawg.mitre.org/api/cve/" + probe)
            ok = status == 200 and "log4j" in str(data).lower()
            return ok, "Log4Shell resolves" if ok else "Log4Shell did not resolve"

        async def kev():
            catalog = await self.intel.kev()
            if catalog is None:
                return False, self.http.health["cisa kev"].note
            return probe in catalog, f"{len(catalog):,} exploited CVEs loaded"

        async def epss():
            status, data = await self.http.get_json("epss", "https://api.first.org/data/v1/epss", params={"cve": probe})
            try:
                score = float(data["data"][0]["epss"])
            except (KeyError, IndexError, TypeError, ValueError):
                return False, "answer format changed"
            return score > 0.5, f"Log4Shell scores {percent(score)}"

        async def github():
            repos, _ = await self.github.search(f"{probe} in:name", datetime(2021, 12, 1), max_pages=1)
            return len(repos) >= 50, f"{len(repos)}+ Log4Shell repos found"

        async def raw():
            status, body = await self.http.get("raw files", "https://raw.githubusercontent.com/github/gitignore/HEAD/README.md")
            return status == 200 and b"gitignore" in body, "file read works" if status == 200 else f"HTTP {status}"

        probes = {"github": github, "cve records": records, "cisa kev": kev, "epss": epss, "raw files": raw}
        await asyncio.gather(*(ask(name, q) for name, q in probes.items()))
        if out["github"][0]:
            await self.github.learn_quota()
        return {name: out[name] for name in probes}


_SALT = secrets.token_hex(8)
_PUBLIC_EVIDENCE = {"SPRAY", "NEW_ACCOUNT", "CVE_UNKNOWN", "CVE_REJECTED", "EMPTY"}


def mask(f: Finding) -> Finding:
    """A copy without names, for screenshots and public posts.

    A heuristic score is not proof, so nobody should be named in public because of one. File
    names, star counts and exact times are enough to find a repo again, so they go too.
    """
    f = deepcopy(f)

    def digest(text: str) -> str:
        return hashlib.sha256((_SALT + text).encode()).hexdigest()

    for s in f.signals:
        if s.code not in _PUBLIC_EVIDENCE and s.evidence:
            s.evidence = "details hidden by --mask"
    for s in f.heat_reasons:
        if s.code == "STARS":
            s.title = "People are starring it"
        if s.code == "WATCHLIST":
            s.evidence = s.evidence.split(":")[0]
    f.via = "user" if f.via.startswith("user:") else f.via
    made = parse_ts(f.repo.created_at)
    f.repo = Repo(id=int(digest(str(f.repo.id))[:12], 16), full_name=f"anon-{digest(f.repo.owner)[:4]}/•••", stars=-1,
                  created_at=made.replace(minute=0, second=0, microsecond=0).isoformat() if made else "")
    return f
