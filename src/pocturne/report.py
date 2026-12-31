"""A Markdown brief for people who were asleep."""

from __future__ import annotations

from .fix import crowd_of, name_of, patch_list, short, urgency
from .models import Finding, clean, utcnow
from .notify import defang


def _cell(text: str) -> str:
    return clean(text).replace("|", "\\|").replace("<", "&lt;").replace("[", "\\[")


def brief(findings: list[Finding], hours: float, problems: list[str]) -> str:
    now = utcnow()
    kev = sorted({f.cve for f in findings if f.kev})
    traps = [f for f in findings if f.bait >= 30]
    out = [f"# POCTURNE brief, {now:%d %B %Y %H:%M} UTC", "",
           f"{len(findings)} new repositories naming {len({f.cve for f in findings if f.cve})} CVEs in the last {hours:g} hours. "
           f"{len(kev)} of those CVEs are known to be exploited. "
           f"We looked inside {sum(f.inspected for f in findings)} repositories, and {len(traps)} in total look suspicious.", ""]
    if problems:
        out += ["**This brief is incomplete:** " + "; ".join(_cell(p) for p in problems) + ".", ""]
    bugs = patch_list(findings)
    if bugs:
        out += ["## Patch first", "", "| When | CVE | Product | Fix | Why |", "|---|---|---|---|---|"]
        for f in bugs[:10]:
            when, why = urgency(f.intel, crowd_of(f))
            out.append(f"| {when} | {f.cve} | {_cell(name_of(f.intel))} | {_cell(short(f.intel))} | {_cell(why)} |")
        out += ["", "Fixed versions come from the public CVE record. Check the vendor's advisory before you roll anything out.", ""]
    out += ["## Hottest", "", "| Heat | CVE | What | Bait check | Repository |", "|---:|---|---|---|---|"]
    for f in findings[:20]:
        what = (f.intel.title or f.intel.description[:90]) if f.intel else f.repo.description[:90]
        out.append(f"| {f.heat} | {f.cve or f.via} | {_cell(what)} | {f.verdict.lower()} ({f.bait}) | `{f.repo.full_name}` |")
    if traps:
        out += ["", "## Do not run these", ""]
        for f in traps:
            out.append(f"- `{f.repo.full_name}` ({f.verdict.lower()}, {f.bait}): " + "; ".join(s.title.lower() for s in f.signals))
    if findings:
        out += ["", "## Links", ""] + [f"- {f.cve or f.via}: `{defang(f.repo.url) or 'masked'}`" for f in findings[:20]]
    out += ["", "Bait scores come from static text checks. A low score does not mean a repository is safe.", ""]
    return "\n".join(out)
