"""What the one-shot commands print."""

from __future__ import annotations

from collections import Counter

from rich import box
from rich.console import Console, Group, RenderableType
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .fix import advise, crowd_of, name_of, short, urgency
from .models import Finding, Intel, parse_ts, percent
from .theme import (CALM, DIM, EMBER, FLARE, GOOD, LURE, MOON, RULE, TEXT, age, heat_colour, meter, moon, moon_phase,
                    phase_name, verdict_text, wordmark)

TAGS = {"KEV": ("KEV", FLARE), "RANSOMWARE": ("RANSOM", FLARE), "CROWD": ("CROWD", EMBER), "STACK": ("STACK", GOOD),
        "WATCHLIST": ("WATCH", GOOD), "FRESH": ("NEW CVE", CALM)}


def tags(f: Finding) -> Text:
    out = Text()
    for s in f.heat_reasons:
        if s.code in TAGS:
            label, colour = TAGS[s.code]
            if s.code == "CROWD":
                label += f" {s.title.split()[0]}"
            out.append(("  " if out else "") + label, colour)
    return out


def banner(console: Console) -> None:
    disk, mark, phase = moon(6), wordmark(), moon_phase()
    side = [
        *mark,
        Text(),
        Text.assemble(("a night watch for public exploit code", TEXT)),
        Text.assemble((f"v{__version__}  ", DIM), (f"tonight: {phase_name(phase)}", DIM)),
    ]
    console.print()
    for left, right in zip(disk, side):
        console.print(Text("  ").append_text(left).append("   ").append_text(right), no_wrap=True, highlight=False)
    console.print()


def scan_table(findings: list[Finding], limit: int = 25, width: int = 120) -> RenderableType:
    t = Table(box=box.SIMPLE_HEAD, header_style=DIM, border_style=RULE, pad_edge=False, expand=True)
    t.add_column("AGE", justify="right", width=4)
    t.add_column("CVE", width=16, no_wrap=True)
    t.add_column("HEAT", width=13)
    t.add_column("BAIT", width=17, no_wrap=True)
    t.add_column("REPOSITORY", ratio=1, no_wrap=True, overflow="ellipsis")
    roomy = width >= 112
    if roomy:
        t.add_column("WHY", width=27, no_wrap=True)
    for f in findings[:limit]:
        colour = heat_colour(f.heat)
        t.add_row(
            Text(age(parse_ts(f.repo.created_at)), DIM),
            Text(f.cve or f.via, f"bold {MOON}" if f.heat >= 45 else TEXT),
            meter(f.heat, colour).append(f" {f.heat:>3}", colour),
            verdict_text(f.verdict, f.bait),
            Text(f.repo.full_name, TEXT if f.heat >= 45 else DIM),
            *([tags(f)] if roomy else []),
        )
    return t


def tally(findings: list[Finding]) -> Text:
    n = Counter(f.verdict for f in findings)
    kev = len({f.cve for f in findings if f.kev})
    parts = [
        (f"{len(findings)}", "repos", MOON),
        (f"{len({f.cve for f in findings if f.cve})}", "CVEs", MOON),
        (f"{kev}", "known exploited", FLARE if kev else DIM),
        (f"{n['LIKELY BAIT']}", "likely bait", LURE if n["LIKELY BAIT"] else DIM),
        (f"{n['SUSPICIOUS']}", "suspicious", LURE if n["SUSPICIOUS"] else DIM),
        (f"{n['NOT INSPECTED']}", "not inspected yet", DIM),
    ]
    out = Text("  ")
    for number, label, colour in parts:
        out.append(number, f"bold {colour}").append(f" {label}   ", DIM)
    return out


def _panel(body: RenderableType, title: str, colour: str = RULE) -> Panel:
    return Panel(body, title=Text(f" {title} ", MOON), title_align="left", border_style=colour, box=box.ROUNDED, padding=(0, 1))


def intel_body(i: Intel) -> Text:
    t = Text()
    if i.state == "NOT_FOUND":
        return t.append("No public record. The ID may be reserved, or made up.", LURE)
    if i.state == "UNKNOWN":
        return t.append("The CVE service could not be reached, so nothing is known yet.", EMBER)
    if i.title:
        t.append(i.title + "\n", f"bold {MOON}")
    product = i.product if i.product.lower().startswith(i.vendor.lower()) else f"{i.vendor} {i.product}".strip()
    if product:
        t.append(product + "\n", CALM)
    t.append("\n")

    def row(label: str, value: str, colour: str = TEXT) -> None:
        t.append(f"{label:<10}", DIM).append(value + "\n", colour)

    if i.state == "REJECTED":
        row("Status", "REJECTED by its issuer", LURE)
    row("CVSS", f"{i.cvss:.1f} {i.severity}" if i.cvss is not None else "no score published",
        (FLARE if i.cvss >= 9 else EMBER if i.cvss >= 7 else TEXT) if i.cvss is not None else DIM)
    if i.epss is not None:
        row("EPSS", f"{percent(i.epss)}, higher than {percent(i.epss_pct)} of all CVEs",
            FLARE if i.epss >= 0.5 else EMBER if i.epss >= 0.1 else TEXT)
    else:
        row("EPSS", "no score yet", DIM)
    if i.kev:
        row("KEV", f"exploited in the wild, added {i.kev_added}" + (", ransomware" if i.kev_ransomware else ""), FLARE)
    else:
        row("KEV", "not listed" if i.kev is False else "catalog could not be read", DIM)
    if i.cwe:
        row("Weakness", i.cwe)
    if i.published:
        row("Published", i.published[:10])
    if i.description:
        t.append("\n" + i.description[:420] + ("…" if len(i.description) > 420 else ""), TEXT)
    return t


def reasons(items, colour: str, empty: str) -> RenderableType:
    if not items:
        return Text(empty, DIM)
    t = Table.grid(padding=(0, 1))
    t.add_column(justify="right", width=4)
    t.add_column()
    for s in items:
        body = Text(s.title, TEXT)
        if s.evidence:
            body.append(f"\n{s.evidence}", DIM)
        t.add_row(Text(f"+{s.points}", f"bold {colour}"), body)
    return t


def bait_body(f: Finding) -> RenderableType:
    parts = [verdict_text(f.verdict, f.bait), Text("")]
    parts.append(reasons(f.signals, LURE, "None of the known tricks was seen." if f.inspected else "Nobody has looked inside yet."))
    if f.unchecked and f.inspected:
        parts.append(Text(f"\nNot checked: {', '.join(f.unchecked)}", DIM))
    parts.append(Text("\nA score is not proof, but do not run this." if f.bait >= 30
                      else "\nNo red flags is not the same as safe. Use an isolated VM.", DIM))
    return Group(*parts)


URGENT = {"now": FLARE, "this week": EMBER, "this month": MOON, "in your normal cycle": CALM, "unknown": DIM}


def fix_body(i: Intel | None, crowd: int = 0) -> Text:
    """How soon to patch, why, and the steps."""
    a = advise(i, crowd)
    t = Text().append(a.headline, f"bold {URGENT[a.when]}").append(f"\n{a.why}\n", DIM)
    for n, step in enumerate(a.steps, 1):
        t.append(f"\n{n}. ", MOON).append(step, TEXT)
    for label, url in a.links:
        t.append(f"\n{label}  ", DIM).append(url, CALM)
    return t


def patch_table(findings: list[Finding], limit: int = 25, width: int = 120) -> RenderableType:
    t = Table(box=box.SIMPLE_HEAD, header_style=DIM, border_style=RULE, pad_edge=False, expand=True)
    t.add_column("PATCH", width=12, no_wrap=True)
    t.add_column("CVE", width=16, no_wrap=True)
    t.add_column("PRODUCT", ratio=2)
    t.add_column("FIX", ratio=3)
    if width >= 112:
        t.add_column("WHY", ratio=3)
    for f in findings[:limit]:
        when, why = urgency(f.intel, crowd_of(f))
        mine = any(s.code == "STACK" for s in f.heat_reasons)
        t.add_row(Text("normal cycle" if when == "in your normal cycle" else when, f"bold {URGENT[when]}"),
                  Text(f.cve, MOON), Text(("★ " if mine else "") + name_of(f.intel), GOOD if mine else TEXT),
                  Text(short(f.intel), TEXT), *([Text(why, DIM)] if width >= 112 else []))
    return t


def heat_body(f: Finding) -> RenderableType:
    colour = heat_colour(f.heat)
    return Group(meter(f.heat, colour, 20).append(f" {f.heat}/100", f"bold {colour}"), Text(""),
                 reasons(f.heat_reasons, colour, "Nothing notable about it so far."))


def print_dossier(console: Console, intel: Intel, repos: list[Finding], complete: bool) -> None:
    console.print(_panel(intel_body(intel), intel.cve, FLARE if intel.kev else RULE))
    if intel.state == "PUBLISHED":
        console.print(_panel(fix_body(intel), "WHAT TO DO", FLARE if intel.kev else RULE))
    if not repos:
        console.print(Text("  No public repo names this CVE.", DIM))
        return
    looked = [f for f in repos if f.inspected]
    console.print(Text(f"\n  {len(repos)}{'' if complete else '+'} public repos name it."
                       + (f" Looked inside {len(looked)}, most stars first." if looked else ""), TEXT))
    t = Table(box=box.SIMPLE_HEAD, header_style=DIM, border_style=RULE, pad_edge=False, expand=True)
    for name, kw in (("STARS", {"justify": "right", "width": 6}), ("REPOSITORY", {"ratio": 1, "no_wrap": True}),
                     ("KIND", {"width": 9}), ("BAIT", {"width": 17}), ("FIRST SIGNAL", {"ratio": 1, "no_wrap": True})):
        t.add_column(name, **kw)
    for f in (looked or repos)[:12]:
        t.add_row(Text(f"{f.repo.stars:,}" if f.repo.stars >= 0 else "•••", MOON), Text(f.repo.full_name, TEXT), Text(f.kind, CALM),
                  verdict_text(f.verdict, f.bait), Text(f.signals[0].title if f.signals else "", DIM))
    console.print(t)


def print_examination(console: Console, f: Finding) -> None:
    border = LURE if f.bait >= 30 else RULE
    console.print(_panel(bait_body(f), f"BAIT CHECK  {f.repo.full_name}", border))
    if f.intel:
        console.print(_panel(heat_body(f), f"HEAT  {f.cve}"))
        if f.intel.state == "PUBLISHED":
            console.print(_panel(fix_body(f.intel, crowd_of(f)), "WHAT TO DO"))


def print_doctor(console: Console, results: dict[str, tuple[bool, str]], quota, pending: int, channels: list[str]) -> bool:
    console.print(Text("  Each source gets a question with a known answer.\n", DIM))
    for name, (ok, note) in results.items():
        console.print(Text.assemble("  ", ("●" if ok else "✕", GOOD if ok else FLARE), (f"  {name:<13}", TEXT), (note, DIM if ok else FLARE)))
    q = quota["core"]
    if q.limit:
        mode = "with a token" if q.limit > 60 else "without a token"
        console.print(Text.assemble("\n  ", ("GitHub quota   ", TEXT), (f"{q.remaining}/{q.limit} calls left this hour, {mode}", DIM)))
    console.print(Text.assemble("  ", ("Alerts         ", TEXT), (f"{', '.join(channels) or 'no channel configured'}"
                                                                   + (f", {pending} waiting to be sent" if pending else ""), DIM)))
    ok = all(v[0] for v in results.values())
    console.print(Text("\n  All sources answer correctly.\n" if ok else "\n  Some sources are broken. Results would be incomplete.\n",
                       f"bold {GOOD if ok else FLARE}"))
    return ok
