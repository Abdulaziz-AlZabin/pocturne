"""HEAT: how much should you care? A plain sum, and every point is explained."""

from __future__ import annotations

from datetime import timedelta

from .models import Finding, Signal, parse_ts, percent, utcnow


def score_heat(f: Finding, products: list[str] = (), crowd: int = 1, now=None) -> None:
    """`crowd` is how many different accounts published something for this CVE recently."""
    now = now or utcnow()
    why: list[Signal] = []
    i = f.intel
    if i:
        if i.kev:
            why.append(Signal("KEV", 40, "Known to be exploited", f"CISA added it on {i.kev_added}"))
            if i.kev_ransomware:
                why.append(Signal("RANSOMWARE", 5, "Used by ransomware crews", "per CISA KEV"))
        if i.epss is not None and round(i.epss * 25):
            why.append(Signal("EPSS", round(i.epss * 25), f"EPSS {percent(i.epss)}", "chance of exploitation within 30 days"))
        if i.cvss:
            why.append(Signal("CVSS", round(i.cvss * 2), f"CVSS {i.cvss:.1f} {i.severity}".strip(), i.vector))
        published = parse_ts(i.published)
        if published and now - published <= timedelta(days=14):
            why.append(Signal("FRESH", 5, "Published in the last two weeks", published.strftime("%Y-%m-%d")))
    # KEV and EPSS lag behind a brand-new bug. People rushing to publish code for it do not.
    points = 30 if crowd >= 10 else 20 if crowd >= 5 else 10 if crowd >= 3 else 0
    if points:
        why.append(Signal("CROWD", points, f"{crowd} accounts are on it", "different owners, last 3 days"))
    if f.via != "cve":
        why.append(Signal("WATCHLIST", 25, "On your watchlist", f.via))
    haystack = " ".join([f.repo.full_name, f.repo.description, i.vendor if i else "", i.product if i else "",
                         i.title if i else ""]).lower()
    match = next((p for p in products if p.lower() in haystack), None)
    if match:
        why.append(Signal("STACK", 15, "Touches something you run", match))
    if f.repo.stars >= 5:
        why.append(Signal("STARS", 5 if f.repo.stars >= 50 else 3, f"{f.repo.stars} stars already", ""))
    f.heat_reasons = why
    f.heat = min(100, sum(s.points for s in why))
