"""FIX: what to do about a bug, and how soon.

Versions, workarounds and links come from the public CVE record. Nothing is guessed: when the
record names no fix, the advice says so. The urgency is a plain rule, and it gives its reason.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .models import Finding, Intel, clean, percent, utcnow

WHEN = ("now", "this week", "this month", "in your normal cycle", "unknown")
_HASH = re.compile(r"[0-9a-f]{12,40}")
_ANY = {"", "0", "*", "n/a", "unspecified", "unknown", "none", "all"}
_UPSTREAM = {"linux", "gnu", "the gnu c library", "openbsd", "openssl", "sudo project", "systemd"}


@dataclass
class Advice:
    headline: str
    why: str
    when: str = "unknown"
    steps: list[str] = field(default_factory=list)
    links: list[tuple[str, str]] = field(default_factory=list)


def _version(text) -> str:
    text = clean(str(text or ""), 60).strip().lstrip("=").strip()
    return "" if text.lower() in _ANY or _HASH.fullmatch(text) or not re.search(r"\d", text) else text


def _numbers(version: str) -> list[int]:
    return [int(n) for n in re.findall(r"\d+", version)]


def read_versions(product: dict) -> tuple[list[str], list[str], list[str]]:
    """(first fixed, last affected, affected with no range given) for one product of a CVE record."""
    fixed, last, listed, branches = {}, {}, {}, {}
    for v in product.get("versions") or []:
        if v.get("versionType") == "git":
            continue
        low, below, upto = str(v.get("version") or ""), v.get("lessThan"), v.get("lessThanOrEqual")
        if v.get("status") == "affected":
            changed = [c.get("at") for c in v.get("changes") or [] if c.get("status") == "unaffected"]
            if changed:
                fixed.update(dict.fromkeys(map(_version, changed)))
            elif below:
                fixed[_version(below)] = None
            elif upto:
                last[_version(upto)] = None
            elif re.match(r"\s*[<>=]", low):  # some issuers write the range as text: ">= 1.0, < 1.1.12"
                fixed.update(dict.fromkeys(_version(m) for m in re.findall(r"<(?!=)\s*v?([\w.+-]+)", low)))
                last.update(dict.fromkeys(_version(m) for m in re.findall(r"<=\s*v?([\w.+-]+)", low)))
            else:
                listed[_version(low)] = None
        elif v.get("status") != "unaffected" or product.get("defaultStatus") != "affected":
            continue
        elif below == "*":  # Red Hat lists the first good package
            fixed[_version(low)] = None
        elif str(upto or "").endswith("*"):
            # The Linux kernel lists the first good release of each branch, sometimes twice: the later one is complete.
            branches[upto] = max(branches.get(upto, ""), _version(low), key=_numbers)
    if branches:  # here a bare "affected" version is where the bug began
        listed = {}
        fixed.update(dict.fromkeys(branches.values()))
    return [x for x in fixed if x], [x for x in last if x], [x for x in listed if x]


def read_fixes(cna: dict) -> dict:
    """The parts of a CVE record that help someone who has to patch."""
    rows: dict[str, dict] = {}
    began: dict[str, set] = {}
    for p in cna.get("affected") or []:
        name = clean(p.get("product") or p.get("packageName"), 80)
        found = dict(zip(("fixed", "last", "listed"), read_versions(p)))
        if not name or name.lower() == "n/a" or not any(found.values()):
            continue
        row = rows.setdefault(name, {"product": name, "fixed": [], "last": [], "listed": []})
        for kind, versions in found.items():
            row[kind] += [x for x in versions if x not in row[kind]]
        began.setdefault(name, set()).update(
            _version(v.get("version")) for v in p.get("versions") or []
            if v.get("status") == "affected" and not (v.get("lessThan") or v.get("lessThanOrEqual") or v.get("changes")))
    for name, row in rows.items():  # never call a version fixed if the same record calls it affected
        row["fixed"] = [x for x in row["fixed"] if x not in began[name]]
    fixes = sorted((r for r in rows.values() if r["fixed"] or r["last"] or r["listed"]),
                   key=lambda r: 0 if r["fixed"] else 1 if r["last"] else 2)
    english = [w.get("value") for w in cna.get("workarounds") or [] if w.get("lang", "en").lower().startswith("en")]
    links: dict[str, str] = {}
    for label, wanted in (("Advisory", {"vendor-advisory", "x_refsource_CONFIRM"}), ("Patch", {"patch"}), ("Release", {"release-notes"})):
        for ref in cna.get("references") or []:
            url = clean(ref.get("url"), 300)
            if wanted & set(ref.get("tags") or []) and re.fullmatch(r"https://[^\s<>\"'`]+", url) and url not in links.values():
                links[label] = url
                break
    return {
        "fixes": fixes[:40],
        "workaround": clean(re.sub(r"<[^>]{0,200}>|~~~|`+", " ", english[0] or ""), 400) if english else "",
        "fix_links": list(links.items()),
        "unsupported": "unsupported-when-assigned" in (cna.get("tags") or []),
    }


def _listed(items: list[str], most: int = 6) -> str:
    more = len(items) - most
    items = items[:most] + ([f"{more} more"] if more > 0 else [])
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def short(i: Intel | None) -> str:
    """The fix in a few words, for tables and alerts."""
    if not i or i.state != "PUBLISHED":
        return "no public record"
    if i.unsupported:
        return "none, product is no longer supported"
    if i.fixes is None:
        return f"not checked yet, run pocturne cve {i.cve}"
    row = i.fixes[0] if i.fixes else None
    if not row or not (row["fixed"] or row["last"]):
        return "not in the record, ask the vendor"
    name = "" if row["product"] == i.product else row["product"] + " "
    more = f" (+{len(i.fixes) - 1} products)" if len(i.fixes) > 1 else ""
    return name + (_listed(row["fixed"], 3) if row["fixed"] else f"newer than {_listed(row['last'], 2)}") + more


def name_of(i: Intel) -> str:
    """Vendor and product, without saying the vendor twice."""
    vendor = re.sub(r"(?i)[\s,]+(software foundation|corporation|corp|inc|ltd|llc|gmbh)\b\.?", "", i.vendor).strip()
    if not i.product or not vendor or vendor.lower() in i.product.lower() or i.product.lower() in vendor.lower():
        return i.product or vendor or "not named"
    return f"{vendor} {i.product}"


def urgency(i: Intel, crowd: int = 0) -> tuple[str, str]:
    if i.kev:
        return "now", "attackers already use it" + (", ransomware crews too" if i.kev_ransomware else "")
    if i.epss is not None and i.epss >= 0.1:
        return "this week", f"{percent(i.epss)} chance of attacks within 30 days"
    if crowd >= 5:
        return "this week", f"{crowd} accounts published something for it in 3 days"
    if i.cvss is not None and i.cvss >= 9:
        return "this week", f"critical severity, CVSS {i.cvss:.1f}"
    if i.cvss is not None and i.cvss >= 7:
        return "this month", f"high severity, CVSS {i.cvss:.1f}"
    if i.cvss is not None:
        return "in your normal cycle", f"CVSS {i.cvss:.1f}, no sign of attacks"
    return "unknown", "no severity score yet"


def crowd_of(f: Finding) -> int:
    title = next((s.title for s in f.heat_reasons if s.code == "CROWD"), "0")
    return int(title.split()[0]) if title.split()[0].isdigit() else 0


def advise(i: Intel | None, crowd: int = 0) -> Advice:
    if not i or i.state == "UNKNOWN":
        return Advice("No advice yet", "the CVE service could not be reached", steps=["Try again later."])
    if i.state == "NOT_FOUND":
        return Advice("No advice yet", "there is no public record for this CVE", steps=["Wait for an official record before you act on it."])
    if i.state == "REJECTED":
        return Advice("Nothing to patch", "the CVE was rejected by its issuer", steps=["The ID no longer stands for a real bug."])
    when, why = urgency(i, crowd)
    steps = []
    if i.unsupported:
        steps.append("The record marks this product as no longer supported. Plan to replace it, and keep it off the network until then.")
    if i.fixes is None:
        steps.append(f"This was saved by an older version of Pocturne. Run pocturne cve {i.cve} to read the fix.")
    rows = [r for r in i.fixes or [] if r["fixed"] or not i.unsupported]
    for row in rows[:3]:
        if row["fixed"] and i.vendor.lower().startswith("microsoft"):  # these are build numbers, not product versions
            steps.append(f"Install Microsoft's security update for {row['product']}. Fixed build: {_listed(row['fixed'])}.")
        elif len(row["fixed"]) == 1:
            steps.append(f"Update {row['product']} to {row['fixed'][0]} or newer.")
        elif row["fixed"]:
            steps.append(f"Update {row['product']}. Fixed in {_listed(row['fixed'])}, so move to the newest release of your branch.")
        elif row["last"]:
            steps.append(f"Update {row['product']}. Versions up to {_listed(row['last'])} are affected, so use a newer one.")
        else:
            steps.append(f"{row['product']}: the record lists {_listed(row['listed'])} as affected, but no fixed version. "
                         "Check the vendor's advisory.")
    if len(rows) > 3:
        steps.append(f"{len(rows) - 3} more products are affected. See the vendor's advisory.")
    if i.fixes == [] and not i.unsupported:
        steps.append("The record names no fixed version. Check the vendor's advisory.")
    if i.vendor.lower() in _UPSTREAM and rows:
        steps.append("On a Linux distribution, install its own security update. Its version number can be different.")
    if i.fixes is not None:
        steps.append(f"Cannot patch yet? {i.workaround}" if i.workaround else
                     "Cannot patch yet? The record lists no workaround, so limit who can reach it.")
    if i.kev:
        steps.append("After patching, look for signs of a break-in. Patching does not remove an attacker who is already inside.")
        if i.kev_due:
            passed = " (passed)" if i.kev_due < utcnow().date().isoformat() else ""
            steps.append(f"CISA's deadline for US federal agencies: {i.kev_due}{passed}.")
    headline = "Priority unknown" if when == "unknown" else f"{'Act' if i.unsupported else 'Patch'} {when}"
    return Advice(headline, why, when, steps, [tuple(x) for x in i.fix_links])


def patch_list(findings: list[Finding]) -> list[Finding]:
    """One finding per published bug, most urgent first."""
    best: dict[str, Finding] = {}
    for f in sorted(findings, key=lambda f: -f.heat):
        if f.cve and f.intel and f.intel.state == "PUBLISHED":
            best.setdefault(f.cve, f)
    mine = lambda f: any(s.code == "STACK" for s in f.heat_reasons)  # noqa: E731
    return sorted(best.values(), key=lambda f: (WHEN.index(urgency(f.intel, crowd_of(f))[0]), not mine(f), -f.heat, f.cve))
