"""Plain data passed between the sources, the scorers, the store and the screens."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

CVE_RE = re.compile(r"(?<![A-Za-z0-9])CVE[-_ ]?(\d{4})[-_ ](\d{4,7})(?!\d)", re.I)

# C0/C1 control characters (including ESC) plus bidi and zero-width tricks. Repo names and
# descriptions are attacker-controlled and end up in a terminal, so none of these survive.
_UNSAFE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")


def clean(text: str | None, limit: int = 600) -> str:
    """Make untrusted text safe to print: one line, no control or bidi characters."""
    if not text:
        return ""
    text = _UNSAFE.sub("", re.sub(r"[\r\n\t]+", " ", text)).strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def find_cves(*texts: str | None) -> list[str]:
    """Every distinct CVE ID in the texts, normalised, in order of appearance."""
    out: dict[str, None] = {}
    for text in texts:
        for year, num in CVE_RE.findall(text or ""):
            if 1999 <= int(year) <= utcnow().year + 1:
                out[f"CVE-{year}-{num}"] = None
    return list(out)


def percent(p: float) -> str:
    return ">99.9%" if p > 0.999 else f"{p:.1%}"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def parse_ts(value: str | None) -> datetime | None:
    """Parse an ISO timestamp as UTC. Naive values are UTC too: never the local timezone."""
    if not value:
        return None
    try:
        ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


@dataclass
class Repo:
    id: int
    full_name: str
    description: str = ""
    url: str = ""
    created_at: str = ""
    size_kb: int = 0
    stars: int = 0
    language: str = ""
    pushed_at: str = ""

    @property
    def owner(self) -> str:
        return self.full_name.split("/", 1)[0]

    @property
    def name(self) -> str:
        return self.full_name.split("/", 1)[-1]

    @classmethod
    def from_api(cls, d: dict) -> "Repo":
        return cls(
            id=d["id"],
            full_name=clean(d["full_name"], 200),
            description=clean(d.get("description")),
            url=clean(d.get("html_url"), 300),
            created_at=d.get("created_at") or "",
            size_kb=d.get("size") or 0,
            stars=d.get("stargazers_count") or 0,
            language=clean(d.get("language"), 40),
            pushed_at=d.get("pushed_at") or "",
        )


@dataclass
class Intel:
    """What the public record says about one CVE.

    `state` keeps "no such record" (NOT_FOUND) apart from "could not ask" (UNKNOWN).
    """

    cve: str
    state: str = "UNKNOWN"  # PUBLISHED, REJECTED, NOT_FOUND, UNKNOWN
    title: str = ""
    description: str = ""
    vendor: str = ""
    product: str = ""
    cvss: float | None = None
    severity: str = ""
    vector: str = ""
    cwe: str = ""
    published: str = ""
    epss: float | None = None
    epss_pct: float | None = None
    kev: bool | None = None  # None means the catalog could not be read
    kev_added: str = ""
    kev_due: str = ""
    kev_ransomware: bool = False
    fixes: list[dict] | None = None  # product, fixed, last, listed: see fix.py. None = never read
    workaround: str = ""
    fix_links: list = field(default_factory=list)  # (label, url)
    unsupported: bool = False


@dataclass
class Signal:
    code: str
    points: int
    title: str
    evidence: str = ""


@dataclass
class Finding:
    repo: Repo
    cve: str = ""
    other_cves: list[str] = field(default_factory=list)
    intel: Intel | None = None
    kind: str = "unclear"  # exploit, detector, research, unclear
    via: str = "cve"  # cve, keyword:<word>, user:<login>
    heat: int = 0
    heat_reasons: list[Signal] = field(default_factory=list)
    bait: int = 0
    signals: list[Signal] = field(default_factory=list)
    inspected: bool = False
    unchecked: list[str] = field(default_factory=list)  # checks that could not be made
    first_seen: str = ""

    @property
    def verdict(self) -> str:
        if self.bait >= 60:
            return "LIKELY BAIT"
        if self.bait >= 30:
            return "SUSPICIOUS"
        return "NO RED FLAGS" if self.inspected else "NOT INSPECTED"

    @property
    def kev(self) -> bool:
        return bool(self.intel and self.intel.kev)

    def to_dict(self) -> dict:
        return {**asdict(self), "verdict": self.verdict}

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        d = {k: v for k, v in d.items() if k != "verdict"}
        d["repo"] = Repo(**d["repo"])
        d["intel"] = Intel(**d["intel"]) if d.get("intel") else None
        d["signals"] = [Signal(**s) for s in d.get("signals", [])]
        d["heat_reasons"] = [Signal(**s) for s in d.get("heat_reasons", [])]
        return cls(**d)
