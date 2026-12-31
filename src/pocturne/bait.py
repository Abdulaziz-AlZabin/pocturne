"""BAIT: does this repository look like a trap for the people who download PoCs?

Static text checks only. The score is a reason to be careful, not a malware verdict, and a
low score never means "safe": it means none of these known tricks was seen.
"""

from __future__ import annotations

import re

from .github import Inspection
from .models import Finding, Signal, clean, utcnow

BINARIES = (".exe", ".scr", ".msi", ".dll", ".lnk", ".hta", ".pif", ".com")
ARCHIVES = (".zip", ".rar", ".7z", ".iso", ".img", ".cab")
# Named in the YesWeHack and Sekoia reports on ChocoPoC, July 2026
KNOWN_BAD = {"frint", "skytext", "slogsec", "logcrypt-cryptography"}
CODE = (
    ".py", ".c", ".cc", ".cpp", ".h", ".rs", ".go", ".js", ".ts", ".rb", ".php", ".sh", ".ps1", ".java", ".kt",
    ".cs", ".pl", ".lua", ".html", ".yaml", ".yml", ".nse", ".asm", ".s", ".m", ".swift", ".ipynb", ".bat", ".sql", ".jsp",
)

# Python or JavaScript that decodes something and immediately runs it on *your* machine.
ENCODED_EXEC = re.compile(
    r"(?:\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:__import__\s*\(\s*['\"](?:base64|zlib|marshal|codecs)|"
    r"base64\.|zlib\.|marshal\.|codecs\.|bytes\.fromhex|Fernet|atob\s*\(|Buffer\.from))"
    r"|(?:\bpowershell(?:\.exe)?\b[^\n]{0,120}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{60,})",
    re.I,
)
PUSHED_OFF_SCREEN = re.compile(r"\S[ \t]{150,}[^\s#/]\S*")
FETCH_AND_RUN = re.compile(
    r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\b(?:iex|invoke-expression)\b[^\n]{0,80}"
    r"\b(?:iwr|irm|invoke-webrequest|downloadstring)\b", re.I)
NETWORK_OR_SHELL = re.compile(r"\b(?:urlopen|urlretrieve|requests\.(?:get|post)|subprocess|os\.system|socket\.)", re.I)
ZIP_PASSWORD = re.compile(r"\b(?:password|passwd|pass|pwd)\b\s*(?:is|:|=|-)?\s*[`*'\"]*([\w@!#.\-]{3,24})", re.I)
OFFSITE = re.compile(
    r"https?://(?:www\.)?((?:mega\.nz|mediafire\.com|gofile\.io|anonfiles?\.\w+|pixeldrain\.com|workupload\.com|"
    r"dropbox\.com|transfer\.sh|bit\.ly|tinyurl\.com|cutt\.ly|is\.gd|t\.ly|rb\.gy|cdn\.discordapp\.com|"
    r"satoshidisk\.com)/?[^\s)\"'>\]]{0,60})", re.I)
FOR_SALE = re.compile(
    r"satoshidisk|\b(?:buy|purchase|sell(?:ing)?|for sale)\b[^\n.]{0,50}\b(?:exploit|poc|0day|zero-day|script|access)\b"
    r"|\b(?:contact|dm|message)\b[^\n.]{0,40}\b(?:telegram|t\.me)\b|\bprice\s*:\s*\$?\d", re.I)
DETECTOR = re.compile(r"\b(?:detect(?:ion|or|s)?|scanner|triage|mitigat\w+|hardening|sigma|yara|ioc|checker)\b", re.I)
RESEARCH = re.compile(r"\b(?:analysis|writeup|write-up|research|advisory|notes|audit)\b", re.I)
EXPLOIT = re.compile(r"\b(?:exploit\w*|poc|proof[- ]of[- ]concept|rce|lpe|root|0day|bypass|shell)\b", re.I)


def classify(f: Finding, seen: Inspection | None = None) -> str:
    """What the repo claims to be. The name outranks the description, which outranks the README."""
    name = re.sub(r"[-_.]", " ", f.repo.name)
    for text in (name, f.repo.description, seen.readme[:600] if seen else ""):
        for kind, pattern in (("detector", DETECTOR), ("exploit", EXPLOIT), ("research", RESEARCH)):
            if pattern.search(text):
                return kind
    return "unclear"


def _line(text: str, m: re.Match) -> str:
    start = text.rfind("\n", 0, m.start()) + 1
    return clean(re.sub(r"\s{4,}", "  …spaces…  ", text[start : m.end() + 40].split("\n")[0]), 110)


def score_bait(f: Finding, seen: Inspection | None, owner_cve_repos: int = 1, now=None) -> None:
    now = now or utcnow()
    hits: dict[str, Signal] = {}

    def hit(code: str, points: int, title: str, evidence: str = "") -> None:
        hits.setdefault(code, Signal(code, points, title, clean(evidence, 140)))

    # What the search result alone can tell us
    if f.intel and f.intel.state == "REJECTED":
        hit("CVE_REJECTED", 25, "The CVE was rejected", f.cve)
    elif f.intel and f.intel.state == "NOT_FOUND":
        hit("CVE_UNKNOWN", 15, "No public record for this CVE", f"{f.cve} may be reserved, or made up")
    if owner_cve_repos >= 5:
        hit("SPRAY", 15, "One account, many CVE repos", f"{owner_cve_repos} in the same window")

    if seen is None:
        f.unchecked = ["files", "account age"]
        _finish(f, hits, inspected=False)
        return

    # What is inside
    lower = [p.lower() for p in seen.paths]
    binary = [p for p in seen.paths if p.lower().endswith(BINARIES)]
    archive = [p for p in seen.paths if p.lower().endswith(ARCHIVES)]
    has_code = any(p.endswith(CODE) or p.split("/")[-1] in ("dockerfile", "makefile") for p in lower)
    if not seen.paths:
        hit("EMPTY", 10, "Nothing in the repository", "no files at the time of the check")
    elif not has_code and f.kind == "exploit":
        hit("NO_CODE", 20, "Promises an exploit, ships no code", ", ".join(seen.paths[:4]))
    if binary:
        hit("BINARY", 30, "Ready-to-run Windows binary", ", ".join(binary[:3]))
    if archive:
        hit("ARCHIVE", 15, "Archive hides its contents", ", ".join(archive[:3]))

    text = seen.readme
    if password := ZIP_PASSWORD.search(text):
        near = text[max(0, password.start() - 250) : password.end() + 250].lower()
        if any(a in near for a in (".zip", ".rar", ".7z", "archive", "unzip", "extract")):
            hit("ZIP_PASSWORD", 40, "Password-protected download", _line(text, password))
    if m := OFFSITE.search(text):
        hit("OFFSITE", 30, "Download lives somewhere else", m[1])
    if m := FOR_SALE.search(text):
        hit("FOR_SALE", 30, "The exploit is for sale", _line(text, m))

    # ChocoPoC (2026) kept the exploit clean and put the malware in a dependency instead.
    for name, first in seen.packages.items():
        if name in KNOWN_BAD:
            hit("BAD_PACKAGE", 60, "Installs a package known to be malware", name)
        elif first is None:
            hit("GHOST_PACKAGE", 25, "Depends on a package PyPI does not have", name)
        elif (now - first).days < 60:
            hit("YOUNG_PACKAGE", 30, "Depends on a brand-new package", f"{name}, first uploaded {(now - first).days} days ago")
    if m := re.search(r"^\s*(?:-e\s+)?(?:git\+|https?://)\S+", seen.files.get("requirements.txt", ""), re.M):
        hit("URL_PACKAGE", 15, "Installs a dependency from a bare URL", m[0])

    for path, body in seen.files.items():
        name = path.lower()
        if m := ENCODED_EXEC.search(body):
            hit("ENCODED_EXEC", 45, "Decodes hidden code and runs it", f"{path}: {_line(body, m)}")
        if m := PUSHED_OFF_SCREEN.search(body):
            hit("OFF_SCREEN", 45, "Code pushed off the right edge", f"{path}: {_line(body, m)}")
        if name.endswith(".vscode/tasks.json") and "folderopen" in body.lower():
            hit("IDE_AUTORUN", 45, "Runs when you open the folder", path)
        if name.endswith((".csproj", ".vcxproj")) and re.search(
            r"<(?:PreBuildEvent|PostBuildEvent|Exec)\b.{0,400}?(?:powershell|cmd|curl|certutil)", body, re.I | re.S):
            hit("BUILD_HOOK", 45, "Runs a command when you build it", path)
        if name == "setup.py" and NETWORK_OR_SHELL.search(body):
            hit("INSTALL_HOOK", 35, "Acts during pip install", f"{path}: {_line(body, NETWORK_OR_SHELL.search(body))}")
        if name == "package.json" and (m := re.search(r'"(?:pre|post)?install"\s*:\s*"[^"]+"', body)):
            hit("INSTALL_HOOK", 25, "Acts during npm install", f"{path}: {_line(body, m)}")
        if name.endswith((".sh", ".bat", ".cmd", ".ps1")) and (m := FETCH_AND_RUN.search(body)):
            hit("FETCH_RUN", 20, "Downloads and runs a script", f"{path}: {_line(body, m)}")

    if seen.owner_created:
        days = (now - seen.owner_created).days
        if days < 60:
            hit("NEW_ACCOUNT", 20 if days < 14 else 10, "Very young account", f"created {days} days ago")
    f.unchecked = seen.unchecked
    _finish(f, hits, inspected=True)


def _finish(f: Finding, hits: dict[str, Signal], inspected: bool) -> None:
    f.signals = sorted(hits.values(), key=lambda s: -s.points)
    f.bait = min(100, sum(s.points for s in f.signals))
    f.inspected = inspected
