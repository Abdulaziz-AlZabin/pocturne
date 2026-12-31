"""GitHub access: search, file listings and single text files. Nothing is ever cloned or run."""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import quote

from .http import Http, Quota, RateLimited, SourceError
from .models import Repo, clean, parse_ts

API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
MAX_FILE = 256_000
SCRIPT_EXT = (".py", ".ps1", ".sh", ".bat", ".cmd", ".js", ".vbs", ".rb", ".go")
HOOK_FILES = ("setup.py", "package.json", ".vscode/tasks.json", "requirements.txt")


@dataclass
class Inspection:
    """What was seen inside a repository, read as text and held only in memory."""

    paths: list[str] = field(default_factory=list)
    files: dict[str, str] = field(default_factory=dict)
    readme: str = ""
    owner_created: datetime | None = None
    packages: dict[str, datetime | None] = field(default_factory=dict)  # first upload; None: not on PyPI
    unchecked: list[str] = field(default_factory=list)


class GitHub:
    def __init__(self, http: Http):
        self.http = http
        self._owners: dict[str, datetime | None] = {}

    async def search(self, query: str, since: datetime, max_pages: int = 5) -> tuple[list[Repo], bool]:
        """Repos created since a UTC moment. The bool says whether GitHub gave us all of them."""
        stamp = since.strftime("%Y-%m-%dT%H:%M:%SZ")
        repos: dict[int, Repo] = {}
        complete = True
        for page in range(1, max_pages + 1):
            params = {"q": f"{query} created:>={stamp}", "sort": "updated", "per_page": 100, "page": page}
            for attempt in (1, 2):
                try:
                    status, data = await self.http.get_json("github", f"{API}/search/repositories", params=params)
                    break
                except RateLimited as e:
                    if attempt == 2 or e.reset_in > 70:
                        raise
                    await self.http._sleep(e.reset_in + 1)
            if status != 200 or not isinstance(data, dict) or "items" not in data:
                self.http.fail("github", "search returned no result list")
                raise SourceError("github", "search returned no result list")
            for item in data["items"]:
                repos[item["id"]] = Repo.from_api(item)
            complete = complete and not data.get("incomplete_results")
            if page * 100 >= data["total_count"] or not data["items"]:
                break
        else:
            complete = False
        return list(repos.values()), complete

    async def repo(self, full_name: str) -> Repo | None:
        status, data = await self.http.get_json("github", f"{API}/repos/{quote(full_name)}")
        return Repo.from_api(data) if status == 200 else None

    async def learn_quota(self) -> None:
        """Ask how many calls are left. GitHub does not charge for this question."""
        _, data = await self.http.get_json("github", f"{API}/rate_limit")
        for name, bucket in (data or {}).get("resources", {}).items():
            if name in self.http.quota:
                self.http.quota[name] = Quota(bucket["remaining"], bucket["limit"], bucket["reset"])

    @property
    def refill_minutes(self) -> int:
        return max(1, round((self.http.quota["core"].reset - time.time()) / 60))

    def can_inspect(self, repos: int = 1) -> bool:
        left = self.http.quota["core"].remaining
        return left is None or left >= 2 * repos + 1

    @property
    def generous(self) -> bool:
        """True with a token. The anonymous 60 calls an hour have to be spent carefully."""
        return (self.http.quota["core"].limit or 60) > 60

    async def inspect(self, repo: Repo, owner_age: bool = True) -> Inspection:
        """List the files and read the few that decide whether a repo is a trap (1 or 2 API calls)."""
        out = Inspection()
        name = quote(repo.full_name)
        status, tree = await self.http.get_json("github", f"{API}/repos/{name}/git/trees/HEAD", params={"recursive": 1})
        if status == 200:
            if tree.get("truncated"):
                out.unchecked.append("part of a very large file list")
            blobs = [t for t in tree.get("tree", []) if t.get("type") == "blob"]
            out.paths = [clean(t["path"], 300) for t in blobs]
            chosen = pick_files(blobs)
            for path, text in zip(chosen, await asyncio.gather(*(self._text(repo.full_name, p) for p in chosen))):
                if path.lower().split("/")[-1].startswith("readme"):
                    out.readme = out.readme or text
                else:
                    out.files[path] = text
            await self._packages(out)
        if repo.owner not in self._owners and owner_age:
            status, user = await self.http.get_json("github", f"{API}/users/{quote(repo.owner)}")
            self._owners[repo.owner] = parse_ts(user.get("created_at")) if status == 200 else None
        out.owner_created = self._owners.get(repo.owner)
        if not out.owner_created:
            out.unchecked.append("account age")
        return out

    async def _packages(self, out: Inspection) -> None:
        """When did each unusual Python dependency first appear? Asks PyPI, installs nothing."""
        names = [n for p, text in out.files.items() if p.lower() == "requirements.txt" for n in requirement_names(text)]

        async def first_upload(name: str) -> None:
            try:
                status, data = await self.http.get_json("pypi", f"https://pypi.org/pypi/{quote(name)}/json", retries=1)
                dates = [parse_ts(f.get("upload_time_iso_8601")) for r in (data or {}).get("releases", {}).values() for f in r]
                out.packages[name] = min((d for d in dates if d), default=None)
            except SourceError:
                if "dependencies" not in out.unchecked:
                    out.unchecked.append("dependencies")

        await asyncio.gather(*(first_upload(n) for n in names[:12]))

    async def _text(self, full_name: str, path: str) -> str:
        # raw.githubusercontent.com does not count against the API quota
        try:
            status, body = await self.http.get(
                "raw files", f"{RAW}/{quote(full_name)}/HEAD/{quote(path)}", max_bytes=MAX_FILE, retries=1
            )
        except SourceError as e:
            if e.status == -1:  # over the size cap: skip this file, the source itself is fine
                return ""
            raise
        return body.decode("utf-8", "replace") if status == 200 else ""

    async def latest_release(self, full_name: str) -> tuple[str, str] | None:
        """(tag, url) of the newest release, from the Atom feed, which costs no API quota."""
        url = f"https://github.com/{quote(full_name)}/releases.atom"
        status, body = await self.http.get("releases", url, max_bytes=2_000_000)
        entry = re.search(r"<entry>(.*?)</entry>", body.decode("utf-8", "replace"), re.S) if status == 200 else None
        link = re.search(r'<link[^>]+href="([^"]+/releases/tag/([^"]+))"', entry[1]) if entry else None
        return (clean(link[2], 80), clean(link[1], 300)) if link else None


# So common in PoCs that asking about them every time would be noise.
FAMILIAR = set("""requests urllib3 httpx aiohttp beautifulsoup4 bs4 lxml colorama rich click typer pycryptodome cryptography
paramiko impacket pwntools scapy flask django fastapi uvicorn numpy pandas pyyaml tqdm termcolor argparse python-dotenv
selenium playwright psutil jinja2 packaging certifi idna charset-normalizer websocket-client websockets pysocks""".split())


def requirement_names(text: str) -> list[str]:
    out: dict[str, None] = {}
    for line in text.splitlines():
        m = re.match(r"\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(?:[=<>~!;#]|$)", line)
        name = re.sub(r"[-_.]+", "-", m[1]).lower() if m else ""
        if name and name not in FAMILIAR:
            out[name] = None
    return list(out)


def pick_files(blobs: list[dict], limit: int = 8) -> list[str]:
    """README first, then files that can run by themselves, then the biggest top-level scripts."""
    small = [b for b in blobs if 0 < (b.get("size") or 0) <= MAX_FILE]
    readme = sorted((b["path"] for b in small if re.match(r"readme(\.|$)", b["path"], re.I)), key=len)[:1]
    hooks = [
        b["path"] for b in small
        if b["path"].lower() in HOOK_FILES or b["path"].lower().endswith((".csproj", ".vcxproj"))
    ][:4]
    scripts = [
        b["path"] for b in sorted(small, key=lambda b: (b["path"].count("/"), -b["size"]))
        if b["path"].lower().endswith(SCRIPT_EXT) and b["path"] not in hooks
    ]
    return (readme + hooks + scripts)[:limit]
