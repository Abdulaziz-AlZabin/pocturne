import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from pocturne.config import Config
from pocturne.engine import Engine
from pocturne.http import Http
from pocturne.store import Store

NOW = datetime.now(timezone.utc)


def iso(**ago) -> str:
    return (NOW - timedelta(**ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def repo(id, full_name, description=None, **kw):
    return {"id": id, "full_name": full_name, "description": description, "html_url": f"https://github.com/{full_name}",
            "created_at": iso(hours=1), "size": 10, "stargazers_count": 0, "language": "Python", **kw}


class World:
    """A tiny fake internet. Change its fields to break things."""

    def __init__(self):
        self.repos, self.trees, self.files, self.records = [], {}, {}, {}
        self.kev, self.epss = {}, {}
        self.down, self.moved = set(), set()
        self.incomplete = False
        self.core_left = 1000
        self.requests: list[httpx.Request] = []
        self.accept_posts = True

    def __call__(self, r: httpx.Request) -> httpx.Response:
        self.requests.append(r)
        host, path = r.url.host, r.url.path
        if host in self.down:
            return httpx.Response(503)
        if host in self.moved:
            return httpx.Response(302, headers={"location": "https://elsewhere.example/"})
        if host == "elsewhere.example":
            return httpx.Response(200, text="<div id=app></div>")
        if r.method == "POST":
            return httpx.Response(200, json={"errcode": 0 if self.accept_posts else 310000})
        if host == "api.github.com":
            if path == "/search/repositories":
                return httpx.Response(200, json={"total_count": len(self.repos), "incomplete_results": self.incomplete,
                                                 "items": self.repos if r.url.params["page"] == "1" else []})
            if path == "/rate_limit":
                quota = {"remaining": self.core_left, "limit": 5000, "reset": 0}
                return httpx.Response(200, json={"resources": {"core": quota}})
            if self.core_left <= 0:
                return httpx.Response(403, headers={"x-ratelimit-resource": "core", "x-ratelimit-remaining": "0", "x-ratelimit-reset": "0"})
            self.core_left -= 1
            head = {"x-ratelimit-resource": "core", "x-ratelimit-remaining": str(self.core_left),
                    "x-ratelimit-limit": "5000", "x-ratelimit-reset": "0"}
            if path.startswith("/users/"):
                return httpx.Response(200, headers=head, json={"created_at": "2015-01-01T00:00:00Z"})
            name = "/".join(path.split("/")[2:4])
            if path.endswith("/git/trees/HEAD"):
                tree = [{"path": p, "type": "blob", "size": 100} for p in self.trees.get(name, ["README.md", "x.py"])]
                return httpx.Response(200, headers=head, json={"tree": tree})
            found = next((x for x in self.repos if x["full_name"] == name), None)
            return httpx.Response(200 if found else 404, headers=head, json=found or {})
        if host == "raw.githubusercontent.com":
            owner, name, _, file = path.strip("/").split("/", 3)
            return httpx.Response(200, text=self.files.get((f"{owner}/{name}", file), "nothing here"))
        if host == "cveawg.mitre.org":
            body = self.records.get(path.split("/")[-1])
            return httpx.Response(200 if body else 404, json=body or {})
        if host == "www.cisa.gov":
            rows = [{"cveID": f"CVE-1999-{i:04}"} for i in range(1500)]
            rows += [{"cveID": c, "dateAdded": "2026-01-02", **v} for c, v in self.kev.items()]
            return httpx.Response(200, json={"vulnerabilities": rows})
        if host == "api.first.org":
            return httpx.Response(200, json={"data": [{"cve": c, "epss": str(self.epss[c]), "percentile": "0.9"}
                                                      for c in r.url.params["cve"].split(",") if c in self.epss]})
        return httpx.Response(404)


def record(cve, score=9.8, **cna):
    return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED", "datePublished": "2020-01-01T00:00:00Z"},
            "containers": {"cna": {"title": "A bug", "descriptions": [{"lang": "en", "value": "Bad things happen."}],
                                   "metrics": [{"cvssV3_1": {"baseScore": score, "baseSeverity": "CRITICAL"}}], **cna}}}


@pytest.fixture
def world():
    return World()


@pytest.fixture
def make(world):
    async def no_sleep(_):
        pass

    def build(cfg=None, store=None, token=""):
        http = Http(token, transport=httpx.MockTransport(world), sleep=no_sleep)
        return Engine(cfg or Config(), store or Store(), http)

    return build
