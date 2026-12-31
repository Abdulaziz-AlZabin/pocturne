"""One careful HTTP client for every source.

It never hides a failure: each call either returns a body or raises SourceError with a reason,
and the health board remembers what happened to each source.
"""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from . import __version__

GITHUB_API = "api.github.com"


class SourceError(Exception):
    def __init__(self, source: str, reason: str, status: int | None = None):
        super().__init__(f"{source}: {reason}")
        self.source, self.reason, self.status = source, reason, status


class RateLimited(SourceError):
    def __init__(self, source: str, reset_in: float):
        super().__init__(source, f"rate limit reached, resets in {max(1, round(reset_in / 60))} min", 429)
        self.reset_in = reset_in


@dataclass
class Health:
    ok: bool | None = None  # None: not asked yet
    note: str = ""
    ms: int = 0
    at: float = 0.0


@dataclass
class Quota:
    remaining: int | None = None
    limit: int | None = None
    reset: float = 0.0


class Http:
    def __init__(self, token: str = "", transport: httpx.AsyncBaseTransport | None = None, sleep=asyncio.sleep):
        self._token = token
        self._sleep = sleep
        self._client = httpx.AsyncClient(
            headers={"User-Agent": f"pocturne/{__version__}"},
            timeout=httpx.Timeout(20, connect=10),
            follow_redirects=True,
            transport=transport,
        )
        self.health: dict[str, Health] = {}
        self.quota: dict[str, Quota] = {"search": Quota(), "core": Quota()}

    async def close(self) -> None:
        await self._client.aclose()

    async def get(
        self, source: str, url: str, *, params: dict | None = None, max_bytes: int = 8_000_000, retries: int = 2
    ) -> tuple[int, bytes]:
        """GET a URL. Returns (status, body) for 200, 404 and 409; raises SourceError otherwise."""
        host = urlsplit(url).hostname
        headers = {}
        if host == GITHUB_API:
            headers["Accept"] = "application/vnd.github+json"
            if self._token:  # the token goes to the GitHub API and nowhere else
                headers["Authorization"] = f"Bearer {self._token}"
        started = time.monotonic()
        for attempt in range(retries + 1):
            try:
                status, body = await self._once(source, url, host, params, headers, max_bytes)
                self._mark(source, True, "", started)
                return status, body
            except RateLimited:
                raise  # a spent quota is not a broken source; callers report it and carry on
            except SourceError as e:
                transient = e.status is None or e.status >= 500
                if e.status == -1 or not transient or attempt == retries:
                    self._mark(source, False, e.reason, started)
                    raise
            except httpx.HTTPError as e:
                if attempt == retries:
                    reason = type(e).__name__
                    self._mark(source, False, reason, started)
                    raise SourceError(source, reason) from e
            await self._sleep(1.5 * 2**attempt)
        raise AssertionError("unreachable")

    async def get_json(self, source: str, url: str, **kw) -> tuple[int, object]:
        status, body = await self.get(source, url, **kw)
        if status != 200:
            return status, None
        try:
            return status, json.loads(body)
        except ValueError as e:
            self.fail(source, "answered, but not with JSON")
            raise SourceError(source, "answered, but not with JSON") from e

    def fail(self, source: str, reason: str) -> None:
        """Mark a source unhealthy when it answered but the answer made no sense."""
        self.health[source] = Health(False, reason, 0, time.time())

    def _mark(self, source: str, ok: bool, note: str, started: float) -> None:
        self.health[source] = Health(ok, note, int((time.monotonic() - started) * 1000), time.time())

    async def _once(self, source, url, host, params, headers, max_bytes) -> tuple[int, bytes]:
        async with self._client.stream("GET", url, params=params, headers=headers) as r:
            if r.url.host != host:
                # A source that quietly redirects elsewhere still says "200 OK". Treat it as moved.
                raise SourceError(source, f"moved from {host} to {r.url.host}", -1)
            if host == GITHUB_API:
                self._read_quota(r.headers)
                if r.status_code in (403, 429) and (
                    r.headers.get("x-ratelimit-remaining") == "0" or "retry-after" in r.headers
                ):
                    wait = float(r.headers.get("retry-after") or 0) or (
                        float(r.headers.get("x-ratelimit-reset", 0)) - time.time()
                    )
                    raise RateLimited(source, max(1.0, wait))
            if r.status_code not in (200, 404, 409):
                raise SourceError(source, f"HTTP {r.status_code}", r.status_code)
            chunks, size = [], 0
            async for chunk in r.aiter_bytes():
                size += len(chunk)
                if size > max_bytes:
                    raise SourceError(source, f"response larger than {max_bytes:,} bytes", -1)
                chunks.append(chunk)
            return r.status_code, b"".join(chunks)

    def _read_quota(self, h: httpx.Headers) -> None:
        bucket = h.get("x-ratelimit-resource")
        if bucket in self.quota and "x-ratelimit-remaining" in h:
            self.quota[bucket] = Quota(
                int(h["x-ratelimit-remaining"]), int(h.get("x-ratelimit-limit", 0)), float(h.get("x-ratelimit-reset", 0))
            )
