"""SQLite memory: what was seen, cached answers, and alerts that still have to go out."""

from __future__ import annotations

import json
import sqlite3
import time

from .models import Finding

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    repo_id INTEGER PRIMARY KEY, first_seen TEXT NOT NULL, heat INTEGER, bait INTEGER,
    inspected INTEGER, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, expires REAL NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY, dedupe TEXT NOT NULL, channel TEXT NOT NULL, message TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, next_try REAL NOT NULL DEFAULT 0, sent_at REAL, error TEXT,
    UNIQUE (dedupe, channel));
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    # findings
    def known_ids(self) -> set[int]:
        return {r[0] for r in self.db.execute("SELECT repo_id FROM findings")}

    def save(self, f: Finding) -> None:
        with self.db:
            self.db.execute(
                "INSERT INTO findings VALUES (?,?,?,?,?,?) ON CONFLICT(repo_id) DO UPDATE SET "
                "heat=excluded.heat, bait=excluded.bait, inspected=excluded.inspected, body=excluded.body",
                (f.repo.id, f.first_seen, f.heat, f.bait, int(f.inspected), json.dumps(f.to_dict())),
            )

    def findings(self, since: str = "", uninspected: bool = False, limit: int = 500) -> list[Finding]:
        rows = self.db.execute(
            "SELECT body FROM findings WHERE first_seen >= ? AND (? = 0 OR inspected = 0) "
            "ORDER BY heat DESC, first_seen DESC LIMIT ?", (since, int(uninspected), limit))
        return [Finding.from_dict(json.loads(r["body"])) for r in rows]

    def recent(self, cves: set[str], since: str) -> list[Finding]:
        return [f for f in self.findings(since, limit=5000) if f.cve in cves]

    # cache
    def cache_get(self, key: str) -> str | None:
        row = self.db.execute("SELECT body FROM cache WHERE key = ? AND expires > ?", (key, time.time())).fetchone()
        return row["body"] if row else None

    def cache_put(self, key: str, body: str, ttl: float) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?)", (key, time.time() + ttl, body))

    # meta
    def meta(self, key: str) -> str | None:
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, value))

    # outbox
    def enqueue(self, dedupe: str, channel: str, message: dict) -> None:
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO outbox (dedupe, channel, message) VALUES (?,?,?)",
                            (dedupe, channel, json.dumps(message)))

    def due(self) -> list[sqlite3.Row]:
        return self.db.execute(
            "SELECT * FROM outbox WHERE sent_at IS NULL AND next_try <= ? ORDER BY id LIMIT 50", (time.time(),)).fetchall()

    def pending(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM outbox WHERE sent_at IS NULL").fetchone()[0]

    def problems(self) -> list[tuple[str, int, str]]:
        """(channel, alerts waiting, the last reason) for every channel that is refusing alerts."""
        return [tuple(r) for r in self.db.execute(
            "SELECT channel, COUNT(*), MAX(error) FROM outbox WHERE sent_at IS NULL GROUP BY channel HAVING MAX(error) IS NOT NULL")]

    def sent(self, row_id: int) -> None:
        with self.db:
            self.db.execute("UPDATE outbox SET sent_at = ?, error = NULL WHERE id = ?", (time.time(), row_id))

    def failed(self, row_id: int, attempts: int, error: str) -> None:
        delay = min(3600, 30 * 2**attempts)
        with self.db:
            self.db.execute("UPDATE outbox SET attempts = ?, next_try = ?, error = ? WHERE id = ?",
                            (attempts + 1, time.time() + delay, error, row_id))
