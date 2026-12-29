"""A rate-limit counter store that several processes can share.

The limiter used to keep its hits in a dict inside the process, so N workers each got their own budget: four workers
meant four times the configured limit, and a restart reset every counter. This stores the hits in the database that every
process already shares, so one budget is enforced across all of them.

The window is a true sliding window (individual hit timestamps), not a fixed bucket, so a caller cannot get two full
budgets by straddling a minute boundary. Rows for a key are pruned as they age out, and the check-and-insert runs inside
one BEGIN IMMEDIATE transaction, so two processes cannot both take the last slot.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path

DDL = """
CREATE TABLE IF NOT EXISTS rate_limit_hits (
  key TEXT NOT NULL,
  ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_rate_limit_key_ts ON rate_limit_hits(key, ts);
"""


class SqliteRateLimiter:
    """Sliding-window counters in SQLite. One instance per process; any number of processes may share the file."""

    def __init__(self, path: str | Path, window: float = 60.0):
        self.path = str(path)
        self.window = float(window)
        self._local = threading.local()
        self._init_lock = threading.Lock()
        self._ready = False

    def _conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30, isolation_level=None)
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=30000")
            self._local.conn = c
            with self._init_lock:
                if not self._ready:
                    c.executescript(DDL)
                    self._ready = True
        return c

    def allow(self, key: str, limit: int, now: float | None = None) -> tuple[bool, int]:
        """Count one hit for ``key``. Returns (allowed, retry_after_seconds)."""
        if limit <= 0:
            return True, 0
        now = time.time() if now is None else now
        cutoff = now - self.window
        c = self._conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            c.execute("DELETE FROM rate_limit_hits WHERE key=? AND ts<=?", (key, cutoff))
            row = c.execute("SELECT COUNT(*) AS n, MIN(ts) AS oldest FROM rate_limit_hits WHERE key=?", (key,)).fetchone()
            count, oldest = int(row[0]), row[1]
            if count >= limit:
                c.execute("COMMIT")
                return False, max(1, int(self.window - (now - float(oldest))) + 1)
            c.execute("INSERT INTO rate_limit_hits(key, ts) VALUES (?,?)", (key, now))
            c.execute("COMMIT")
            return True, 0
        except BaseException:
            c.execute("ROLLBACK")
            raise

    def prune(self, now: float | None = None) -> int:
        """Drop every expired hit, so the table cannot grow without bound."""
        now = time.time() if now is None else now
        cur = self._conn().execute("DELETE FROM rate_limit_hits WHERE ts<=?", (now - self.window,))
        return int(cur.rowcount or 0)
