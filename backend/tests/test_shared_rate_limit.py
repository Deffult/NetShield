"""The rate-limit budget is shared across processes, not counted per process."""
from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

from app.core.ratelimit import SqliteRateLimiter

ROOT = Path(__file__).resolve().parents[1]

WORKER = textwrap.dedent("""
    import json, sys, time
    sys.path.insert(0, {backend!r})
    from app.core.ratelimit import SqliteRateLimiter
    limiter = SqliteRateLimiter({db!r}, window=60.0)
    allowed = 0
    for _ in range({attempts}):
        ok, retry = limiter.allow("ip:10.0.0.1|read", {limit})
        if ok:
            allowed += 1
        time.sleep(0.002)
    print(json.dumps({{"allowed": allowed}}))
""")


def _worker(backend: Path, db: Path, attempts: int, limit: int) -> subprocess.CompletedProcess:
    code = WORKER.format(backend=str(backend), db=str(db), attempts=attempts, limit=limit)
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)


def test_two_real_processes_share_one_budget(tmp_path):
    """Two separate interpreters, one database: the combined number allowed is the limit, not twice it."""
    import json

    db = tmp_path / "netshield.db"
    SqliteRateLimiter(db).allow("warmup", 10)  # create the table first
    first = _worker(ROOT, db, attempts=20, limit=30)
    second = _worker(ROOT, db, attempts=20, limit=30)
    assert first.returncode == 0, first.stderr[-800:]
    assert second.returncode == 0, second.stderr[-800:]
    total = json.loads(first.stdout)["allowed"] + json.loads(second.stdout)["allowed"]
    assert total == 30, f"combined budget should be the configured 30, got {total} across two processes"


def test_the_window_slides_and_expires(tmp_path):
    limiter = SqliteRateLimiter(tmp_path / "db.sqlite", window=10.0)
    base = 1_000_000.0
    for i in range(3):
        assert limiter.allow("k", 3, base + i)[0] is True
    allowed, retry = limiter.allow("k", 3, base + 3)
    assert allowed is False and retry >= 1
    assert limiter.allow("k", 3, base + 11)[0] is True
    assert limiter.prune(base + 100) >= 1


def test_the_middleware_counter_lives_in_the_database(server):
    db = server.app.state.svc.db
    store = SqliteRateLimiter(db.path, window=60.0)
    for _ in range(5):
        store.allow("ip:testclient|read", 5)
    allowed, retry = store.allow("ip:testclient|read", 5)
    assert allowed is False and retry > 0
    assert db.scalar("SELECT COUNT(*) FROM rate_limit_hits") >= 5, "hits are in the shared table, not a process dict"
