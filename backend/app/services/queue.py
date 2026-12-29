"""A durable analysis queue: jobs live in the database, a worker claims them with a lease, and a restart resumes them.

Why this exists: analysis used to run on a thread pool inside the API process. A large capture competed with request
handling, a crash lost the job silently, and there was no way to see how much work was waiting.

How it works:
* **Durable rows.** A job is a row in ``analysis_jobs``. Nothing about a job lives only in memory.
* **Claim with a lease.** A worker claims one queued job atomically (``BEGIN IMMEDIATE``: select, then update) and
  stamps ``worker`` and ``lease_until``. Two workers cannot claim the same job.
* **Heartbeat.** The worker extends its lease while it runs, so a long capture is not stolen by a second worker.
* **Resume on start.** A job whose lease has expired (the process died) goes back to ``queued`` with ``attempts + 1``,
  up to ``max_attempts``; after that it is marked ``failed`` with a reason instead of looping for ever.
* **Backpressure.** ``enqueue`` refuses when the queue is at its limit, so an operator gets a clear 429 instead of an
  ever-growing backlog.

Deliberate limits: the queue is SQLite, so it is single-host. Several worker threads in one process are supported and
tested; several *processes* on one database file are safe for claiming (the transaction serialises) but there is no
cross-process fairness guarantee, and no dead-letter queue beyond the failed status.
"""
from __future__ import annotations

import os
import socket
import threading
import time
import uuid
from typing import Any

LEASE_SECONDS = 120.0
HEARTBEAT_SECONDS = 30.0
MAX_ATTEMPTS = 3


class QueueFull(RuntimeError):
    pass


def ensure_schema(db: Any) -> None:
    cols = {r[1] for r in db.query("PRAGMA table_info(analysis_jobs)")}
    for name, ddl in (("worker", "ALTER TABLE analysis_jobs ADD COLUMN worker TEXT"),
                      ("lease_until", "ALTER TABLE analysis_jobs ADD COLUMN lease_until REAL"),
                      ("attempts", "ALTER TABLE analysis_jobs ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0"),
                      ("requeued", "ALTER TABLE analysis_jobs ADD COLUMN requeued INTEGER NOT NULL DEFAULT 0")):
        if cols and name not in cols:
            db.execute(ddl)


def depth(db: Any) -> dict[str, int]:
    rows = db.query("SELECT status, COUNT(*) AS n FROM analysis_jobs WHERE status IN ('queued','running') GROUP BY status")
    out = {"queued": 0, "running": 0}
    for r in rows:
        out[r["status"]] = int(r["n"])
    return out


def enqueue(db: Any, capture_id: int, max_queued: int) -> int:
    """Create a queued job, or refuse when the queue is full (backpressure)."""
    ensure_schema(db)
    waiting = int(db.scalar("SELECT COUNT(*) FROM analysis_jobs WHERE status='queued'") or 0)
    if max_queued and waiting >= max_queued:
        raise QueueFull(f"the analysis queue is full ({waiting} waiting, limit {max_queued}); wait for a job to finish or raise NETSHIELD_QUEUE_MAX")
    return db.execute("INSERT INTO analysis_jobs(capture_id,status,stage,created_at) VALUES (?,?,?,?)", (capture_id, "queued", "queued", time.time()))


def claim(db: Any, worker: str, lease_seconds: float = LEASE_SECONDS) -> dict[str, Any] | None:
    """Atomically claim one queued job. Returns the job row, or None when the queue is empty."""
    ensure_schema(db)
    now = time.time()
    with db.transaction() as c:
        row = c.execute("SELECT id, capture_id, attempts FROM analysis_jobs WHERE status='queued' ORDER BY id LIMIT 1").fetchone()
        if row is None:
            return None
        c.execute("UPDATE analysis_jobs SET status='running', stage='starting', worker=?, lease_until=?, started_at=COALESCE(started_at, ?) WHERE id=? AND status='queued'",
                  (worker, now + lease_seconds, now, row["id"]))
        return {"id": int(row["id"]), "capture_id": int(row["capture_id"]), "attempts": int(row["attempts"] or 0)}


def heartbeat(db: Any, job_id: int, worker: str, lease_seconds: float = LEASE_SECONDS) -> bool:
    """Extend the lease. Returns False when the job is no longer ours (cancelled, or taken after a lease expiry)."""
    now = time.time()
    db.execute("UPDATE analysis_jobs SET lease_until=? WHERE id=? AND worker=? AND status='running'", (now + lease_seconds, job_id, worker))
    row = db.one("SELECT status, worker FROM analysis_jobs WHERE id=?", (job_id,))
    # the row is still ours only if nobody else claimed it in the meantime
    return bool(row and row["status"] == "running" and row["worker"] == worker)


def recover(db: Any, max_attempts: int = MAX_ATTEMPTS) -> dict[str, int]:
    """Re-queue jobs whose worker died, or fail them once they have used their attempts."""
    ensure_schema(db)
    now = time.time()
    requeued = failed = 0
    for row in db.query("SELECT id, capture_id, attempts, worker FROM analysis_jobs WHERE status='running' AND (lease_until IS NULL OR lease_until < ?)", (now,)):
        attempts = int(row["attempts"] or 0) + 1
        if attempts >= max_attempts:
            db.execute("UPDATE analysis_jobs SET status='failed', stage='failed', attempts=?, error=?, finished_at=?, lease_until=NULL WHERE id=?",
                       (attempts, f"interrupted {attempts} times (worker {row['worker'] or 'unknown'} stopped responding); giving up", now, row["id"]))
            db.execute("UPDATE capture_sessions SET status='error', error='analysis interrupted repeatedly' WHERE id=?", (row["capture_id"],))
            failed += 1
        else:
            db.execute("UPDATE analysis_jobs SET status='queued', stage='queued', attempts=?, requeued=requeued+1, worker=NULL, lease_until=NULL, error=? WHERE id=?",
                       (attempts, f"re-queued after the previous worker stopped (attempt {attempts})", row["id"]))
            db.execute("UPDATE capture_sessions SET status='queued' WHERE id=?", (row["capture_id"],))
            requeued += 1
    if requeued or failed:
        db.audit("system", "queue.recover", "", {"requeued": requeued, "failed": failed})
    return {"requeued": requeued, "failed": failed}


def replay(db: Any, job_id: int) -> dict[str, Any]:
    """Put a failed job back in the queue with a fresh attempt count, and record that it was replayed."""
    ensure_schema(db)
    row = db.one("SELECT id, capture_id, status, attempts, requeued FROM analysis_jobs WHERE id=?", (job_id,))
    if row is None:
        raise LookupError(f"job {job_id} does not exist")
    if row["status"] != "failed":
        raise ValueError(f"job {job_id} is {row['status']}, not failed; only a failed job can be replayed")
    db.execute("UPDATE analysis_jobs SET status='queued', stage='queued', attempts=0, requeued=requeued+1, error=NULL, "
               "worker=NULL, lease_until=NULL, started_at=NULL, finished_at=NULL, progress=0 WHERE id=?", (job_id,))
    db.execute("UPDATE capture_sessions SET status='queued', error=NULL WHERE id=?", (row["capture_id"],))
    db.audit("system", "queue.replay", f"job:{job_id}", {"capture_id": row["capture_id"], "attempts_before": row["attempts"],
                                                         "replays_before": row["requeued"]})
    return {"job_id": job_id, "capture_id": row["capture_id"], "status": "queued", "replays": int(row["requeued"] or 0) + 1}


def oldest_queued_seconds(db: Any, now: float | None = None) -> float:
    """How long the oldest waiting job has been waiting: the number that turns a backlog into an alert."""
    now = now or time.time()
    oldest = db.scalar("SELECT MIN(created_at) FROM analysis_jobs WHERE status='queued'")
    return 0.0 if oldest is None else max(0.0, now - float(oldest))


class Worker:
    """One worker thread that drains the queue. Several may run in one process; each gets its own id."""

    def __init__(self, db: Any, runner: Any, name: str | None = None, poll_seconds: float = 0.2, lease_seconds: float = LEASE_SECONDS):
        self.db, self.runner = db, runner
        self.name = name or f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.poll, self.lease = poll_seconds, lease_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.processed = 0

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name=f"worker-{self.name}", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)

    def _loop(self) -> None:
        while not self._stop.is_set():
            job = claim(self.db, self.name, self.lease)
            if job is None:
                self._stop.wait(self.poll)
                continue
            self.processed += 1
            try:
                self.runner(job["id"], job["capture_id"], lambda: heartbeat(self.db, job["id"], self.name, self.lease))
            except Exception:  # the runner records its own failure; a worker must never die on one job
                import logging

                logging.getLogger("netshield.worker").exception("job %s failed in worker %s", job["id"], self.name)
            finally:
                # release the claim so the row shows who last ran it but no stale owner
                self.db.execute("UPDATE analysis_jobs SET worker=NULL, lease_until=NULL WHERE id=? AND worker=?", (job["id"], self.name))
