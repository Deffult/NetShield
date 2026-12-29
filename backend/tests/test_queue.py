"""The durable analysis queue: exclusive claim, lease and heartbeat, resume after a restart, and backpressure."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from app.core.config import Settings
from app.services import queue as job_queue

A = "/api/v1"


def _db(server):
    return server.app.state.svc.db


def _capture(server, scenario_dir: Path, name: str = "01_normal_browsing.pcap") -> int:
    st, cap, _ = server.upload(f"{A}/captures/upload", (scenario_dir / name).read_bytes(), name, {"auto_analyze": "false"})
    assert st == 201, cap
    return int(cap["id"])


def test_two_workers_cannot_claim_the_same_job(server, scenario_dir):
    db = _db(server)
    for _ in range(2):
        job_queue.enqueue(db, _capture(server, scenario_dir), 100)
    first = job_queue.claim(db, "worker-a")
    second = job_queue.claim(db, "worker-b")
    assert first and second and first["id"] != second["id"]
    assert job_queue.claim(db, "worker-c") is None, "nothing is left to claim"


def test_a_claim_records_a_lease_and_the_heartbeat_extends_it(server, scenario_dir):
    db = _db(server)
    job_queue.enqueue(db, _capture(server, scenario_dir), 100)
    job = job_queue.claim(db, "worker-a", lease_seconds=5)
    row = db.one("SELECT worker, lease_until, status FROM analysis_jobs WHERE id=?", (job["id"],))
    assert row["worker"] == "worker-a" and row["status"] == "running"
    assert row["lease_until"] > time.time()
    before = row["lease_until"]
    assert job_queue.heartbeat(db, job["id"], "worker-a", lease_seconds=60) is True
    after = db.scalar("SELECT lease_until FROM analysis_jobs WHERE id=?", (job["id"],))
    assert after > before


def test_a_dead_workers_job_is_requeued_and_then_failed_after_its_attempts(server, scenario_dir):
    db = _db(server)
    cap = _capture(server, scenario_dir)
    job_id = job_queue.enqueue(db, cap, 100)
    job_queue.claim(db, "worker-dead", lease_seconds=0.01)
    time.sleep(0.05)  # the lease is now in the past: the worker stopped responding
    out = job_queue.recover(db, max_attempts=2)
    assert out["requeued"] == 1 and out["failed"] == 0
    row = db.one("SELECT status, attempts, requeued, error FROM analysis_jobs WHERE id=?", (job_id,))
    assert row["status"] == "queued" and row["attempts"] == 1 and row["requeued"] == 1
    assert "re-queued" in row["error"]
    # claim it again, kill the worker again: now it has used its attempts and must fail with a reason
    job_queue.claim(db, "worker-dead-2", lease_seconds=0.01)
    time.sleep(0.05)
    out2 = job_queue.recover(db, max_attempts=2)
    assert out2["failed"] == 1
    row = db.one("SELECT status, error FROM analysis_jobs WHERE id=?", (job_id,))
    assert row["status"] == "failed" and "giving up" in row["error"]


def test_a_queued_job_survives_a_restart_and_is_resumed_by_the_new_worker(server, scenario_dir):
    """The whole point: a job left queued or running by a stopped process is picked up by the next one."""
    db = _db(server)
    cap = _capture(server, scenario_dir)
    job_id = job_queue.enqueue(db, cap, 100)
    job_queue.claim(db, "worker-from-the-previous-run", lease_seconds=0.01)
    time.sleep(0.05)
    svc = server.app.state.svc
    svc._recover_jobs()  # what startup does
    assert db.scalar("SELECT status FROM analysis_jobs WHERE id=?", (job_id,)) == "queued"
    st, done, _ = server.request("POST", f"{A}/analysis/{job_id}/start")
    assert st in (202, 409)
    job = server.wait_job(job_id, timeout=90)
    assert job["status"] == "completed", job


def test_backpressure_refuses_a_submission_when_the_queue_is_full(server, scenario_dir):
    db = _db(server)
    svc = server.app.state.svc
    filler = _capture(server, scenario_dir)
    waiting = _capture(server, scenario_dir, "02_port_scan.pcap")
    object.__setattr__(svc.settings, "queue_max", 1)
    job_queue.enqueue(db, filler, 1)  # one job already waiting: the limit is reached
    st, body, _ = server.request("POST", f"{A}/analysis/{waiting}/start")
    assert st == 429 and body["error"]["code"] == "queue_full", body
    assert "queue is full" in body["error"]["message"]


def test_the_queue_depth_is_reported(server, scenario_dir):
    db = _db(server)
    job_queue.enqueue(db, _capture(server, scenario_dir), 100)
    depth = job_queue.depth(db)
    assert depth["queued"] == 1 and depth["running"] == 0


def test_a_worker_drains_a_job_end_to_end(server, scenario_dir):
    """A real Worker thread claims the job and the analysis completes through the normal pipeline."""
    db = _db(server)
    svc = server.app.state.svc
    cap = _capture(server, scenario_dir, "02_port_scan.pcap")
    job_id = job_queue.enqueue(db, cap, 100)
    w = job_queue.Worker(db, svc.analysis.run_job, name="test-worker", poll_seconds=0.05)
    w.start()
    try:
        job = server.wait_job(job_id, timeout=90)
    finally:
        w.stop()
    assert job["status"] == "completed", job
    assert w.processed >= 1
    assert db.scalar("SELECT worker FROM analysis_jobs WHERE id=?", (job_id,)) is None, "the claim is released when the job ends"
    st, findings, _ = server.request("GET", f"{A}/findings?capture_id={cap}")
    assert findings["total"] > 0


def test_a_failed_job_can_be_replayed_with_a_fresh_attempt_count(server, scenario_dir):
    """Replay is the missing half of failing a job: an operator can put it back without editing the database."""
    db = _db(server)
    cap = _capture(server, scenario_dir)
    job_id = job_queue.enqueue(db, cap, 100)
    db.execute("UPDATE analysis_jobs SET status='failed', attempts=3, error='interrupted 3 times' WHERE id=?", (job_id,))
    out = job_queue.replay(db, job_id)
    assert out == {"job_id": job_id, "capture_id": cap, "status": "queued", "replays": 1}
    row = db.one("SELECT status, attempts, requeued, error, worker, lease_until FROM analysis_jobs WHERE id=?", (job_id,))
    assert row["status"] == "queued" and row["attempts"] == 0 and row["requeued"] == 1
    assert row["error"] is None and row["worker"] is None and row["lease_until"] is None
    assert db.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='queue.replay' AND target=?", (f"job:{job_id}",)) == 1
    # and it really runs again
    w = job_queue.Worker(db, server.app.state.svc.analysis.run_job, name="replay-worker", poll_seconds=0.05)
    w.start()
    try:
        job = server.wait_job(job_id, timeout=90)
    finally:
        w.stop()
    assert job["status"] == "completed", job


def test_only_a_failed_job_can_be_replayed(server, scenario_dir):
    db = _db(server)
    cap = _capture(server, scenario_dir)
    job_id = job_queue.enqueue(db, cap, 100)
    with pytest.raises(ValueError):
        job_queue.replay(db, job_id)  # still queued
    st, body, _ = server.request("POST", f"{A}/analysis/{job_id}/replay")
    assert st == 409 and "not failed" in body["error"]["message"]
    st, _, _ = server.request("POST", f"{A}/analysis/999999/replay")
    assert st == 404


def test_replay_through_the_api_requeues_and_audits(server, scenario_dir):
    db = _db(server)
    cap = _capture(server, scenario_dir)
    job_id = job_queue.enqueue(db, cap, 100)
    db.execute("UPDATE analysis_jobs SET status='failed', attempts=3, error='giving up' WHERE id=?", (job_id,))
    st, out, _ = server.request("POST", f"{A}/analysis/{job_id}/replay")
    assert st == 200 and out["status"] == "queued", out
    assert db.scalar("SELECT status FROM analysis_jobs WHERE id=?", (job_id,)) == "queued"


def test_queue_depth_and_oldest_wait_are_prometheus_series(server, scenario_dir):
    db = _db(server)
    job_id = job_queue.enqueue(db, _capture(server, scenario_dir), 100)
    db.execute("UPDATE analysis_jobs SET created_at=? WHERE id=?", (time.time() - 120, job_id))
    job_queue.claim(db, "metric-worker")  # one running
    job_queue.enqueue(db, _capture(server, scenario_dir, "01_normal_browsing.pcap"), 100)  # one queued
    assert job_queue.depth(db) == {"queued": 1, "running": 1}
    assert job_queue.oldest_queued_seconds(db) >= 0
    st, body, _ = server.request("GET", "/api/v1/metrics")
    body = body.decode() if isinstance(body, bytes) else body
    assert st == 200, body
    assert 'netshield_analysis_queue_depth{state="queued"} 1' in body
    assert 'netshield_analysis_queue_depth{state="running"} 1' in body
    assert "netshield_analysis_queue_oldest_waiting_seconds" in body
    assert "netshield_analysis_queue_failed 0" in body
