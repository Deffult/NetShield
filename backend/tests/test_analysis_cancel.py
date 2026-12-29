"""Cancelling an analysis has to stop the work, not just return 200.

The failure this file exists to catch is a cancel that reports success while packets are still being parsed: the endpoint
sets a flag, the caller reads "cancelled", and rows keep landing in the database. So every assertion here is about the
work, not the response - the job row reached a terminal state, the capture is not left mid-analysis, the worker has
released the job, no rows were written after the cancel, and the response agrees with the database.

The analysis is slowed deterministically by wrapping the packet stream, so a real pipeline runs over a real capture and
the cancel has a window to land in. That is the only synthetic part: everything downstream is the production path.
"""
from __future__ import annotations

import json
import time

import pytest

A = "/api/v1"


def slow_pipeline(monkeypatch, seconds_per_chunk: float = 0.01, chunk: int = 64):
    """Make the real pipeline take a few seconds, without replacing any of its logic."""
    from app.services import pipeline as pipeline_mod

    real = pipeline_mod.parse_stream

    def slow(raws, stats, **kw):
        n = 0
        for pkt in real(raws, stats, **kw):
            n += 1
            if n % chunk == 0:
                time.sleep(seconds_per_chunk)
            yield pkt

    monkeypatch.setattr(pipeline_mod, "parse_stream", slow)


def start_analysis(server, scenario_dir):
    """Upload-free path: create the capture row directly, then submit through the service (the worker's own entry)."""
    svc = server.app.state.svc
    pid = svc.db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
    src = scenario_dir / "10_mixed.pcap"
    cid = svc.db.execute(
        "INSERT INTO capture_sessions(project_id,source,name,file_path,file_size,status,created_at) VALUES(?,?,?,?,?,?,?)",
        (pid, "pcap", "cancel-me.pcap", str(src), src.stat().st_size, "uploaded", time.time()),
    )
    job_id = svc.analysis.submit(cid)
    return cid, job_id


def wait_for(server, job_id, predicate, timeout=20.0):
    svc = server.app.state.svc
    deadline = time.time() + timeout
    row = None
    while time.time() < deadline:
        row = svc.db.one("SELECT * FROM analysis_jobs WHERE id=?", (job_id,))
        if row is not None and predicate(row):
            return row
        time.sleep(0.02)
    return row


def test_cancel_stops_the_work_and_the_response_says_what_really_happened(server, scenario_dir, monkeypatch):
    svc = server.app.state.svc
    slow_pipeline(monkeypatch)
    cid, job_id = start_analysis(server, scenario_dir)
    running = wait_for(server, job_id, lambda r: r["status"] == "running")
    assert running is not None and running["status"] == "running", "the analysis never started, so there is nothing to cancel"

    st, out, _ = server.request("POST", f"{A}/analysis/{job_id}/cancel")
    assert st == 200, out
    assert out["stopped"] is True, f"the endpoint did not report a stop: {out}"
    assert out["status"] == "cancelled", out
    assert out["waited_ms"] >= 0

    # the work really stopped: the row says cancelled, the capture is not left analysing, the worker let go of the job
    row = svc.db.one("SELECT * FROM analysis_jobs WHERE id=?", (job_id,))
    assert row["status"] == "cancelled", row["status"]
    cap = svc.db.one("SELECT status FROM capture_sessions WHERE id=?", (cid,))
    assert cap["status"] == "cancelled", f"the capture was left in {cap['status']!r}"
    assert job_id not in svc.analysis._cancel, "the worker still holds a cancel entry for a finished job"

    # it stopped part-way, rather than parsing the whole file and then reporting a cancel: with the cancel check
    # disabled the parse runs to the end, which is the failure this assertion exists for
    from app.processing.pcapio import read_packets

    total_packets = sum(1 for _ in read_packets(str(scenario_dir / "10_mixed.pcap")))
    assert row["packets_processed"] < total_packets, (
        f"the job reports {row['packets_processed']} of {total_packets} packets: the parse ran to the end before the "
        f"cancel took effect"
    )

    # and nothing kept being written afterwards
    counts = lambda: (
        svc.db.scalar("SELECT COUNT(*) FROM flows WHERE capture_id=?", (cid,)),
        svc.db.scalar("SELECT COUNT(*) FROM findings WHERE capture_id=?", (cid,)),
        svc.db.scalar("SELECT COUNT(*) FROM traffic_buckets WHERE capture_id=?", (cid,)),
    )
    before = counts()
    time.sleep(1.0)
    assert counts() == before, "rows were still being written after the cancel reported the work stopped"

    # the cancellation is audited, with the outcome, not just the request
    entry = svc.db.one("SELECT actor, detail FROM audit_logs WHERE action='analysis.cancel' ORDER BY id DESC LIMIT 1")
    assert entry is not None, "a cancellation must leave an audit entry"
    detail = json.loads(entry["detail"])
    assert detail["job_id"] == job_id and detail["stopped"] is True and detail["status"] == "cancelled"


def test_the_response_agrees_with_the_database_when_the_job_finished_first(server, scenario_dir):
    """No slowed pipeline here: a small capture finishes before anyone cancels. The endpoint must say so instead of
    claiming it cancelled something."""
    svc = server.app.state.svc
    cid, job_id = start_analysis(server, scenario_dir)
    wait_for(server, job_id, lambda r: r["status"] in ("completed", "failed", "cancelled"), timeout=60)
    st, body, _ = server.request("POST", f"{A}/analysis/{job_id}/cancel")
    assert st == 409, body
    assert "not queued or running" in body["error"]["message"]
    row = svc.db.one("SELECT status FROM analysis_jobs WHERE id=?", (job_id,))
    assert row["status"] in ("completed", "failed")


def test_a_queued_job_is_cancelled_before_it_starts(server, scenario_dir):
    svc = server.app.state.svc
    cid, job_id = start_analysis(server, scenario_dir)
    st, out, _ = server.request("POST", f"{A}/analysis/{job_id}/cancel")
    assert st == 200, out
    assert out["status"] in ("cancelled", "completed"), out
    row = wait_for(server, job_id, lambda r: r["status"] not in ("queued", "running"))
    assert row["status"] == "cancelled"


def test_cancelling_a_job_that_does_not_exist_is_a_404(server):
    st, body, _ = server.request("POST", f"{A}/analysis/999999/cancel")
    assert st == 404 and body["error"]["code"] == "not_found"


def test_the_ui_offers_cancel_behind_a_confirmation(server):
    """The screen has to offer it, or the endpoint is only usable from curl."""
    from pathlib import Path

    js = (Path(__file__).resolve().parents[2] / "frontend" / "js" / "pages" / "capture.js").read_text()
    assert "/cancel`" in js, "capture.js never calls the cancel endpoint"
    assert "confirmDialog" in js and "Cancel analysis" in js, "cancelling from the UI must ask first"
    assert "out.stopped" in js, "the UI must show what actually happened, not assume the cancel worked"
