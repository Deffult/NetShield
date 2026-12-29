"""The daemons: work that has to happen with no request in flight, and the loops that must survive a bad iteration.

A timer that only runs when someone calls the endpoint is not a timer, and a loop that dies on one error is the failure
that matters: the board stays green and nothing says why. These tests drive the real threads on the real app.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from e2e_support import wait_until

A = "/api/v1"


def _svc(server: Any) -> Any:
    return server.app.state.svc


# ------------------------------------------------------------ the hunt runner
def test_the_hunt_runner_advances_a_hunt_with_no_request_in_flight(server, scenario_dir: Path):
    """A hunt created through the API must finish because a daemon walked it, not because someone asked."""
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    svc = _svc(server)
    svc.hunts.stop()  # nothing may walk the hunt yet
    st, hunt, _ = server.request("POST", f"{A}/hunts", {"value": "203.0.113.9", "note": "daemon test"})
    assert st == 201, hunt
    assert svc.db.one("SELECT status FROM hunts WHERE id=?", (hunt["id"],))["status"] == "pending"
    svc.hunts.start()
    wait_until(lambda: svc.db.one("SELECT status FROM hunts WHERE id=?", (hunt["id"],))["status"] == "completed",
               timeout=20, what="the hunt runner to finish the hunt")
    got = server.get(f"{A}/hunts/{hunt['id']}")[1]
    assert got["hunt"]["captures_done"] >= 1 and got["hunt"]["captures_total"] >= 1, got["hunt"]
    assert svc.hunts.batches >= 1
    svc.hunts.stop()


def test_one_bad_hunt_does_not_stop_the_runner_or_the_others(server, scenario_dir: Path):
    """A hunt that cannot run is failed with its reason; the rest of the batch still runs, and the loop is still usable."""
    server.analyze_file(scenario_dir / "02_port_scan.pcap")  # the scope has to hold a capture, or neither hunt walks anything
    svc = _svc(server)
    svc.hunts.stop()
    now = time.time()
    good = svc.db.execute("INSERT INTO hunts(kind,value,created_by,scope_projects,status,created_at) VALUES ('ip','203.0.113.9','system','[1]','pending',?)", (now,))
    bad = svc.db.execute("INSERT INTO hunts(kind,value,created_by,scope_projects,status,created_at) VALUES ('bogus','not-a-network','system','[1]','pending',?)", (now,))
    assert svc.hunts.tick() >= 1, "the good hunt ran; the bad one did not stop it"
    failed = svc.db.one("SELECT status, error FROM hunts WHERE id=?", (bad,))
    assert failed["status"] == "failed" and failed["error"], failed
    assert svc.db.one("SELECT status FROM hunts WHERE id=?", (good,))["status"] == "completed"
    assert svc.hunts.tick() == 0, "nothing is pending any more, and the runner is still callable"


def test_the_hunt_runner_stops_cleanly_and_stops_working(server):
    svc = _svc(server)
    svc.hunts.start()
    assert svc.hunts._thread is not None and svc.hunts._thread.is_alive()
    svc.hunts.stop()
    assert not svc.hunts._thread.is_alive(), "stop() must join the thread, not just set a flag"
    before = svc.hunts.batches
    time.sleep(0.3)
    assert svc.hunts.batches == before, "a stopped runner keeps working"


def test_the_hunt_runner_survives_a_failing_iteration(server, monkeypatch):
    """The loop's own try/except is what keeps one exception from ending every future hunt."""
    svc = _svc(server)
    runner = svc.hunts
    runner.stop()
    real, calls = runner.tick, {"n": 0}

    def flaky() -> int:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("tick exploded")
        return real()

    monkeypatch.setattr(runner, "tick", flaky)
    runner.poll = 0.05
    runner.start()
    wait_until(lambda: calls["n"] >= 3, timeout=10, what="the loop to keep ticking after a failed iteration")
    runner.stop()


# ------------------------------------------------------------ the sensor-health timer
def test_the_sensor_timer_is_idle_when_silence_is_not_judged_and_picks_up_a_new_cadence(server):
    svc = _svc(server)
    timer = svc.sensor_health_scheduler
    timer.stop()
    st, body, _ = server.request("PATCH", f"{A}/sensor-health", {"stale_after_seconds": 0, "sweep_seconds": 30})
    assert st == 200, body
    assert timer.interval == 30, "the running timer picked up the new cadence without a restart"
    assert timer.anything_to_do() is False, "an operator who turned the check off does not get it run"
    timer.last_run = None
    runs = timer.runs
    assert timer.tick() is None and timer.runs == runs
    server.request("PATCH", f"{A}/sensor-health", {"stale_after_seconds": 60})
    assert timer.anything_to_do() is True
    timer.last_run = None
    out = timer.tick()
    assert out is not None and timer.runs == runs + 1, out
    assert out["states"]["netflow"] == "never_started", out


def test_the_sensor_timer_survives_a_failing_sweep(server, monkeypatch):
    """A sweep that raises is logged and the timer keeps its cadence: a timer that stops on one error is the failure."""
    from app.services import sensor_health

    svc = _svc(server)
    timer = svc.sensor_health_scheduler
    timer.stop()
    real = sensor_health.sweep

    def boom(*a: Any, **k: Any) -> dict:
        raise RuntimeError("sweep exploded")

    monkeypatch.setattr(sensor_health, "sweep", boom)
    timer.poll, timer.last_run = 0.05, None
    timer.start()
    wait_until(lambda: timer.last_error is not None, timeout=10, what="the timer to record the failure")
    assert "sweep exploded" in timer.last_error
    monkeypatch.setattr(sensor_health, "sweep", real)
    timer.last_run = None
    wait_until(lambda: timer.runs >= 1, timeout=10, what="the timer to keep going after a failed sweep")
    timer.stop()
