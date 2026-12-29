"""The scheduled retention job: fires once per interval, does nothing when disabled, and does nothing when no policy is on."""
from __future__ import annotations

import time
from pathlib import Path

from app.services.scheduler import RetentionScheduler, policies_are_off

A = "/api/v1"
DAY = 86400.0


class Clock:
    def __init__(self, now: float = 1_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


def _scheduler(server, interval: float, clock: Clock | None = None) -> RetentionScheduler:
    svc = server.app.state.svc
    return RetentionScheduler(svc.retention_apply, lambda: svc.get_settings()["retention"], interval, poll_seconds=0.02,
                              clock=clock or Clock())


def _old_capture(server, scenario_dir: Path) -> int:
    db = server.app.state.svc.db
    st, cap, _ = server.upload(f"{A}/captures/upload", (scenario_dir / "02_port_scan.pcap").read_bytes(), "scan.pcap", {"auto_analyze": "false"})
    assert st == 201, cap
    db.execute("UPDATE capture_sessions SET created_at=? WHERE id=?", (time.time() - 40 * DAY, cap["id"]))
    return int(cap["id"])


def test_disabled_means_no_work_at_all(server, scenario_dir):
    cid = _old_capture(server, scenario_dir)
    server.app.state.svc.save_settings({"retention": {"captures": {"days": 30}}})
    s = _scheduler(server, interval=0)
    assert s.enabled is False
    assert s.tick() is None and s.runs == 0
    s.start()  # starting a disabled scheduler starts no thread
    assert s._thread is None
    assert server.app.state.svc.db.scalar("SELECT COUNT(*) FROM capture_sessions WHERE id=?", (cid,)) == 1


def test_every_policy_off_does_no_work_and_is_recognised(server):
    svc = server.app.state.svc
    svc.save_settings({"retention": {"captures": {"days": 0}, "findings": {"days": 0}}})
    assert policies_are_off(svc.get_settings()["retention"]) is True
    s = _scheduler(server, interval=3600)
    assert s.tick() is None and s.runs == 0
    svc.save_settings({"retention": {"captures": {"days": 30}}})
    assert policies_are_off(svc.get_settings()["retention"]) is False


def test_it_fires_once_per_interval_and_not_twice_in_one(server, scenario_dir):
    cid = _old_capture(server, scenario_dir)
    svc = server.app.state.svc
    svc.save_settings({"retention": {"captures": {"days": 30}}})
    clock = Clock()
    s = _scheduler(server, interval=3600, clock=clock)
    first = s.tick()
    assert first is not None and first["removed"]["captures"] == 1
    assert svc.db.scalar("SELECT COUNT(*) FROM capture_sessions WHERE id=?", (cid,)) == 0
    # half an interval later: nothing to do, and it must not run again
    clock.now += 1800
    assert s.tick() is None and s.runs == 1
    # the next interval: due again (nothing left to delete, but it did run)
    clock.now += 1800
    again = s.tick()
    assert again is not None and s.runs == 2


def test_the_timer_thread_actually_fires(server, scenario_dir):
    """Not a tick() call: a real thread, started and stopped, doing the work on its own."""
    _old_capture(server, scenario_dir)
    svc = server.app.state.svc
    svc.save_settings({"retention": {"captures": {"days": 30}}})
    s = _scheduler(server, interval=0.2)
    s.poll = 0.02
    s.start()
    try:
        deadline = time.time() + 5
        while time.time() < deadline and s.runs == 0:
            time.sleep(0.02)
    finally:
        s.stop()
    assert s.runs >= 1, "the scheduler thread never ran the purge"
    assert svc.db.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='retention.apply'") >= 1
    assert s._thread is not None and not s._thread.is_alive()
