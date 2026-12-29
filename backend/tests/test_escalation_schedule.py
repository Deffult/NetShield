"""The escalation sweep on its own timer: a step fires with no request in flight, and a second sweep cannot page twice.

These tests go through the scheduler rather than `POST /escalation/sweep`, because the failure that matters is escalation
that only happens when someone opens the board. Nothing in this file calls the sweep endpoint.
"""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from conftest import ADMIN_PASSWORD

A = "/api/v1"


class Receiver(BaseHTTPRequestHandler):
    """A real webhook listener, so a delivery is something that arrived rather than something the code says it did."""

    posts: list[bytes] = []

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        Receiver.posts.append(self.rfile.read(n))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):  # noqa: D102
        pass


@pytest.fixture()
def receiver():
    Receiver.posts = []
    srv = HTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/page", Receiver
    srv.shutdown()


def _db(server) -> Any:
    return server.app.state.svc.db


def _incident(server, scenario_dir) -> int:
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    assert job["status"] == "completed"
    st, out, _ = server.request("GET", f"{A}/incidents")
    assert st == 200 and out["items"], out
    return int(out["items"][0]["id"])


def _due_now(server, iid: int) -> str:
    """Back-date the incident ten minutes so a one-minute step is due on the real clock, and return its severity."""
    db = _db(server)
    db.execute("UPDATE incidents SET created_at=? WHERE id=?", (time.time() - 600, iid))
    return str(db.one("SELECT severity FROM incidents WHERE id=?", (iid,))["severity"])


def _channel(server, url: str) -> int:
    st, ch, _ = server.request("POST", f"{A}/notification-channels",
                               {"name": "on-call", "kind": "webhook", "config": {"url": url}, "min_risk": 0})
    assert st == 201, ch
    return int(ch["id"])


def _step(server, severity: str, channel: int, after_minutes: int = 1) -> None:
    st, out, _ = server.request("PUT", f"{A}/escalation/policies",
                                {"steps": [{"severity": severity, "after_minutes": after_minutes, "channel_id": channel}]})
    assert st == 200, out


def _setup(server, scenario_dir, url: str) -> tuple[int, int]:
    iid = _incident(server, scenario_dir)
    severity = _due_now(server, iid)
    if severity == "info":
        pytest.skip("the scenario produced an info incident, which has no escalation by default")
    channel = _channel(server, url)
    _step(server, severity, channel)
    return iid, channel


def _timer(server, interval: float, poll: float = 0.02):
    from app.services.scheduler import EscalationScheduler

    svc = server.app.state.svc
    return EscalationScheduler(svc.sweep_escalations, svc._has_escalation_steps, interval_seconds=interval, poll_seconds=poll)


def test_the_app_starts_the_sweep_timer_on_a_short_interval(server):
    """On by default and actually running: escalation that waits for someone to open the board is not escalation."""
    svc = server.app.state.svc
    s = svc.escalation_scheduler
    assert s.enabled is True and s.interval == 60, "the sweep timer is on, every minute, without being asked for"
    assert s._thread is not None and s._thread.is_alive(), "the sweep timer has to be running, not just configured"
    st, out, _ = server.request("GET", f"{A}/settings")
    assert st == 200 and out["escalation_sweep_seconds"] == 60


def test_a_step_fires_on_the_timer_with_no_request_in_flight(server, scenario_dir, receiver):
    """The whole point: nobody calls an endpoint, the process is just running, and the page goes out."""
    url, rec = receiver
    iid, _ = _setup(server, scenario_dir, url)

    timer = _timer(server, interval=0.2)
    timer.start()
    try:
        deadline = time.time() + 15
        while time.time() < deadline and not rec.posts:
            time.sleep(0.02)
        # let it tick several more intervals while we are here: the claim must stop a second page
        time.sleep(0.5)
    finally:
        timer.stop()

    assert timer.runs >= 1, "the timer never ran the sweep"
    assert rec.posts, "the channel was never paged, and no HTTP request asked for a sweep"
    body = json.loads(rec.posts[0])
    assert body["event"] == "netshield.escalation" and body["incident"]["id"] == iid, body
    assert len(rec.posts) == 1, "one step means one page, however many times the timer ticks"

    rows = _db(server).query("SELECT * FROM escalation_events WHERE incident_id=?", (iid,))
    assert len(rows) == 1 and rows[0]["outcome"] == "delivered", rows
    assert rows[0]["fired_at"] >= time.time() - 30, "the step fired on the real clock, not on a supplied one"
    # fired by the process, not by a person: the audit entry's actor is the system, and no user called the sweep
    actors = {r["actor"] for r in _db(server).query("SELECT actor FROM audit_logs WHERE action='escalation.fired'")}
    assert actors == {"system"}, actors


def test_two_processes_sweeping_at_the_same_moment_page_once(server, scenario_dir, receiver):
    """Every process runs its own timer. The claim on (incident, step) is what keeps it to one page."""
    url, rec = receiver
    iid, _ = _setup(server, scenario_dir, url)

    first, second = _timer(server, interval=60), _timer(server, interval=60)
    a = first.tick()
    b = second.tick()
    assert a is not None and a["fired"] and a["fired"][0]["outcome"] == "delivered", a
    assert b is not None and b["fired"] == [], f"the second sweep must not page again: {b}"
    assert len(rec.posts) == 1
    assert len(_db(server).query("SELECT id FROM escalation_events WHERE incident_id=?", (iid,))) == 1


def test_a_step_that_came_due_during_an_outage_fires_on_the_next_tick(server, scenario_dir, receiver):
    """The process was down when the step came due. The next tick catches up rather than skipping over it."""
    url, rec = receiver
    iid = _incident(server, scenario_dir)
    severity = _db(server).one("SELECT severity FROM incidents WHERE id=?", (iid,))["severity"]
    if severity == "info":
        pytest.skip("the scenario produced an info incident, which has no escalation by default")
    _db(server).execute("UPDATE incidents SET created_at=? WHERE id=?", (time.time() - 3 * 86400, iid))
    channel = _channel(server, url)
    _step(server, severity, channel)

    timer = _timer(server, interval=60)
    out = timer.tick()
    assert out is not None and out["fired"] and out["fired"][0]["outcome"] == "delivered", out
    assert len(rec.posts) == 1
    rows = _db(server).query("SELECT outcome FROM escalation_events WHERE incident_id=?", (iid,))
    assert [r["outcome"] for r in rows] == ["delivered"], "one late step, not a burst of them"


def test_more_incidents_than_one_sweep_examines_still_escalate(server, scenario_dir, receiver):
    """A sweep that only ever re-reads the oldest incidents would silently stop escalating the newest ones."""
    from app.services import escalation as esc_svc

    url, rec = receiver
    first = _incident(server, scenario_dir)
    second = _incident(server, scenario_dir)
    assert first != second, "two captures should give two incidents"
    db = _db(server)
    ids = [first, second]
    severities = {int(i): str(db.one("SELECT severity FROM incidents WHERE id=?", (i,))["severity"]) for i in ids}
    if "info" in severities.values():
        pytest.skip("one of the scenarios produced an info incident, which has no escalation by default")
    db.execute("UPDATE incidents SET created_at=? WHERE id IN (?,?)", (time.time() - 600, *ids))
    channel = _channel(server, url)
    for severity in set(severities.values()):
        _step(server, severity, channel)

    svc = server.app.state.svc
    timer = _timer(server, interval=60)
    timer._run = lambda: esc_svc.sweep(svc.db, svc.notifier, limit=1)  # the timer, one incident at a time
    first_sweep = timer.tick()
    assert first_sweep and first_sweep["fired"] and len(first_sweep["fired"]) == 1
    # the next interval, on the timer's own clock
    second_sweep = timer.tick(now=timer.last_run + timer.interval)
    assert second_sweep and second_sweep["fired"], "the second sweep must reach the incident the first one did not"
    assert {r["incident_id"] for r in db.query("SELECT incident_id FROM escalation_events")} == set(ids)
    assert len(rec.posts) == 2


def test_the_timer_does_nothing_while_no_step_is_configured(server, receiver):
    """A timer that churns - or writes an empty record - every interval is noise. It says there is nothing to do."""
    timer = _timer(server, interval=0.2)
    assert timer.tick() is None and timer.runs == 0
    timer.start()
    try:
        time.sleep(0.4)
    finally:
        timer.stop()
    assert timer.runs == 0
    assert _db(server).scalar("SELECT COUNT(*) FROM escalation_events") == 0


@pytest.mark.auth
def test_the_cadence_is_admin_only_validated_audited_and_applied_without_a_restart(server):
    from test_auth import make_user

    server.login("admin", ADMIN_PASSWORD)
    ana = make_user(server, "ana", "analyst")
    assert ana.request("PATCH", f"{A}/settings", {"escalation_sweep_seconds": 30})[0] == 403

    st, out, _ = server.request("PATCH", f"{A}/settings", {"escalation_sweep_seconds": 2})
    assert st == 422, f"2 s would hammer the channels; 0 or at least 5: {out}"

    st, out, _ = server.request("PATCH", f"{A}/settings", {"escalation_sweep_seconds": 30})
    assert st == 200 and out["escalation_sweep_seconds"] == 30
    svc = server.app.state.svc
    assert svc.escalation_scheduler.interval == 30, "the running timer picked up the new cadence"
    assert svc.escalation_scheduler.enabled and svc.escalation_scheduler._thread.is_alive()

    rows = _db(server).query("SELECT detail FROM audit_logs WHERE action='settings.update' ORDER BY id")
    assert rows and json.loads(rows[-1]["detail"])["escalation_sweep_seconds"] == 30, "the change is recorded"

    st, out, _ = server.request("PATCH", f"{A}/settings", {"escalation_sweep_seconds": 0})
    assert st == 200 and out["escalation_sweep_seconds"] == 0
    assert svc.escalation_scheduler.enabled is False
    assert svc.escalation_scheduler._thread is None, "turning it off stops the thread instead of leaving it polling"
    assert svc.escalation_scheduler.tick() is None
