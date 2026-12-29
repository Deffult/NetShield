"""Sensor health: a feed that went quiet while the counters still look healthy, kept apart from one that never started."""
from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from app.services.sensor_health import classify, config
from conftest import ADMIN_PASSWORD
from e2e_support import wait_until

A = "/api/v1"


class Hook(BaseHTTPRequestHandler):
    received: list[bytes] = []

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        Hook.received.append(self.rfile.read(n))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):  # noqa: D102
        pass


@pytest.fixture()
def hook():
    """A real webhook listener: a page is something that arrived, not something the code says it sent."""
    Hook.received = []
    srv = HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/hook", Hook
    srv.shutdown()


def _svc(server: Any) -> Any:
    svc = server.app.state.svc
    svc.sensor_health_scheduler.stop()  # this file drives the sweep itself; the timer has its own test
    return svc


def _channel(server: Any, url: str) -> dict:
    st, ch, _ = server.request("POST", f"{A}/notification-channels", {"name": "soc", "kind": "webhook", "config": {"url": url}})
    assert st == 201, ch
    return ch


def _enable(server: Any, **cfg: Any) -> dict:
    st, out, _ = server.request("PATCH", f"{A}/netflow/collector", {"enabled": True, "bind_host": "127.0.0.1", "port": 0, **cfg})
    assert st == 200, out
    return out


def _send(port: int, data: bytes = b"\x00\x05" + b"\x00" * 22) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(data, ("127.0.0.1", port))


# ------------------------------------------------------------ the failure this exists for
def test_a_feed_that_was_receiving_and_went_quiet_is_stale_not_green(server, hook):
    """The counter stays large and nothing looks wrong; the only thing that knows is the last time data arrived."""
    svc = _svc(server)
    url, H = hook
    _channel(server, url)
    out = _enable(server)
    _send(out["bound_port"])
    wait_until(lambda: svc.netflow.last_datagram_at is not None)
    assert svc.netflow.counters["received"] >= 1, "the feed has to have been working for this test to mean anything"
    # an hour of silence with that counter still sitting there: exactly the state a dashboard cannot show
    svc.netflow.last_datagram_at = time.time() - 3600
    swept = svc.sweep_sensor_health()
    assert swept["states"]["netflow"] == "stale", swept
    assert svc.netflow.counters["received"] >= 1, "the counters are untouched: a stale feed is not a reset feed"
    assert H.received, "a silent feed must page; a green board with a dead collector is the failure this exists for"
    body = json.loads(H.received[0])
    assert body["event"] == "netshield.sensor" and body["incident"]["sensor"]["name"] == "netflow"
    assert body["incident"]["sensor"]["state"] == "stale" and body["incident"]["severity"] == "high"
    assert "received nothing" in body["incident"]["summary"]
    got = server.get(f"{A}/sensor-health")[1]
    assert got["worst"] == "stale" and got["stale"] == ["netflow"], got
    assert got["sensors"][0]["state"] == "stale" and got["sensors"][0]["seconds_since"] >= 3600
    assert got["alerts"] and got["alerts"][0]["name"] == "netflow" and got["alerts"][0]["alerted_at"]
    log = server.get(f"{A}/notification-log")[1]["items"]
    assert log and log[0]["kind"] == "sensor", log


def test_a_feed_that_was_never_started_is_not_stale(server, hook):
    """An off feed is not a silent one. Paging for it would teach people to ignore the page that matters."""
    svc = _svc(server)
    url, H = hook
    _channel(server, url)
    swept = svc.sweep_sensor_health()
    assert swept["states"]["netflow"] == "never_started" and swept["new_alerts"] == [], swept
    assert not H.received
    # the same verdict for a feed that is switched on but never bound, which is the other way to be never-started
    feed = {"name": "netflow", "kind": "udp_collector", "enabled": True, "running": False, "error": "",
            "last_received_at": None, "started_at": None}
    verdict = classify(feed, config({}), time.time())
    assert verdict["state"] == "never_started" and "not running" in verdict["detail"]
    got = server.get(f"{A}/sensor-health")[1]
    assert got["sensors"][0]["state"] == "never_started" and got["worst"] == "ok"


def test_started_and_nothing_yet_becomes_stale_only_after_its_window(server):
    """A feed that just came up is not late yet; one that has been up past its window with nothing is."""
    cfg = config({"stale_after_seconds": 300})
    feed = {"name": "netflow", "kind": "udp_collector", "enabled": True, "running": True, "error": "",
            "last_received_at": None, "started_at": 1_000.0}
    assert classify(feed, cfg, 1_100.0)["state"] == "started_no_data"
    assert classify(feed, cfg, 1_300.0)["state"] == "started_no_data"
    late = classify(feed, cfg, 1_301.0)
    assert late["state"] == "stale" and "nothing has arrived" in late["detail"]
    # once something has arrived the clock is that arrival, not the start: 150 s of silence inside a 300 s window is fine
    got = classify({**feed, "last_received_at": 1_250.0}, cfg, 1_400.0)
    assert got["state"] == "healthy" and got["seconds_since"] == 150


def test_one_alert_per_transition_and_a_resolution_when_data_resumes(server, hook):
    svc = _svc(server)
    url, H = hook
    _channel(server, url)
    out = _enable(server)
    _send(out["bound_port"])
    wait_until(lambda: svc.netflow.last_datagram_at is not None)
    svc.netflow.last_datagram_at = time.time() - 3600
    assert svc.sweep_sensor_health()["new_alerts"] == ["netflow"]
    again = svc.sweep_sensor_health()
    assert again["states"]["netflow"] == "stale" and again["new_alerts"] == [], "a sweep is not a reminder: one transition, one alert"
    assert len(H.received) == 1
    svc.netflow.last_datagram_at = time.time()  # data resumes
    back = svc.sweep_sensor_health()
    assert back["states"]["netflow"] == "healthy" and back["resolved"] == ["netflow"], back
    row = svc.db.one("SELECT * FROM sensor_state WHERE name='netflow'")
    assert row["alerted_at"] and row["resolved_at"] and row["resolved_at"] >= row["alerted_at"]
    assert len(H.received) == 1, "recovery is recorded, not messaged: a second page for good news trains people to ignore pages"
    assert server.get(f"{A}/sensor-health")[1]["alerts"][0]["resolved_at"]


def test_a_feed_that_cannot_bind_reads_failed_rather_than_stale(server, hook):
    """A broken feed is not a silent one, and the reason belongs in the state rather than in a page about silence."""
    svc = _svc(server)
    url, H = hook
    _channel(server, url)
    holder = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    holder.bind(("127.0.0.1", 0))
    busy = holder.getsockname()[1]
    try:
        st, body, _ = server.request("PATCH", f"{A}/netflow/collector", {"enabled": True, "bind_host": "127.0.0.1", "port": busy})
        assert st == 409, body
    finally:
        holder.close()
    swept = svc.sweep_sensor_health()
    assert swept["states"]["netflow"] == "failed", swept
    assert swept["new_alerts"] == [] and not H.received
    got = server.get(f"{A}/sensor-health")[1]
    assert got["worst"] == "failed" and got["sensors"][0]["detail"]


def test_a_zero_window_means_silence_is_not_judged_and_says_so(server, hook):
    svc = _svc(server)
    url, H = hook
    _channel(server, url)
    out = _enable(server)
    _send(out["bound_port"])
    wait_until(lambda: svc.netflow.last_datagram_at is not None)
    svc.netflow.last_datagram_at = time.time() - 10_000
    st, body, _ = server.request("PATCH", f"{A}/sensor-health", {"stale_after_seconds": 0})
    assert st == 200 and body["config"]["stale_after_seconds"] == 0, body
    swept = svc.sweep_sensor_health()
    assert swept["watched"] is False and swept["states"]["netflow"] == "unwatched" and swept["new_alerts"] == [], swept
    assert not H.received, "an operator who turned the check off does not get paged by it"
    got = server.get(f"{A}/sensor-health")[1]
    assert got["sensors"][0]["state"] == "unwatched" and got["config"]["stale_after_seconds"] == 0
    assert "not judged" in got["sensors"][0]["detail"]


def test_the_overview_carries_the_sensor_state_so_the_board_cannot_stay_green(server):
    svc = _svc(server)
    out = _enable(server)
    _send(out["bound_port"])
    wait_until(lambda: svc.netflow.last_datagram_at is not None)
    svc.netflow.last_datagram_at = time.time() - 3600
    svc.sweep_sensor_health()
    overview = server.get(f"{A}/overview")[1]
    assert overview["sensor_health"]["worst"] == "stale" and overview["sensor_health"]["stale"] == ["netflow"], overview["sensor_health"]
    assert overview["sensor_health"]["sensors"][0]["state"] == "stale"


@pytest.mark.auth
def test_the_window_is_readable_and_only_an_admin_may_change_it(server):
    """Reading the state is an operator's business at any level; deciding how long silence is allowed is not."""
    from test_auth import make_user

    server.login("admin", ADMIN_PASSWORD)
    viewer = make_user(server, "vera", "viewer")
    analyst = make_user(server, "alan", "analyst")
    assert viewer.get(f"{A}/sensor-health")[0] == 200
    assert analyst.get(f"{A}/sensor-health")[0] == 200
    st, body, _ = analyst.request("PATCH", f"{A}/sensor-health", {"stale_after_seconds": 60})
    assert st == 403, body
    st, body, _ = server.request("PATCH", f"{A}/sensor-health", {"stale_after_seconds": 60, "sweep_seconds": 30})
    assert st == 200 and body["config"] == {"stale_after_seconds": 60, "sweep_seconds": 30}, body
    log = server.get(f"{A}/audit?action=sensor_health.configure")[1]["items"]
    assert log and log[0]["action"] == "sensor_health.configure" and log[0]["actor"] == "admin", log
    # both states are in the record: what silence was judged by, and what it is judged by now
    assert log[0]["before"]["stale_after_seconds"] == 300, log[0]
    assert log[0]["detail"]["stale_after_seconds"] == 60, log[0]
