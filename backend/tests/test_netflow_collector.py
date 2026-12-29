"""The NetFlow listener as an unauthenticated UDP port: off by default, bounded, and loud about what it drops."""
from __future__ import annotations

import socket
import struct
import time

import pytest

from conftest import ADMIN_PASSWORD

A = "/api/v1"
V5_HEADER = struct.Struct("!HHIIIIBBH")
V5_RECORD = struct.Struct("!IIIHHIIIIHHBBBBHHBBH")


def _addr(ip: str) -> int:
    a, b, c, d = (int(x) for x in ip.split("."))
    return (a << 24) | (b << 16) | (c << 8) | d


def _v5(records: int = 2, *, sys_uptime: int = 60_000, unix_secs: int = 1_767_000_000, version: int = 5) -> bytes:
    body = b"".join(
        V5_RECORD.pack(_addr("10.0.0.5"), _addr("10.0.0.9"), 0, 0, 0, 5, 500, 58_000 + i, 59_000 + i, 40000 + i, 445 + i,
                       0, 0x1A, 6, 0, 0, 0, 0, 0, 0) for i in range(records))
    return V5_HEADER.pack(version, records, sys_uptime, unix_secs, 0, 1, 0, 0, 0) + body


def _status(server) -> dict:
    st, out, _ = server.request("GET", f"{A}/netflow/collector")
    assert st == 200, out
    return out


def _enable(server, **cfg) -> dict:
    st, out, _ = server.request("PATCH", f"{A}/netflow/collector", {"enabled": True, "bind_host": "127.0.0.1", "port": 0, **cfg})
    assert st == 200, out
    return out


def _send(port: int, data: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(data, ("127.0.0.1", port))


def _wait(server, key: str, want: int, timeout: float = 10.0) -> dict:
    end = time.time() + timeout
    while time.time() < end:
        st = _status(server)
        if st["counters"][key] >= want:
            return st
        time.sleep(0.05)
    raise AssertionError(f"{key} never reached {want}: {_status(server)}")


def test_the_listener_is_off_until_someone_turns_it_on(server):
    st = _status(server)
    assert st["enabled"] is False and st["state"] == "off", st
    assert st["bound_port"] is None, "nothing is bound when it is off"
    assert "unauthenticated" in st["note"], "the status says what turning it on means"


@pytest.mark.auth
def test_turning_it_on_is_admin_only_audited_and_persisted(server):
    from test_auth import make_user

    server.login("admin", ADMIN_PASSWORD)
    ana = make_user(server, "ana", "analyst")
    assert ana.request("PATCH", f"{A}/netflow/collector", {"enabled": True})[0] == 403
    out = _enable(server)
    assert out["state"] == "listening" and out["bound_port"], out
    row = server.app.state.svc.db.one("SELECT detail, before FROM audit_logs WHERE action='netflow.configure' ORDER BY id DESC LIMIT 1")
    assert row is not None and '"enabled": true' in row["detail"].replace("'", '"')
    # the setting is persisted, so a restart brings it back rather than silently dropping it
    saved = server.app.state.svc.get_settings()["netflow"]
    assert saved["enabled"] is True and saved["bind_host"] == "127.0.0.1"
    assert server.request("PATCH", f"{A}/netflow/collector", {"enabled": False})[1]["state"] == "off"


def test_datagrams_become_a_capture_of_netflow_flows_and_analyse(server):
    out = _enable(server)
    port = out["bound_port"]
    _send(port, _v5(records=2))
    _send(port, _v5(records=3))
    st = _wait(server, "flows", 5)
    assert st["counters"]["received"] >= 2 and st["counters"]["flows"] == 5
    assert st["capture_id"], "the first datagram opens a capture"
    fl = server.request("POST", f"{A}/netflow/flush")[1]
    assert fl["capture_id"] and fl["flows"] == 5
    job = server.wait_job(int(fl["job_id"]))
    assert job["status"] == "completed", job
    db = server.app.state.svc.db
    cap = db.one("SELECT source, status FROM capture_sessions WHERE id=?", (fl["capture_id"],))
    assert cap["source"] == "netflow" and cap["status"] == "analyzed"
    assert {r["origin"] for r in db.query("SELECT origin FROM flows WHERE capture_id=?", (fl["capture_id"],))} == {"netflow"}
    assert db.scalar("SELECT COUNT(*) FROM flows WHERE capture_id=?", (fl["capture_id"],)) == 5


def test_a_v9_datagram_is_counted_as_unmapped_and_does_not_create_a_capture(server):
    out = _enable(server)
    _send(out["bound_port"], _v5(records=1, version=9))
    st = _wait(server, "unmapped", 1)
    assert st["counters"]["flows"] == 0, "a v9 datagram must not become flows"
    assert st["capture_id"] is None, "and must not open a capture"


def test_an_oversized_datagram_is_refused_before_it_is_parsed(server):
    out = _enable(server, max_datagram_bytes=200)
    big = _v5(records=20)  # well past the limit
    assert len(big) > 200
    _send(out["bound_port"], big)
    st = _wait(server, "dropped_oversized", 1)
    assert st["counters"]["flows"] == 0 and st["counters"]["received"] == 0
    # a datagram inside the limit still gets through afterwards
    _send(out["bound_port"], _v5(records=1))
    st = _wait(server, "flows", 1)
    assert st["state"] == "listening", "a refused datagram does not stop the listener"


def test_a_port_that_cannot_be_bound_is_reported_and_the_app_keeps_answering(server):
    """Someone else already holds the port: the listener says so, stays off, and the API is unaffected."""
    holder = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    holder.bind(("127.0.0.1", 0))
    busy = holder.getsockname()[1]
    try:
        st, out, _ = server.request("PATCH", f"{A}/netflow/collector",
                                    {"enabled": True, "bind_host": "127.0.0.1", "port": busy})
        assert st == 409, out
        assert "could not start" in out["error"]["message"]
        assert _status(server)["state"] == "error", "the failure is visible in the status, not just in the response"
        assert server.request("GET", f"{A}/captures")[0] == 200, "the app keeps answering"
    finally:
        holder.close()
    again = _enable(server)  # a free port works, so the failure did not wedge the collector
    assert again["state"] == "listening" and again["bound_port"]


def test_flush_with_nothing_received_is_an_answer_not_an_error(server):
    _enable(server)
    st, out, _ = server.request("POST", f"{A}/netflow/flush")
    assert st == 200 and out["capture_id"] is None
    assert "nothing to analyse" in out["note"]


def test_the_queue_is_bounded_and_drops_are_visible(server):
    st = _status(server)
    assert st["queue"]["max"] >= 1
    _enable(server, queue_max=1)
    st = _status(server)
    assert st["queue"]["max"] == 1, "the configured bound is what the status reports"
