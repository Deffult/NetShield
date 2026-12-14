"""Live capture: validation, permission errors, loopback capture, start/stop, graceful shutdown, privilege separation."""
from __future__ import annotations

import json
import os
import socket
import threading
import time
from pathlib import Path

import pytest

from app.collectors import capture_helper
from app.collectors.interfaces import capture_permission, list_interfaces, valid_ifname

A = "/api/v1"
RAW_OK = capture_permission()["available"]
needs_raw = pytest.mark.skipif(not RAW_OK, reason=f"raw packet sockets unavailable here: {capture_permission()['reason']}")


def test_interfaces_endpoint_lists_real_interfaces(server):
    st, body, _ = server.get(f"{A}/captures/interfaces")
    assert st == 200 and {i["name"] for i in body["interfaces"]} == {i["name"] for i in list_interfaces()}
    assert "lo" in {i["name"] for i in body["interfaces"]} and "available" in body["permission"]


@pytest.mark.parametrize("bad", ["", "a" * 16, "lo; reboot", "../x", "eth0 -w /etc/passwd", "$(id)", "lo\n"])
def test_interface_names_validated(bad):
    assert not valid_ifname(bad)


def test_start_validation(server):
    s = lambda b: server.request("POST", f"{A}/captures/live/start", b)  # noqa: E731
    assert s({"interface": "lo"})[0] == 422  # authorized flag is mandatory
    assert s({"interface": "lo", "authorized": False})[0] == 422
    st, body, _ = s({"interface": "doesnotexist0", "authorized": True})
    assert st == 404 and "does not exist" in body["error"]["message"]
    st, body, _ = s({"interface": "lo", "authorized": True, "capture_filter": "tcp; cat /etc/passwd"})
    assert st == 422 and "invalid capture filter" in body["error"]["message"]
    assert s({"interface": "lo; reboot", "authorized": True})[0] in (404, 422)
    assert s({"interface": "lo", "authorized": True, "max_seconds": 10**9})[0] == 422
    assert server.get(f"{A}/captures")[1]["total"] == 0  # rejected requests create no sessions


def test_stop_unknown_or_finished_capture(server):
    assert server.request("POST", f"{A}/captures/live/stop", {"capture_id": 12345})[0] == 404


def test_helper_reports_permission_denied(tmp_path: Path, monkeypatch):
    """Permission failure path: the helper must exit 3 with a clear status message, writing no capture data."""
    def deny(*a, **k):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(capture_helper.socket, "socket", deny)
    out, status = tmp_path / "o.pcap", tmp_path / "s.json"
    code = capture_helper.main(["--iface", "lo", "--out", str(out), "--status", str(status)])
    st = json.loads(status.read_bytes().strip())
    assert code == 3 and st["state"] == "error" and "CAP_NET_RAW" in st["error"]
    assert not out.exists() or out.stat().st_size == 0


def test_helper_rejects_bad_arguments(tmp_path: Path):
    st = tmp_path / "s.json"
    assert capture_helper.main(["--iface", "lo", "--out", str(tmp_path / "o"), "--status", str(st), "--filter", "tcp; id"]) == 2
    assert "invalid filter" in json.loads(st.read_bytes().strip())["error"]
    assert capture_helper.main(["--iface", "bad name", "--out", str(tmp_path / "o"), "--status", str(st)]) == 2
    assert capture_helper.main(["--iface", "lo", "--out", str(tmp_path / "o"), "--status", str(st), "--max-seconds", "0"]) == 2


def test_api_reports_start_failure_clearly_when_helper_cannot_capture(server, monkeypatch):
    monkeypatch.setenv("NETSHIELD_CAPTURE_HELPER_PREFIX", "false")  # a prefix command that exits 1: simulates missing privileges
    st, body, _ = server.request("POST", f"{A}/captures/live/start", {"interface": "lo", "authorized": True})
    assert st == 409 and body["error"]["code"] == "capture_error"
    caps = server.get(f"{A}/captures")[1]["items"]
    assert caps[0]["status"] == "error" and caps[0]["error"]


def _loopback_traffic(n: int = 25) -> None:
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)
    port = srv.getsockname()[1]

    def accept() -> None:
        srv.settimeout(3)
        try:
            while True:
                c, _ = srv.accept()
                c.recv(64)
                c.sendall(b"SECRET-PAYLOAD-MARKER")
                c.close()
        except OSError:
            pass

    threading.Thread(target=accept, daemon=True).start()
    for _ in range(n):
        s = socket.create_connection(("127.0.0.1", port))
        s.sendall(b"SECRET-PAYLOAD-MARKER")
        s.recv(64)
        s.close()
        time.sleep(0.02)
    srv.close()


@needs_raw
def test_loopback_capture_start_stop_analyze_and_privacy(server):
    st, body, _ = server.request("POST", f"{A}/captures/live/start", {"interface": "lo", "authorized": True, "capture_filter": "tcp", "max_seconds": 60, "name": "lo-test"})
    assert st == 201, body
    cid = body["capture_id"]
    assert server.request("POST", f"{A}/captures/live/start", {"interface": "lo", "authorized": True})[0] == 409  # one at a time (resource bound)
    _loopback_traffic()
    time.sleep(1.5)
    live = server.get(f"{A}/captures/{cid}")[1]
    assert live["status"] == "capturing" and live["live"]["state"] == "running" and live["live"]["packets"] > 50
    if os.geteuid() == 0:
        assert live["live"].get("dropped_privileges") is True  # helper dropped root after opening the socket
    st, stopped, _ = server.request("POST", f"{A}/captures/live/stop", {"capture_id": cid})
    assert st == 200 and stopped["status"] in ("captured", "queued", "analyzing", "analyzed")
    assert server.request("POST", f"{A}/captures/live/stop", {"capture_id": cid})[0] == 409
    job = server.get(f"{A}/captures/{cid}")[1]["job"]
    assert job and server.wait_job(job["id"])["status"] == "completed"  # analysed by the same pipeline as uploads
    c = server.get(f"{A}/captures/{cid}")[1]
    assert c["status"] == "analyzed" and c["packets_parsed"] > 50 and c["packets_malformed"] == 0 and c["capture_filter"] == "tcp"
    flows = server.get(f"{A}/flows?capture_id={cid}&proto=TCP")[1]["items"]
    assert flows and all(f["src_ip"] == "127.0.0.1" for f in flows)
    pcap = next(server.settings.live_dir.glob("*.pcap")).read_bytes()
    assert b"SECRET-PAYLOAD-MARKER" not in pcap  # payload bytes are not written to disk
    assert not _helpers_running()  # no helper process left behind


def _helpers_running() -> bool:
    return any("capture_helper" in open(f"/proc/{p}/cmdline", "rb").read().decode(errors="ignore") for p in os.listdir("/proc") if p.isdigit() and os.access(f"/proc/{p}/cmdline", os.R_OK))


@needs_raw
def test_capture_limits_stop_helper_automatically(server):
    st, body, _ = server.request("POST", f"{A}/captures/live/start", {"interface": "lo", "authorized": True, "max_packets": 20})
    assert st == 201
    cid = body["capture_id"]
    _loopback_traffic(40)
    for _ in range(80):
        c = server.get(f"{A}/captures/{cid}")[1]
        if c["status"] != "capturing":
            break
        time.sleep(0.1)
    assert c["status"] != "capturing"  # the packet cap ended the capture without a stop call
    job = server.get(f"{A}/captures/{cid}")[1].get("job")
    if job:
        server.wait_job(job["id"])  # the stop reason must survive the later analysis step too
    live = server.get(f"{A}/captures/{cid}/statistics")[1]["live"]
    assert live["stop_reason"] == "max_packets" and live["packets"] >= 20
    assert not _helpers_running()


@needs_raw
def test_graceful_shutdown_stops_running_capture(server):
    st, body, _ = server.request("POST", f"{A}/captures/live/start", {"interface": "lo", "authorized": True})
    assert st == 201
    cid = body["capture_id"]
    _loopback_traffic(10)
    server.app.state.svc.live.shutdown()  # what the lifespan hook does on server exit
    assert not _helpers_running()
    st_ = server.app.state.svc.db.one("SELECT status, file_size FROM capture_sessions WHERE id=?", (cid,))
    assert st_["status"] in ("captured", "queued", "analyzing", "analyzed") and st_["file_size"] > 24  # PCAP flushed and closed, not corrupt
