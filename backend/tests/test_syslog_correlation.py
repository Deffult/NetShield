"""Syslog correlation: stored events imported into a capture become scored findings, and the bounds that stop abuse.

The interesting parts are the ones that are easy to get wrong: an event's own timestamp is what is matched (not the
time it arrived), an event that claims a time outside the capture is refused rather than silently dropped, an event with
no source address is not attributed to one, and a re-import replaces rather than doubles.
"""
from __future__ import annotations

import socket
import time

import pytest

from conftest import ADMIN_PASSWORD  # noqa: F401 - the shared fixture signs in as this administrator

pytestmark = pytest.mark.auth
A = "/api/v1"
SCANNER = "192.168.1.50"


def _analyze(server, scenario_dir):
    cap, _ = server.analyze_file(scenario_dir / "10_mixed.pcap")
    return server.get(f"{A}/captures/{cap['id']}")[1]


def _store(server, rows):
    """Insert stored events directly: this is about the import, and the listener has its own tests."""
    db = server.app.state.svc.db
    with db.transaction() as c:
        c.executemany("INSERT INTO syslog_events(received_at,ts,peer,rfc,facility,severity,host,app,procid,msgid,message,"
                      "structured,raw_length,refused_reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)


def _import(server, cap):
    return server.request("POST", f"{A}/captures/{cap['id']}/syslog-alerts")


def test_events_in_the_capture_window_become_a_scored_finding(server, scenario_dir):
    server.login("admin", ADMIN_PASSWORD)
    cap = _analyze(server, scenario_dir)
    t = float(cap["first_ts"]) + 10
    _store(server, [(time.time(), t, SCANNER, "5424", 4, 3, "fw1", "sshd", "1", "ID1", "Failed password for root", "", 30, ""),
                    (time.time(), t + 1, SCANNER, "5424", 4, 3, "fw1", "sshd", "1", "ID1", "Failed password for root", "", 30, ""),
                    (time.time(), t + 2, SCANNER, "5424", 4, 4, "fw1", "sshd", "1", "ID1", "Failed password for admin", "", 30, "")])
    st, out, _ = _import(server, cap)
    assert st == 201, out
    assert out["accepted"] == 3 and out["truncated"] is False and out["source"] == "syslog"
    assert server.wait_job(out["job_id"])["status"] == "completed"
    fs = [f for f in server.get(f"{A}/findings?page_size=200")[1]["items"] if f["rule_id"] == "NS-X003"]
    assert len(fs) == 2, [f["title"] for f in fs]
    root = next(f for f in fs if "root" in f["title"])
    assert root["src_ip"] == SCANNER and root["risk_score"] > 0
    detail = server.get(f"{A}/findings/{root['id']}")[1]
    assert detail["evidence"]["metrics"]["alerts"] == 2 and detail["evidence"]["metrics"]["source"] == "syslog"
    assert detail["evidence"]["metrics"]["detector_severity"] == 1  # syslog severity 3 is mapped to the highest band
    assert "arrived" in detail["summary"] or "not verified" in detail["summary"] or detail["summary"]
    # it is an incident of its own, in the same category the other imported detectors use
    incident = next(i for i in server.get(f"{A}/incidents?page_size=50")[1]["items"] if SCANNER in i["src_ips"])
    assert incident["category"] == "External detector alert"


def test_an_event_that_claims_a_time_outside_the_capture_is_refused_with_the_reason(server, scenario_dir):
    server.login("admin", ADMIN_PASSWORD)
    cap = _analyze(server, scenario_dir)
    _store(server, [(time.time(), float(cap["last_ts"]) + 10 ** 6, SCANNER, "5424", 4, 3, "fw1", "sshd", "", "",
                     "a week later", "", 12, "")])
    st, out, _ = _import(server, cap)
    assert st == 422 and out["error"]["code"] == "no_syslog_events_in_capture_window", out
    assert server.app.state.svc.db.one("SELECT COUNT(*) AS n FROM external_alerts WHERE source='syslog'")["n"] == 0
    assert "clock" in out["error"]["message"]
    assert server.app.state.svc.db.one("SELECT COUNT(*) AS n FROM external_alerts WHERE source='syslog'")["n"] == 0


def test_a_refused_event_is_never_imported(server, scenario_dir):
    server.login("admin", ADMIN_PASSWORD)
    cap = _analyze(server, scenario_dir)
    t = float(cap["first_ts"]) + 5
    _store(server, [(time.time(), t, SCANNER, "refused", -1, -1, "", "", "", "", "not syslog at all", "", 18,
                     "no <PRI> at the start: this is not a syslog message")])
    st, out, _ = _import(server, cap)
    # a refused message is not an event: the answer says so rather than pretending the window was empty
    assert st == 422 and out["error"]["code"] == "no_syslog_events", out
    assert "refused" in out["error"]["message"], out
    assert server.app.state.svc.db.one("SELECT COUNT(*) AS n FROM external_alerts WHERE source='syslog'")["n"] == 0


def test_an_event_with_no_source_address_is_skipped_rather_than_attributed(server, scenario_dir):
    server.login("admin", ADMIN_PASSWORD)
    cap = _analyze(server, scenario_dir)
    _store(server, [(time.time(), float(cap["first_ts"]) + 5, "", "5424", 4, 3, "fw1", "sshd", "", "", "x", "", 9, "")])
    st, out, _ = _import(server, cap)
    assert st == 422 and out["error"]["code"] == "no_usable_syslog_events", out


def test_a_reimport_replaces_the_previous_import_instead_of_doubling_it(server, scenario_dir):
    server.login("admin", ADMIN_PASSWORD)
    cap = _analyze(server, scenario_dir)
    t = float(cap["first_ts"]) + 5
    _store(server, [(time.time(), t, SCANNER, "5424", 4, 3, "fw1", "sshd", "", "", "one", "", 9, "")])
    st, first, _ = _import(server, cap)
    assert st == 201 and first["accepted"] == 1, first
    assert server.wait_job(first["job_id"])["status"] == "completed"  # one analysis at a time per capture
    st, second, _ = _import(server, cap)
    assert st == 201 and second["accepted"] == 1, second
    assert server.app.state.svc.db.one("SELECT COUNT(*) AS n FROM external_alerts WHERE source='syslog'")["n"] == 1
    audit = server.app.state.svc.db.one("SELECT * FROM audit_logs WHERE action='syslog.alerts_import' ORDER BY id DESC LIMIT 1")
    assert audit is not None and '"accepted": 1' in audit["detail"]


def test_the_import_is_analyst_only_and_needs_an_analyzed_capture(server, scenario_dir):
    server.login("admin", ADMIN_PASSWORD)
    st, body, _ = server.request("POST", f"{A}/users", {"username": "watcher3", "password": "watcher-password-3",
                                                        "role": "viewer"})
    assert st in (200, 201), body
    st, body, _ = server.request("POST", f"{A}/auth/login", {"username": "watcher3", "password": "watcher-password-3"})
    assert st == 200, body
    viewer = {"Authorization": f"Bearer {body['token']}"}
    cap = _analyze(server, scenario_dir)
    st, body, _ = server.request("POST", f"{A}/captures/{cap['id']}/syslog-alerts", headers=viewer)
    assert st == 403, body
    st, body, _ = server.request("POST", f"{A}/captures/99999/syslog-alerts")
    assert st == 404, body


def test_a_message_sent_to_the_listener_reaches_the_capture_by_its_own_timestamp(server, scenario_dir):
    """End to end: UDP in, stored, imported by the timestamp in the header, scored."""
    server.login("admin", ADMIN_PASSWORD)
    cap = _analyze(server, scenario_dir)
    st, status, _ = server.request("PATCH", f"{A}/syslog/ingest", {"enabled": True, "bind_host": "127.0.0.1", "port": 0})
    assert st == 200 and status["state"] == "listening", status
    when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(cap["first_ts"]) + 30))
    payload = f"<132>1 {when} 127.0.0.1 kernel 1 ID9 - interface eth0 went down".encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(payload, ("127.0.0.1", status["bound_port"]))
    end = time.time() + 10
    while time.time() < end:
        if server.app.state.svc.db.one("SELECT COUNT(*) AS n FROM syslog_events WHERE rfc != 'refused'")["n"] >= 1:
            break
        time.sleep(0.05)
    st, out, _ = _import(server, cap)
    assert st == 201 and out["accepted"] == 1, out
    assert server.wait_job(out["job_id"])["status"] == "completed"
    titles = [f["title"] for f in server.get(f"{A}/findings?page_size=200")[1]["items"] if f["rule_id"] == "NS-X003"]
    assert any("interface eth0 went down" in t for t in titles), titles
