"""Syslog ingest: what the parser accepts, what the listener refuses, and what a reader can get back.

The listener is exercised over a real UDP socket on loopback, because the interesting failures are the ones that happen
between the socket and the row: an oversized datagram, a message that is not syslog, and a writer that must keep going.
"""
from __future__ import annotations

import socket
import time

import pytest

from app.services import syslog_ingest as ingest

from conftest import ADMIN_PASSWORD  # noqa: F401 - the shared fixture signs in as this administrator

pytestmark = pytest.mark.auth
A = "/api/v1"


def parse(data: bytes, now: float | None = None):
    return ingest.parse_message(data, now=now)


def test_an_rfc5424_message_is_parsed_with_its_priority_and_structured_data():
    event, why = parse(b'<165>1 2026-03-04T05:06:07Z edge1 fw 4321 ID47 [exampleSDID@32473 iut="3"] a denied flow')
    assert why == ""
    assert event["rfc"] == "5424" and event["facility"] == 20 and event["severity"] == 5
    assert event["host"] == "edge1" and event["app"] == "fw" and event["procid"] == "4321" and event["msgid"] == "ID47"
    assert event["message"] == "a denied flow" and "exampleSDID@32473" in event["structured"]


def test_an_rfc3164_message_is_parsed_and_a_future_date_is_read_as_last_year():
    now = time.mktime((2026, 1, 2, 12, 0, 0, 0, 0, -1))
    event, why = parse(b"<13>Jan  2 03:04:05 myhost sshd[12]: Accepted publickey", now=now)
    assert why == "" and event["rfc"] == "3164"
    assert event["host"] == "myhost" and event["app"] == "sshd[12]" and event["message"] == "Accepted publickey"
    assert event["facility"] == 1 and event["severity"] == 5
    # a date in the future by more than a day cannot be this year's: it is last year's, rolled over at New Year
    later = time.mktime((2026, 12, 31, 23, 0, 0, 0, 0, -1))
    event2, _ = parse(b"<13>Jan  2 03:04:05 myhost sshd: x", now=later)
    assert event2["ts"] < later


def test_a_message_that_is_not_syslog_is_refused_with_a_reason_rather_than_parsed_loosely():
    event, why = parse(b"GET / HTTP/1.1\r\nHost: example")
    assert event is None and "not a syslog message" in why
    event, why = parse(b"<999>1 2026-01-01T00:00:00Z h a p m - x")
    assert event is None and "out of range" in why
    event, why = parse(b"<34>garbage")
    assert event is None and "could not be read" in why
    event, why = parse(b"")
    assert event is None and "empty" in why


def _enable(server, **over):
    body = {"enabled": True, "bind_host": "127.0.0.1", "port": 0}
    body.update(over)
    st, out, _ = server.request("PATCH", f"{A}/syslog/ingest", body)
    assert st == 200, out
    assert out["state"] == "listening" and out["bound_port"], out
    return out


def _send(port: int, payload: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(payload, ("127.0.0.1", port))


def _wait_for(server, predicate, timeout: float = 10.0, include_refused: bool = False):
    end = time.time() + timeout
    last = None
    query = "&include_refused=1" if include_refused else ""
    while time.time() < end:
        _st, out, _ = server.request("GET", f"{A}/syslog/events?limit=50{query}")
        last = out
        if predicate(out):
            return out
        time.sleep(0.05)
    raise AssertionError(f"the event never arrived; last answer was {last}")


def test_the_listener_stores_what_it_receives_and_counts_it(server):
    server.login("admin", ADMIN_PASSWORD)
    status = _enable(server)
    _send(status["bound_port"], b"<34>1 2026-01-01T00:00:00Z edge2 fw 9 ID1 - a denied flow")
    out = _wait_for(server, lambda o: any(e["message"] == "a denied flow" for e in o["events"]))
    event = next(e for e in out["events"] if e["message"] == "a denied flow")
    assert event["rfc"] == "5424" and event["host"] == "edge2" and event["peer"] == "127.0.0.1"
    assert event["severity"] == 2 and event["facility"] == 4
    _st, now_status, _ = server.request("GET", f"{A}/syslog/ingest")
    assert now_status["counters"]["stored"] >= 1 and now_status["counters"]["received"] >= 1
    assert now_status["stored"] >= 1


def test_an_oversized_datagram_is_dropped_before_it_is_parsed(server):
    server.login("admin", ADMIN_PASSWORD)
    status = _enable(server, max_message_bytes=64)
    _send(status["bound_port"], b"<34>" + b"x" * 400)
    end = time.time() + 10
    while time.time() < end:
        _st, now_status, _ = server.request("GET", f"{A}/syslog/ingest")
        if now_status["counters"]["dropped_oversized"] >= 1:
            break
        time.sleep(0.05)
    assert now_status["counters"]["dropped_oversized"] == 1, now_status
    assert now_status["counters"]["stored"] == 0, "an oversized datagram must not become a row"


def test_a_refused_message_is_counted_and_stored_only_when_an_admin_asks_for_it(server):
    server.login("admin", ADMIN_PASSWORD)
    status = _enable(server)
    _send(status["bound_port"], b"this is not syslog")
    end = time.time() + 10
    while time.time() < end:
        _st, now_status, _ = server.request("GET", f"{A}/syslog/ingest")
        if now_status["counters"]["refused"] >= 1:
            break
        time.sleep(0.05)
    assert now_status["counters"]["refused"] == 1
    _st, out, _ = server.request("GET", f"{A}/syslog/events?include_refused=1")
    assert all(e["rfc"] != "refused" for e in out["events"]), "a refused message is not stored unless asked for"
    # now ask for them: a sender that is not speaking syslog should be findable rather than guessed at
    _enable(server, store_refused=True)
    _send(server.app.state.svc.syslog.bound_port, b"still not syslog")
    out = _wait_for(server, lambda o: any(e["rfc"] == "refused" for e in o["events"]), include_refused=True)
    refused = next(e for e in out["events"] if e["rfc"] == "refused")
    assert "not a syslog message" in refused["refused_reason"] and refused["message"] == "still not syslog"


def test_a_long_message_is_truncated_and_its_original_length_is_kept(server):
    server.login("admin", ADMIN_PASSWORD)
    status = _enable(server, max_message_bytes=8192)
    payload = b"<34>1 2026-01-01T00:00:00Z edge3 app 1 ID2 - " + b"y" * 5000
    _send(status["bound_port"], payload)
    out = _wait_for(server, lambda o: any(e["host"] == "edge3" for e in o["events"]))
    event = next(e for e in out["events"] if e["host"] == "edge3")
    assert len(event["message"]) == ingest.MAX_STORED_MESSAGE and event["raw_length"] == len(payload)


def test_the_listener_is_off_by_default_and_only_an_admin_may_turn_it_on(server):
    server.login("admin", ADMIN_PASSWORD)
    _st, status, _ = server.request("GET", f"{A}/syslog/ingest")
    assert status["enabled"] is False and status["state"] == "off"
    st, body, _ = server.request("POST", f"{A}/users", {"username": "watcher2", "password": "watcher-password-2",
                                                        "role": "viewer"})
    assert st in (200, 201), body
    st, body, _ = server.request("POST", f"{A}/auth/login", {"username": "watcher2", "password": "watcher-password-2"})
    assert st == 200, body
    viewer = {"Authorization": f"Bearer {body['token']}"}
    st, body, _ = server.request("PATCH", f"{A}/syslog/ingest", {"enabled": True, "bind_host": "127.0.0.1", "port": 0},
                                 headers=viewer)
    assert st == 403, body
    st, body, _ = server.request("PATCH", f"{A}/syslog/ingest", {"enabled": True, "bind_host": "0.0.0.0", "port": 0})
    assert st == 200, body
    audit = server.app.state.svc.db.one("SELECT * FROM audit_logs WHERE action='syslog.configure' ORDER BY id DESC LIMIT 1")
    # the previous state is recorded beside the new one, so "who turned this on, and from what" is answerable
    assert audit is not None and '"enabled": false' in (audit["before"] or ""), dict(audit)
    assert '"enabled": true' in audit["detail"]


def test_events_are_paged_and_filtered_without_an_unbounded_list(server):
    server.login("admin", ADMIN_PASSWORD)
    db = server.app.state.svc.db
    now = time.time()
    rows = [(now - i, "127.0.0.1", "5424", 4, i % 8, f"host{i % 3}", "app", "", "", f"m{i}", "", 10, "")
            for i in range(12)]
    with db.transaction() as c:
        c.executemany("INSERT INTO syslog_events(received_at,peer,rfc,facility,severity,host,app,procid,msgid,message,"
                      "structured,raw_length,refused_reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    _st, out, _ = server.request("GET", f"{A}/syslog/events?limit=5")
    assert out["count"] == 5 and out["total"] == 12 and out["more"] is True
    assert out["next_before_id"] == out["events"][-1]["id"]
    _st, page2, _ = server.request("GET", f"{A}/syslog/events?limit=5&before_id={out['next_before_id']}")
    assert page2["count"] == 5 and page2["events"][0]["id"] < out["next_before_id"]
    _st, filtered, _ = server.request("GET", f"{A}/syslog/events?host=host1&severity=1")
    assert filtered["count"] >= 1
    assert all(e["host"] == "host1" and e["severity"] == 1 for e in filtered["events"])
    _st, capped, _ = server.request("GET", f"{A}/syslog/events?limit=100000")
    # refused rather than silently truncated: a caller asking for more than the cap is told so
    assert capped["error"]["code"] == "validation_error", capped
    _st, biggest, _ = server.request("GET", f"{A}/syslog/events?limit=500")
    assert biggest["count"] <= 500, "no endpoint returns an unbounded list"
    _st, bad, _ = server.request("GET", f"{A}/syslog/events?since=yesterday")
    assert bad["error"]["code"] == "validation_error"


def test_deleting_events_needs_a_bound_and_is_audited(server):
    server.login("admin", ADMIN_PASSWORD)
    db = server.app.state.svc.db
    db.execute("INSERT INTO syslog_events(received_at,peer,rfc,facility,severity,host,app,procid,msgid,message,"
               "structured,raw_length,refused_reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (time.time() - 40 * 86400, "127.0.0.1", "5424", 4, 5, "old", "app", "", "", "old one", "", 10, ""))
    st, body, _ = server.request("DELETE", f"{A}/syslog/events")
    assert st == 422 and "older_than_days is required" in body["error"]["message"], body
    st, body, _ = server.request("DELETE", f"{A}/syslog/events?older_than_days=30")
    assert st == 200 and body["removed"] == 1, body
    audit = db.one("SELECT * FROM audit_logs WHERE action='syslog.delete' ORDER BY id DESC LIMIT 1")
    assert audit is not None and '"removed": 1' in audit["detail"]


def test_saving_the_configuration_applies_the_retention_window(server):
    """There is no scheduled purge, so the save is where keep_days takes effect - and the status says how many went."""
    server.login("admin", ADMIN_PASSWORD)
    db = server.app.state.svc.db
    db.execute("INSERT INTO syslog_events(received_at,peer,rfc,facility,severity,host,app,procid,msgid,message,"
               "structured,raw_length,refused_reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (time.time() - 30 * 86400, "127.0.0.1", "5424", 4, 5, "stale", "app", "", "", "stale one", "", 10, ""))
    db.execute("INSERT INTO syslog_events(received_at,peer,rfc,facility,severity,host,app,procid,msgid,message,"
               "structured,raw_length,refused_reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (time.time(), "127.0.0.1", "5424", 4, 5, "fresh", "app", "", "", "fresh one", "", 10, ""))
    st, out, _ = server.request("PATCH", f"{A}/syslog/ingest", {"enabled": False, "keep_days": 7})
    assert st == 200, out
    assert out["purged_last_configure"] == 1, out
    assert db.one("SELECT COUNT(*) AS n FROM syslog_events WHERE host='stale'")["n"] == 0
    assert db.one("SELECT COUNT(*) AS n FROM syslog_events WHERE host='fresh'")["n"] == 1


def test_a_newline_cannot_make_one_message_look_like_two():
    """Log injection: a sender that can put a newline in the message could otherwise write a second, forged event."""
    forged = b"<34>1 2026-01-01T00:00:00Z real app 1 ID1 - first line\n<13>Jan  1 00:00:00 forgedhost sshd: forged event"
    event, why = parse(forged)
    assert why == ""
    assert "\n" not in event["message"] and "\r" not in event["message"]
    assert "forged event" in event["message"], "the second line is kept as text on the same line, not as a second event"
    assert event["host"] == "real" and event["sanitised"] is True


def test_a_control_character_in_a_header_field_is_cleaned_before_it_is_stored():
    event, why = parse(b"<34>1 2026-01-01T00:00:00Z ho\x01st ap\x1bp 1 I - x")
    assert why == "" and event["sanitised"] is True
    for field in ("host", "app", "procid", "msgid", "message"):
        assert not any(ord(ch) < 32 or ord(ch) == 127 for ch in event[field]), (field, event[field])


def test_a_refused_datagram_is_cleaned_too_and_still_counts_as_one_refusal(server):
    """A refused message is arbitrary bytes: storing it raw would be the same injection with a different label."""
    server.login("admin", ADMIN_PASSWORD)
    status = _enable(server, store_refused=True)
    _send(status["bound_port"], b"not syslog\n<13>Jan  1 00:00:00 forged sshd: injected")
    out = _wait_for(server, lambda o: any(e["rfc"] == "refused" for e in o["events"]), include_refused=True)
    refused = next(e for e in out["events"] if e["rfc"] == "refused")
    assert "\n" not in refused["message"] and "injected" in refused["message"]
    _st, now_status, _ = server.request("GET", f"{A}/syslog/ingest")
    assert now_status["counters"]["sanitised"] >= 1

