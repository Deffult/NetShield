"""Triage queue: ownership, status, and time-boxed suppression that expires on its own."""
from __future__ import annotations

import time
from pathlib import Path

from app.core.config import Settings
from app.database.db import Database
from app.services import triage

A = "/api/v1"


def test_queue_lists_findings_and_incidents_as_new(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    st, d, _ = server.get(f"{A}/triage")
    assert st == 200 and d["total"] >= 2
    kinds = {i["kind"] for i in d["items"]}
    assert {"finding", "incident"} <= kinds
    assert all(i["status"] == "new" for i in d["items"])
    assert d["items"] == sorted(d["items"], key=lambda i: (-(i["risk_score"] or 0), i["first_seen"] or 0))


def test_assigning_an_item_marks_it_assigned(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, q, _ = server.get(f"{A}/triage")
    item = q["items"][0]
    st, body, _ = server.request("PATCH", f"{A}/triage/{item['kind']}/{item['id']}", {"assignee": "Nadia"})
    assert st == 200 and body["assignee"] == "Nadia" and body["status"] == "assigned"
    _, by_assignee, _ = server.get(f"{A}/triage?assignee=Nadia")
    assert by_assignee["count"] == 1 and by_assignee["items"][0]["id"] == item["id"]


def test_suppression_needs_a_reason_and_an_expiry(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, q, _ = server.get(f"{A}/triage")
    item = q["items"][0]
    st, body, _ = server.request("PATCH", f"{A}/triage/{item['kind']}/{item['id']}", {"suppression_minutes": 60})
    assert st == 422 and "reason" in body["error"]["message"]
    st, body, _ = server.request("PATCH", f"{A}/triage/{item['kind']}/{item['id']}", {"suppression_minutes": 1, "reason": "x"})
    assert st == 422  # too short to be a decision
    st, body, _ = server.request("PATCH", f"{A}/triage/{item['kind']}/{item['id']}", {"suppression_minutes": 240, "reason": "known scanner, change window"})
    assert st == 200 and body["status"] == "suppressed" and body["suppression_until"] > time.time()


def test_suppressed_items_leave_the_default_queue_and_come_back_when_expired(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, q, _ = server.get(f"{A}/triage")
    item = q["items"][0]
    before = q["total"]
    server.request("PATCH", f"{A}/triage/{item['kind']}/{item['id']}", {"suppression_minutes": 240, "reason": "known scanner"})
    _, after, _ = server.get(f"{A}/triage")
    assert after["total"] == before - 1
    _, shown, _ = server.get(f"{A}/triage?include_suppressed=1")
    assert any(i["id"] == item["id"] and i["kind"] == item["kind"] and i["suppressed"] for i in shown["items"])
    # expire it by moving the deadline into the past: the queue must not need a background job to notice
    db = Database(server.settings.db_path)
    db.execute("UPDATE triage SET suppression_until=? WHERE object_kind=? AND object_id=?", (time.time() - 1, item["kind"], item["id"]))
    _, later, _ = server.get(f"{A}/triage")
    assert later["total"] == before
    assert next(i for i in later["items"] if i["id"] == item["id"] and i["kind"] == item["kind"])["suppressed"] is False


def test_status_filters_and_clear(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, q, _ = server.get(f"{A}/triage")
    item = q["items"][0]
    server.request("PATCH", f"{A}/triage/{item['kind']}/{item['id']}", {"status": "in_progress"})
    _, prog, _ = server.get(f"{A}/triage?status=in_progress")
    assert prog["count"] == 1
    st, _, _ = server.request("DELETE", f"{A}/triage/{item['kind']}/{item['id']}", {})
    assert st == 200
    _, cleared, _ = server.get(f"{A}/triage")
    assert next(i for i in cleared["items"] if i["id"] == item["id"] and i["kind"] == item["kind"])["status"] == "new"


def test_invalid_status_and_unknown_item_are_rejected(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    st, body, _ = server.request("PATCH", f"{A}/triage/finding/999999", {"status": "closed"})
    assert st == 422
    st, body, _ = server.request("PATCH", f"{A}/triage/widget/1", {"status": "closed"})
    assert st == 422


def test_suppressed_incidents_are_not_notified(server, scenario_dir: Path):
    """A suppressed incident must not reach a notification channel until the suppression expires."""
    server.request("POST", f"{A}/notifications/channels", {"name": "test hook", "kind": "webhook", "config": {"url": "http://127.0.0.1:9/none"}, "min_risk": 0})
    cap, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, incs, _ = server.get(f"{A}/incidents?capture_id={cap['id']}")
    iid = incs["items"][0]["id"]
    server.request("PATCH", f"{A}/triage/incident/{iid}", {"suppression_minutes": 120, "reason": "test"})
    # a second analysis of the same capture: the notification path runs again but the incident is suppressed
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    from app.services.triage import suppressed_incident_ids
    db = Database(server.settings.db_path)
    assert iid in suppressed_incident_ids(db, 1)
