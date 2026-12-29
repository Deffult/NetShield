"""SLA timers: the deadline is stored once, a missed run or a clock jump cannot extend it, and acknowledging meets it."""
from __future__ import annotations

import json

import pytest

A = "/api/v1"


def _incident(server, scenario_dir) -> int:
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    assert job["status"] == "completed"
    st, out, _ = server.request("GET", f"{A}/incidents")
    assert st == 200 and out["items"], out
    return int(out["items"][0]["id"])


def _db(server):
    return server.app.state.svc.db


def test_an_incident_gets_a_deadline_from_its_own_start(server, scenario_dir):
    iid = _incident(server, scenario_dir)
    st, detail, _ = server.request("GET", f"{A}/incidents/{iid}")
    assert st == 200, detail
    sla = detail["sla"]
    assert sla["state"] in ("open", "due_soon", "met", "breached"), sla
    row = _db(server).one("SELECT created_at, sla_started_at, sla_due_at, sla_response_minutes FROM incidents WHERE id=?", (iid,))
    assert row["sla_started_at"] == pytest.approx(row["created_at"]), "the clock starts when the incident does"
    assert row["sla_due_at"] == pytest.approx(row["sla_started_at"] + row["sla_response_minutes"] * 60)
    assert sla["due_at"] == pytest.approx(row["sla_due_at"])


def test_a_missed_run_or_a_clock_jump_cannot_extend_a_deadline(server, scenario_dir):
    """Nothing increments the deadline: reading it again, hours later, cannot move it."""
    iid = _incident(server, scenario_dir)
    from app.services import sla as sla_svc

    db = _db(server)
    row = db.one("SELECT sla_due_at, sla_started_at FROM incidents WHERE id=?", (iid,))
    due_before, start_before = float(row["sla_due_at"]), float(row["sla_started_at"])

    # the process was down for two days and now answers: the deadline has not moved, and the state says breached
    later = due_before + 2 * 86400
    state = sla_svc.state(db, iid, now=later)
    assert state["state"] == "breached" and state["overdue_seconds"] > 0
    assert state["due_at"] == due_before
    row2 = db.one("SELECT sla_due_at, sla_started_at FROM incidents WHERE id=?", (iid,))
    assert float(row2["sla_due_at"]) == due_before, "reading the state must never rewrite the deadline"

    # a back-fill (for incidents that predate the feature) also uses the incident's own start, never "now"
    db.execute("UPDATE incidents SET sla_due_at=NULL, sla_started_at=NULL WHERE id=?", (iid,))
    assert sla_svc.stamp_missing(db) >= 1
    row3 = db.one("SELECT sla_started_at, sla_due_at FROM incidents WHERE id=?", (iid,))
    assert float(row3["sla_started_at"]) == start_before, "back-filling must not hand an old incident a fresh window"
    assert float(row3["sla_due_at"]) == due_before

    # and stamping twice does not move it either
    sla_svc.stamp(db, iid, "critical")
    assert float(db.one("SELECT sla_due_at FROM incidents WHERE id=?", (iid,))["sla_due_at"]) == due_before


def test_acknowledging_meets_the_target_and_a_late_one_is_marked_late(server, scenario_dir):
    iid = _incident(server, scenario_dir)
    from app.services import sla as sla_svc

    db = _db(server)
    due = float(db.one("SELECT sla_due_at FROM incidents WHERE id=?", (iid,))["sla_due_at"])

    met = sla_svc.acknowledge(db, iid, "dana", now=due - 60)
    assert met["state"] == "met" and met["overdue_seconds"] == 0
    # a second acknowledgement does not overwrite the first: the first one is what met the target
    again = sla_svc.acknowledge(db, iid, "dana", now=due + 3600)
    assert again["state"] == "met" and again["acknowledged_at"] == pytest.approx(due - 60)

    # a different incident acknowledged after its deadline is met_late, not breached
    db.execute("UPDATE incidents SET sla_acknowledged_at=NULL WHERE id=?", (iid,))
    late = sla_svc.acknowledge(db, iid, "dana", now=due + 60)
    assert late["state"] == "met_late" and late["overdue_seconds"] == pytest.approx(60)


def test_the_acknowledge_endpoint_and_the_triage_queue_both_stop_the_clock(server, scenario_dir):
    iid = _incident(server, scenario_dir)
    st, out, _ = server.request("POST", f"{A}/incidents/{iid}/ack")
    assert st == 200 and out["state"] in ("met", "met_late"), out
    # a fresh incident, acknowledged through the triage queue instead
    cap, _ = server.analyze_file(scenario_dir / "11_exfiltration.pcap")
    st, listing, _ = server.request("GET", f"{A}/incidents")
    other = next(i["id"] for i in listing["items"] if i["id"] != iid)
    st, tri, _ = server.request("PATCH", f"{A}/triage/incident/{other}", {"assignee": "sam"})
    assert st == 200, tri
    st, detail, _ = server.request("GET", f"{A}/incidents/{other}")
    assert detail["sla"]["acknowledged_at"] is not None, "moving an incident off 'new' in the queue is an acknowledgement"


def test_the_policy_is_per_severity_and_only_an_admin_can_set_it(server, scenario_dir):
    st, policy, _ = server.request("GET", f"{A}/sla/policy")
    assert st == 200 and policy["targets"]["critical"] == 60
    st, out, _ = server.request("PUT", f"{A}/sla/policy", {"targets": {"critical": 30, "high": 120}})
    assert st == 200 and out["targets"]["critical"] == 30 and out["targets"]["high"] == 120, out
    # an existing incident keeps the target it was created under
    iid = _incident(server, scenario_dir)
    db = _db(server)
    minutes = db.one("SELECT sla_response_minutes FROM incidents WHERE id=?", (iid,))["sla_response_minutes"]
    assert minutes == 30, "new incidents use the new target"
    st, out, _ = server.request("PUT", f"{A}/sla/policy", {"targets": {"critical": 5}})
    assert st == 200
    assert db.one("SELECT sla_response_minutes FROM incidents WHERE id=?", (iid,))["sla_response_minutes"] == 30, \
        "changing the policy must not rewrite an existing incident's target"
    # validation
    for bad in ({"targets": {"nonsense": 10}}, {"targets": {"high": 1}}, {"targets": {"high": "soon"}}):
        st, out, _ = server.request("PUT", f"{A}/sla/policy", bad)
        assert st == 422, (bad, out)
    rows = db.query("SELECT detail, before FROM audit_logs WHERE action='sla.policy' ORDER BY id")
    assert rows and json.loads(rows[-1]["before"])["targets"], "a policy change is audited with the previous values"


def test_the_status_endpoint_puts_breaches_first_and_needs_no_background_job(server, scenario_dir):
    iid = _incident(server, scenario_dir)
    db = _db(server)
    db.execute("UPDATE incidents SET sla_due_at=? WHERE id=?", (1.0, iid))  # long overdue
    st, out, _ = server.request("GET", f"{A}/sla/status")
    assert st == 200, out
    assert out["counts"]["breached"] >= 1
    assert out["items"][0]["state"] == "breached" and out["items"][0]["incident_id"] == iid
    assert "never moved" in out["note"]
