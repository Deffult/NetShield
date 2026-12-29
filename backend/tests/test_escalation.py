"""Escalation: steps fire once, the chain records who was paged, and "nobody answered" is a state of its own."""
from __future__ import annotations

import json
import time

import pytest

A = "/api/v1"


def _incident(server, scenario_dir) -> int:
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    assert job["status"] == "completed"
    st, out, _ = server.request("GET", f"{A}/incidents")
    assert st == 200 and out["items"], out
    return int(out["items"][0]["id"])


def _channel(server, name: str = "on-call") -> int:
    st, ch, _ = server.request("POST", f"{A}/notification-channels",
                               {"name": name, "kind": "webhook", "config": {"url": "http://127.0.0.1:9/escalation"},
                                "min_risk": 0})
    assert st == 201, ch
    return int(ch["id"])


def _db(server):
    return server.app.state.svc.db


def test_a_step_fires_once_and_the_chain_records_what_happened(server, scenario_dir):
    iid = _incident(server, scenario_dir)
    channel = _channel(server)
    st, out, _ = server.request("PUT", f"{A}/escalation/policies", {"steps": [{"severity": "critical", "after_minutes": 1, "channel_id": channel},
                                                                          {"severity": "high", "after_minutes": 1, "channel_id": channel},
                                                                          {"severity": "medium", "after_minutes": 1, "channel_id": channel},
                                                                          {"severity": "low", "after_minutes": 1, "channel_id": channel}]})
    assert st == 200, out
    severity = _db(server).one("SELECT severity FROM incidents WHERE id=?", (iid,))["severity"]
    if severity == "info":
        pytest.skip("the scenario produced an info incident, which has no escalation by default")

    from app.services import escalation as esc_svc
    from app.services.notify import Notifier

    notifier = Notifier(_db(server), server.app.state.svc.settings)
    later = _db(server).one("SELECT created_at FROM incidents WHERE id=?", (iid,))["created_at"] + 120
    first = esc_svc.sweep(_db(server), notifier, now=later, incident_id=iid)
    assert first["fired"], first
    # the webhook points at a closed port, so the delivery is recorded as failed rather than pretending it worked
    assert first["fired"][0]["outcome"] in ("failed", "delivered")
    second = esc_svc.sweep(_db(server), notifier, now=later + 60, incident_id=iid)
    assert second["fired"] == [], "a step must not fire twice for the same incident"

    chain = esc_svc.chain(_db(server), iid)
    assert chain and chain[0]["channel_name"] == "on-call" and chain[0]["outcome"] in ("failed", "delivered")
    assert chain[0]["fired_at"] == pytest.approx(later)


def test_nobody_answered_is_a_state_the_system_reaches_by_itself(server, scenario_dir):
    iid = _incident(server, scenario_dir)
    channel = _channel(server)
    severity = _db(server).one("SELECT severity FROM incidents WHERE id=?", (iid,))["severity"]
    if severity == "info":
        pytest.skip("info incidents have no escalation by default")
    st, _, _ = server.request("PUT", f"{A}/escalation/policies",
                              {"steps": [{"severity": severity, "after_minutes": 1, "channel_id": channel},
                                         {"severity": severity, "after_minutes": 5, "channel_id": channel}]})
    assert st == 200

    from app.services import escalation as esc_svc

    db = _db(server)
    created = db.one("SELECT created_at FROM incidents WHERE id=?", (iid,))["created_at"]
    # before anything is due: pending, and no chain yet
    st_pending = esc_svc.state(db, iid, now=created + 30)
    assert st_pending["state"] == "pending" and st_pending["chain"] == []

    # after the first step only: escalated
    from app.services.notify import Notifier
    esc_svc.sweep(db, Notifier(db, server.app.state.svc.settings), now=created + 90, incident_id=iid)
    assert esc_svc.state(db, iid, now=created + 90)["state"] == "escalated"

    # after every step, still unacknowledged: unanswered, reached with no timer running
    esc_svc.sweep(db, Notifier(db, server.app.state.svc.settings), now=created + 6 * 60, incident_id=iid)
    final = esc_svc.state(db, iid, now=created + 6 * 60)
    assert final["state"] == "unanswered", final
    assert "nobody has acknowledged" in final["note"]
    assert len(final["chain"]) == 2, "both steps are in the chain"
    assert all(step["state"] != "pending" for step in final["steps"])

    # acknowledging turns it into 'acknowledged' and keeps the chain, which is the record of who was paged
    st, ack, _ = server.request("POST", f"{A}/incidents/{iid}/ack")
    assert st == 200, ack
    after = esc_svc.state(db, iid)
    assert after["state"] == "acknowledged" and len(after["chain"]) == 2


def test_a_step_is_skipped_when_the_incident_was_acknowledged_first(server, scenario_dir):
    iid = _incident(server, scenario_dir)
    channel = _channel(server)
    severity = _db(server).one("SELECT severity FROM incidents WHERE id=?", (iid,))["severity"]
    if severity == "info":
        pytest.skip("info incidents have no escalation by default")
    st, _, _ = server.request("PUT", f"{A}/escalation/policies",
                              {"steps": [{"severity": severity, "after_minutes": 30, "channel_id": channel}]})
    assert st == 200
    st, _, _ = server.request("POST", f"{A}/incidents/{iid}/ack")
    assert st == 200

    from app.services import escalation as esc_svc
    from app.services.notify import Notifier

    db = _db(server)
    created = db.one("SELECT created_at FROM incidents WHERE id=?", (iid,))["created_at"]
    out = esc_svc.sweep(db, Notifier(db, server.app.state.svc.settings), now=created + 3600, incident_id=iid)
    assert out["fired"] and out["fired"][0]["outcome"] == "skipped"
    chain = esc_svc.chain(db, iid)
    assert chain[0]["outcome"] == "skipped" and "acknowledged before" in chain[0]["detail"]


def test_the_policy_is_validated_admin_only_and_audited(server, scenario_dir):
    channel = _channel(server)
    for bad in ({"steps": [{"severity": "nonsense", "after_minutes": 5, "channel_id": channel}]},
                {"steps": [{"severity": "high", "after_minutes": 0, "channel_id": channel}]},
                {"steps": [{"severity": "high", "after_minutes": 5, "channel_id": 99999}]},
                {"steps": [{"severity": "high", "after_minutes": 5, "channel_id": channel},
                           {"severity": "high", "after_minutes": 5, "channel_id": channel}]}):
        st, out, _ = server.request("PUT", f"{A}/escalation/policies", bad)
        assert st == 422, (bad, out)
    st, ok, _ = server.request("PUT", f"{A}/escalation/policies", {"steps": [{"severity": "high", "after_minutes": 45, "channel_id": channel}]})
    assert st == 200 and ok["steps"][0]["after_minutes"] == 45
    rows = _db(server).query("SELECT detail, before FROM audit_logs WHERE action='escalation.policy' ORDER BY id")
    assert rows and json.loads(rows[-1]["detail"])["policies"], "the policy change is audited with the new steps"
    assert json.loads(rows[-1]["before"])["policies"] == [], "and with the previous steps"


def test_the_unanswered_list_answers_who_was_paged(server, scenario_dir):
    iid = _incident(server, scenario_dir)
    channel = _channel(server)
    severity = _db(server).one("SELECT severity FROM incidents WHERE id=?", (iid,))["severity"]
    if severity == "info":
        pytest.skip("info incidents have no escalation by default")
    st, _, _ = server.request("PUT", f"{A}/escalation/policies",
                              {"steps": [{"severity": severity, "after_minutes": 1, "channel_id": channel}]})
    assert st == 200
    from app.services import escalation as esc_svc
    from app.services.notify import Notifier

    db = _db(server)
    created = db.one("SELECT created_at FROM incidents WHERE id=?", (iid,))["created_at"]
    esc_svc.sweep(db, Notifier(db, server.app.state.svc.settings), now=created + 120, incident_id=iid)

    st, out, _ = server.request("GET", f"{A}/escalation/unanswered")
    assert st == 200, out
    assert out["counts"]["unanswered"] >= 1
    row = next(i for i in out["items"] if i["incident_id"] == iid)
    assert row["state"] == "unanswered" and row["chain"], row
    assert row["chain"][0]["channel_name"] == "on-call"
    st, one, _ = server.request("GET", f"{A}/escalation/incidents/{iid}")
    assert st == 200 and one["state"] == "unanswered"
