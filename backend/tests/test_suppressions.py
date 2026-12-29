"""Suppressions: reason and author required, expiry evaluated on read, suppressed findings still findable."""
from __future__ import annotations

import json
import time
from pathlib import Path

A = "/api/v1"


def _capture(server, scenario_dir: Path) -> int:
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    assert job["status"] == "completed"
    return int(cap["id"])


def _findings(server, cid: int, **params) -> dict:
    q = "&".join(f"{k}={v}" for k, v in params.items())
    st, out, _ = server.request("GET", f"{A}/findings?capture_id={cid}&page_size=200" + (f"&{q}" if q else ""))
    assert st == 200, out
    return out


def test_a_suppression_hides_the_findings_and_says_how_many(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    before = _findings(server, cid)
    target = next(f for f in before["items"] if f["rule_id"] == "NS-R001")
    st, sup, _ = server.request("POST", f"{A}/suppressions", {"scope": "rule", "rule_id": "NS-R001", "entity": target["src_ip"],
                                                             "reason": "authorised vulnerability scanner"})
    assert st == 201, sup
    assert sup["active"] is True and sup["created_by"] and sup["reason"] == "authorised vulnerability scanner"
    after = _findings(server, cid)
    assert after["suppressed"] >= 1
    assert not [f for f in after["items"] if f["rule_id"] == "NS-R001" and f["src_ip"] == target["src_ip"]]
    # the finding is not gone: it is still there with the flag when asked for
    shown = _findings(server, cid, include_suppressed=1)
    flagged = [f for f in shown["items"] if f.get("suppressed")]
    assert flagged and flagged[0]["suppressed"]["reason"] == "authorised vulnerability scanner"
    st, detail, _ = server.request("GET", f"{A}/findings/{target['id']}")
    assert st == 200 and detail["suppressed"]["id"] == sup["id"]


def test_an_expired_suppression_stops_suppressing_by_itself(server, scenario_dir):
    """No cleanup job, no flag to flip: the read path evaluates the expiry, so time alone ends it."""
    cid = _capture(server, scenario_dir)
    db = server.app.state.svc.db
    st, sup, _ = server.request("POST", f"{A}/suppressions", {"scope": "rule", "rule_id": "NS-R001",
                                                             "reason": "scanner, for one hour", "expires_at": time.time() + 3600})
    assert st == 201 and sup["active"] is True
    assert _findings(server, cid)["suppressed"] >= 1
    # move the expiry into the past, exactly as time passing would
    db.execute("UPDATE suppressions SET expires_at=? WHERE id=?", (time.time() - 1, sup["id"]))
    assert _findings(server, cid)["suppressed"] == 0, "an expired suppression must not suppress anything"
    st, listing, _ = server.request("GET", f"{A}/suppressions?active=1")
    assert st == 200 and all(s["id"] != sup["id"] for s in listing["items"]), "it should drop out of the active list"
    st, allrows, _ = server.request("GET", f"{A}/suppressions?active=0")
    expired = [s for s in allrows["items"] if s["id"] == sup["id"]]
    assert expired and expired[0]["expired"] is True and expired[0]["active"] is False


def test_a_reason_and_an_author_are_required_and_recorded(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    db = server.app.state.svc.db
    st, out, _ = server.request("POST", f"{A}/suppressions", {"scope": "rule", "rule_id": "NS-R001", "reason": "no"})
    assert st == 422 and "reason" in json.dumps(out), out
    st, out, _ = server.request("POST", f"{A}/suppressions", {"scope": "rule", "rule_id": "NS-R001",
                                                             "reason": "expired already", "expires_at": time.time() - 10})
    assert st == 422 and "past" in out["error"]["message"], out
    st, out, _ = server.request("POST", f"{A}/suppressions", {"scope": "finding", "finding_id": 999999, "reason": "no such finding"})
    assert st == 404, out
    st, sup, _ = server.request("POST", f"{A}/suppressions", {"scope": "rule", "rule_id": "NS-R001", "reason": "known scanner"})
    assert st == 201
    row = db.query("SELECT detail FROM audit_logs WHERE action='suppression.create' ORDER BY id DESC LIMIT 1")[0]
    detail = json.loads(row["detail"])
    assert detail["reason"] == "known scanner" and sup["created_by"] in ("local", "admin")


def test_revoking_a_suppression_restores_the_findings(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    st, sup, _ = server.request("POST", f"{A}/suppressions", {"scope": "rule", "rule_id": "NS-R001", "reason": "temporary mute"})
    assert st == 201 and _findings(server, cid)["suppressed"] >= 1
    st, out, _ = server.request("DELETE", f"{A}/suppressions/{sup['id']}")
    assert st == 200 and out["active"] is False
    assert _findings(server, cid)["suppressed"] == 0
    assert server.app.state.svc.db.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='suppression.revoke'") == 1


def test_a_finding_scoped_suppression_only_hides_that_finding(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    items = _findings(server, cid)["items"]
    target = items[0]
    same_rule = [f for f in items[1:] if f["rule_id"] == target["rule_id"]]
    st, sup, _ = server.request("POST", f"{A}/suppressions", {"scope": "finding", "finding_id": target["id"], "reason": "one known false positive"})
    assert st == 201
    after = _findings(server, cid, include_suppressed=1)["items"]
    by_id = {f["id"]: f for f in after}
    assert by_id[target["id"]]["suppressed"]["id"] == sup["id"]
    for f in same_rule:
        assert "suppressed" not in by_id[f["id"]], "a finding-scoped suppression must not touch its siblings"
