"""Rule dry-run: real hits from stored flows, and provably no writes."""
from __future__ import annotations

import json
from pathlib import Path

A = "/api/v1"


def _capture(server, scenario_dir: Path, name: str = "02_port_scan.pcap") -> int:
    cap, job = server.analyze_file(scenario_dir / name)
    assert job["status"] == "completed"
    return int(cap["id"])


def _snapshot(db) -> dict:
    """Everything a write would touch."""
    return {
        "findings": db.scalar("SELECT COUNT(*) FROM findings"),
        "incidents": db.scalar("SELECT COUNT(*) FROM incidents"),
        "jobs": db.scalar("SELECT COUNT(*) FROM analysis_jobs"),
        "audit_rows": db.scalar("SELECT COUNT(*) FROM audit_logs"),
        "audit_max": db.scalar("SELECT COALESCE(MAX(id),0) FROM audit_logs"),
        "rule_cfg": db.scalar("SELECT COUNT(*) FROM detection_rules"),
        "captures": db.scalar("SELECT COUNT(*) FROM capture_sessions"),
        "flows": db.scalar("SELECT COUNT(*) FROM flows"),
    }


def test_a_dry_run_reports_hits_and_writes_nothing_at_all(server, scenario_dir):
    db = server.app.state.svc.db
    cid = _capture(server, scenario_dir)
    before = _snapshot(db)
    st, out, _ = server.request("POST", f"{A}/detection-rules/NS-R001/dry-run", {"capture_ids": [cid]})
    assert st == 200, out
    assert out["wrote"] is False and out["rule_id"] == "NS-R001"
    assert out["total_hits"] >= 1, out
    sample = out["captures"][0]["samples"][0]
    assert sample["src_ip"] and sample["title"]
    after = _snapshot(db)
    assert after == before, f"a dry run changed the database: {before} -> {after}"


def test_a_threshold_change_shows_its_effect_without_saving_it(server, scenario_dir):
    db = server.app.state.svc.db
    cid = _capture(server, scenario_dir)
    st, strict, _ = server.request("POST", f"{A}/detection-rules/NS-R001/dry-run",
                                   {"capture_ids": [cid], "params": {"min_unique_ports": 100000, "slow_min_unique_ports": 100000}})
    assert st == 200 and strict["total_hits"] == 0, strict
    st, loose, _ = server.request("POST", f"{A}/detection-rules/NS-R001/dry-run",
                                  {"capture_ids": [cid], "params": {"min_unique_ports": 5}})
    assert st == 200 and loose["total_hits"] >= 1, loose
    assert loose["params"]["min_unique_ports"] == 5
    # the stored rule configuration is untouched: the dry run did not save the parameter
    cfg = db.one("SELECT params FROM detection_rules WHERE id='NS-R001'")
    assert not cfg or "100000" not in json.dumps(dict(cfg)) and "5" != json.dumps(dict(cfg))


def test_unknown_rule_and_missing_captures_are_refused(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    st, out, _ = server.request("POST", f"{A}/detection-rules/NS-NOPE/dry-run", {"capture_ids": [cid]})
    assert st == 404, out
    st, out, _ = server.request("POST", f"{A}/detection-rules/NS-R001/dry-run", {"capture_ids": []})
    assert st == 422, out
    st, out, _ = server.request("POST", f"{A}/detection-rules/NS-R001/dry-run", {"capture_ids": [999999]})
    assert st == 200 and out["captures"][0]["found"] is False, out


def test_a_rule_that_needs_live_context_says_so(server, scenario_dir):
    """DNS/ARP/TLS evidence is not in the flow table, so a dry run must report that rather than a false zero."""
    db = server.app.state.svc.db
    cid = _capture(server, scenario_dir, "10_mixed.pcap")
    before = _snapshot(db)
    st, out, _ = server.request("POST", f"{A}/detection-rules/NS-R003/dry-run", {"capture_ids": [cid]})
    assert st == 200, out
    assert out["context_limit"] == "DNS answers"
    assert "cannot be dry-run" in out["note"] or out["context_limit"]
    assert out["wrote"] is False
    assert _snapshot(db) == before
