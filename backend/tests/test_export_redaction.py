"""Exports are redacted by default, the opt-out is recorded, and the database is never altered."""
from __future__ import annotations

import json
from pathlib import Path

A = "/api/v1"


def _analysed(server, scenario_dir: Path) -> int:
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    assert job["status"] == "completed"
    return int(cap["project_id"])


def test_an_export_is_redacted_by_default_and_still_imports(server, scenario_dir):
    db = server.app.state.svc.db
    pid = _analysed(server, scenario_dir)
    original = [r["src_ip"] for r in db.query("SELECT src_ip FROM findings WHERE project_id=? AND src_ip IS NOT NULL", (pid,))]
    assert original, "the scenario should produce findings with a source address"
    st, body, _ = server.request("GET", f"{A}/projects/{pid}/export")
    assert st == 200, body
    bundle = body if isinstance(body, dict) else json.loads(body)
    text = json.dumps(bundle)
    assert bundle["redaction"]["applied"] is True
    assert bundle["redaction"]["fields"] == {"ip": True, "mac": True, "hostname": True, "username": True}
    for ip in original:
        assert ip not in text, f"{ip} survived redaction"
    assert "ip-1" in text, "a pseudonym should be present so the bundle still reads coherently"
    assert [r["src_ip"] for r in db.query("SELECT src_ip FROM findings WHERE project_id=? AND src_ip IS NOT NULL", (pid,))] == original
    st2, imported, _ = server.request("POST", f"{A}/projects/import?name=Imported%20redacted", {"bundle": bundle})
    assert st2 in (200, 201), imported
    new_pid = imported.get("project_id") or imported.get("id")
    imported_ips = [r["src_ip"] for r in db.query("SELECT src_ip FROM findings WHERE project_id=?", (new_pid,))]
    assert imported_ips and all(i.startswith("ip-") for i in imported_ips if i), imported_ips


def test_opting_out_keeps_the_real_values_and_is_audited(server, scenario_dir):
    db = server.app.state.svc.db
    pid = _analysed(server, scenario_dir)
    original = [r["src_ip"] for r in db.query("SELECT src_ip FROM findings WHERE project_id=? AND src_ip IS NOT NULL", (pid,))]
    st, body, _ = server.request("GET", f"{A}/projects/{pid}/export?redact=0")
    assert st == 200
    bundle = body if isinstance(body, dict) else json.loads(body)
    assert bundle["redaction"]["applied"] is False
    assert any(ip in json.dumps(bundle) for ip in original), "an explicit opt-out must keep the real values"
    rows = db.query("SELECT action, detail FROM audit_logs WHERE action='project.export.redaction_disabled'")
    assert len(rows) == 1 and "redact=0" in rows[0]["detail"]
    server.request("GET", f"{A}/projects/{pid}/export")
    last = db.query("SELECT detail FROM audit_logs WHERE action='project.export' ORDER BY id DESC LIMIT 1")[0]
    assert json.loads(last["detail"])["redacted"] is True


def test_a_field_can_be_turned_off_without_turning_all_redaction_off(server, scenario_dir):
    from app.services.project_io import export_project

    db = server.app.state.svc.db
    pid = _analysed(server, scenario_dir)
    bundle = export_project(db, pid, redact=True, redact_fields={"mac": False})
    assert bundle["redaction"]["fields"]["mac"] is False
    assert bundle["redaction"]["fields"]["ip"] is True
    assert bundle["redaction"]["pseudonyms"]["ip"] > 0
