"""Redaction has to hold in every format, asserted on the fields that actually carry identifiers.

The inventory is not a guess: it was produced by dumping a real report and listing every path whose value contains an
address. `_address_paths` recomputes it at run time, so a new address-bearing field fails the test instead of slipping
through.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

A = "/api/v1"
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAC = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")


def _capture(server, scenario_dir: Path) -> int:
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    assert job["status"] == "completed"
    return int(cap["id"])


def _address_paths(obj, path="") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out += _address_paths(v, f"{path}.{k}" if path else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out += _address_paths(v, f"{path}[{i}]")
    elif isinstance(obj, str) and (IP.search(obj) or MAC.search(obj)):
        out.append((path, obj))
    return out


def _report_json(server, body: dict) -> tuple[dict, str]:
    st, report, _ = server.request("POST", f"{A}/reports", body)
    assert st == 201, report
    st2, raw, _ = server.request("GET", report["download_url"])
    assert st2 == 200
    text = raw.decode() if isinstance(raw, bytes) else (raw if isinstance(raw, str) else json.dumps(raw))
    return json.loads(text), text


def test_the_inventory_of_address_bearing_report_fields_is_not_empty(server, scenario_dir):
    """Guard: if this finds nothing, the leak tests below would pass vacuously."""
    cid = _capture(server, scenario_dir)
    data, _ = _report_json(server, {"capture_id": cid, "format": "json", "redact": False})
    paths = _address_paths(data)
    assert len(paths) >= 10, f"expected a report full of addresses, found {len(paths)}: {paths[:5]}"
    tops = {p.split(".")[0].split("[")[0] for p, _ in paths}
    assert {"incidents", "findings", "devices", "top_flows_by_bytes"} <= tops, tops


def test_a_json_report_leaks_nothing_when_redaction_is_on(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    raw_data, _ = _report_json(server, {"capture_id": cid, "format": "json", "redact": False})
    originals = {value for _, value in _address_paths(raw_data)}
    assert originals
    data, text = _report_json(server, {"capture_id": cid, "format": "json"})
    leaked = _address_paths(data)
    assert not leaked, f"redacted report still carries addresses at {[p for p, _ in leaked][:5]}"
    for original in originals:
        for ip in IP.findall(original):
            assert ip not in text, f"{ip} survived redaction in the JSON report"
    assert "ip-1" in text, "pseudonyms should be present so the report still reads"


def test_an_html_report_leaks_nothing_when_redaction_is_on(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    raw_data, _ = _report_json(server, {"capture_id": cid, "format": "json", "redact": False})
    ips = {ip for _, value in _address_paths(raw_data) for ip in IP.findall(value)}
    assert ips
    st, report, _ = server.request("POST", f"{A}/reports", {"capture_id": cid, "format": "html"})
    assert st == 201
    st2, raw, _ = server.request("GET", report["download_url"])
    html = raw.decode() if isinstance(raw, bytes) else (raw if isinstance(raw, str) else json.dumps(raw))
    assert "<html" in html.lower()
    assert not [ip for ip in ips if ip in html], "the rendered HTML leaked a real address"
    assert "ip-" in html


def test_report_redaction_can_be_turned_off_and_is_audited(server, scenario_dir):
    db = server.app.state.svc.db
    cid = _capture(server, scenario_dir)
    data, _ = _report_json(server, {"capture_id": cid, "format": "json", "redact": False})
    assert _address_paths(data), "with redaction off the report must carry the real addresses"
    assert db.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='report.create.redaction_disabled'") == 1
    row = db.query("SELECT detail FROM audit_logs WHERE action='report.create' ORDER BY id DESC LIMIT 1")[0]
    assert json.loads(row["detail"])["redact"] is False


def test_an_evidence_pack_is_redacted_and_says_it_is_unsigned(server, scenario_dir):
    db = server.app.state.svc.db
    cid = _capture(server, scenario_dir)
    fid = db.scalar("SELECT id FROM findings WHERE capture_id=? ORDER BY id LIMIT 1", (cid,))
    st, pack, _ = server.request("GET", f"{A}/findings/{fid}/evidence-pack")
    assert st == 200, pack
    assert pack["redaction"]["applied"] is True and pack["redaction"]["signed"] is False
    assert "signature" not in pack
    leaked = _address_paths(pack)
    assert not leaked, f"the redacted pack still carries addresses: {[p for p, _ in leaked][:5]}"
    st2, out, _ = server.request("POST", f"{A}/evidence/verify", {"pack": pack})
    assert st2 == 200 and out["reason"] == "signature_removed_by_redaction", out
    assert "tampering" in out["explanation"]
    st3, raw, _ = server.request("GET", f"{A}/findings/{fid}/evidence-pack?redact=0")
    assert st3 == 200 and "signature" in raw and _address_paths(raw)
    st4, out4, _ = server.request("POST", f"{A}/evidence/verify", {"pack": raw})
    assert st4 == 200 and out4.get("valid") is True, out4
    assert db.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='evidence.pack.redaction_disabled'") == 1
