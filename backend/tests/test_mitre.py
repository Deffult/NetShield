"""MITRE ATT&CK mapping: table integrity, propagation to findings, incidents, rules, SIEM export and the coverage view."""
from __future__ import annotations

import json
from pathlib import Path

from app.detection.engine import ALL_RULES
from app.detection import mitre
from app.services import siem_export as se

A = "/api/v1"


def test_every_shipped_rule_has_an_explicit_mapping_decision():
    """A new rule cannot ship without someone deciding its ATT&CK mapping (an empty list is a decision)."""
    assert {r.id for r in ALL_RULES} <= set(mitre.RULE_TECHNIQUES)
    assert set(mitre.RULE_TECHNIQUES) <= {r.id for r in ALL_RULES} | {"NS-X001", "NS-X002"}


def test_table_is_internally_consistent():
    for rid, tids in mitre.RULE_TECHNIQUES.items():
        for t in tids:
            assert mitre._ID.match(t) and t in mitre.TECHNIQUES, (rid, t)
    for t, d in mitre.TECHNIQUES.items():
        assert d["name"] and all(x in mitre.TACTICS for x in d["tactics"]), t
    assert mitre.describe("T1071.004")["url"] == "https://attack.mitre.org/techniques/T1071/004/"


def test_external_technique_ids_are_validated():
    ev = {"mitre": ["T1059", "javascript:alert(1)", "T12", 7, "T1059", "T1059.001"]}
    ids = [t["id"] for t in mitre.techniques_for("NS-X001", ev)]
    assert ids == ["T1059", "T1059.001"]  # malformed values dropped, duplicates removed, unknown ids kept without a made-up name
    assert mitre.techniques_for("NS-X001", {"mitre": "T1059"}) == []


def test_unmapped_rules_stay_unmapped_and_coverage_says_so():
    cov = mitre.coverage({r.id: r.name for r in ALL_RULES})
    assert {r["id"] for r in cov["unmapped_rules"]} >= {"NS-R006", "NS-B001", "NS-R010"}
    listed = {q["id"] for t in cov["tactics"] for q in t["techniques"]}
    assert "T1110" in listed and "T1557.002" in listed and "not a claim" in cov["note"].lower()


def test_siem_formats_carry_techniques():
    f = {"id": 1, "rule_id": "NS-R008", "title": "t", "severity": "high", "src_ip": "10.0.0.1", "dst_ips": ["10.0.0.2"], "first_seen": 1.0, "last_seen": 2.0, "summary": "s",
         "risk_score": 70, "confidence_score": 60, "capture_id": 1, "incident_id": None, "category": "Credential attack indicators", "mitre": mitre.techniques_for("NS-R008")}
    cef = se.to_cef([f], [])
    assert "cs4Label=mitreTechniques" in cef and "cs4=T1110" in cef
    doc = json.loads(se.to_jsonl([f], []))
    assert doc["threat"]["framework"] == "MITRE ATT&CK" and doc["threat"]["technique"]["id"] == ["T1110"]
    no_map = se.to_jsonl([{**f, "rule_id": "NS-R006", "mitre": []}], [])
    assert "threat" not in json.loads(no_map)


def test_api_end_to_end(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "10_mixed.pcap")
    fs = server.get(f"{A}/findings?page_size=200")[1]["items"]
    f1 = next(f for f in fs if f["rule_id"] == "NS-R001")
    detail = server.get(f"{A}/findings/{f1['id']}")[1]
    assert [t["id"] for t in detail["mitre"]] == ["T1046"] and detail["mitre"][0]["name"] == "Network Service Discovery"
    rules = {r["id"]: r for r in server.get(f"{A}/detection-rules")[1]["items"]}
    assert [t["id"] for t in rules["NS-R005"]["mitre"]] == ["T1557.002"] and rules["NS-R006"]["mitre"] == []
    inc = next(i for i in server.get(f"{A}/incidents?page_size=50")[1]["items"] if "192.168.1.14" in i["src_ips"])
    full = server.get(f"{A}/incidents/{inc['id']}")[1]
    assert "T1046" in {t["id"] for t in full["mitre"]}
    cov = server.get(f"{A}/mitre/coverage")[1]
    assert any(t["tactic"] == "Discovery" for t in cov["tactics"])
    exp = server.request("GET", f"{A}/export/events?format=jsonl&kind=both")[1]
    docs = [json.loads(ln) for ln in (exp if isinstance(exp, str) else exp.decode()).splitlines()]
    inc_doc = next(d for d in docs if d["netshield"]["type"] == "incident" and d["source"].get("ip") == "192.168.1.14")
    assert "T1046" in inc_doc["threat"]["technique"]["id"]
    assert all(("threat" in d) == (d["rule"]["id"] not in ("NS-R006", "NS-B001")) for d in docs if d["netshield"]["type"] == "finding")
