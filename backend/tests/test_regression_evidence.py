"""Rule regression harness, signed evidence packs, and the evaluation endpoint."""
from __future__ import annotations

import json


from app.services import evidence

A = "/api/v1"


# ---------------------------------------------------------------- regression harness
def test_baseline_then_compare_reports_no_change(server, scenario_dir):
    cap, _ = server.analyze_file(scenario_dir / "10_mixed.pcap")
    st, base, _ = server.request("POST", f"{A}/regression/baselines", {"capture_id": cap["id"], "label": "before"})
    assert st == 201, base
    assert base["findings"] >= 4 and base["stats"]["flows"] > 100
    st, diff, _ = server.request("POST", f"{A}/regression/compare", {"baseline_id": base["id"]})
    assert st == 200, diff
    assert diff["unchanged"] is True and diff["added"] == [] and diff["removed"] == []
    assert diff["before"]["findings"] == diff["after"]["findings"]
    assert "no change" in diff["verdict"]


def test_compare_detects_a_rule_that_stopped_firing(server, scenario_dir, monkeypatch):
    from app.detection.rules.scans import PortScan

    cap, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    st, base, _ = server.request("POST", f"{A}/regression/baselines", {"capture_id": cap["id"], "label": "with NS-R001"})
    assert st == 201 and any("NS-R001" in f for f in json.loads(json.dumps(base))["rules"])
    monkeypatch.setattr(PortScan, "evaluate", lambda self, ctx, params: [])
    st, diff, _ = server.request("POST", f"{A}/regression/compare", {"baseline_id": base["id"]})
    assert st == 200
    assert diff["unchanged"] is False
    assert diff["removed"], "blinding a rule must show up as removed findings"
    removed_rules = {x.split("|")[0] for x in diff["removed"]}
    assert "NS-R001" in removed_rules
    # NS-R017 (scan classification) requires NS-R001/NS-R002, so blinding the scan rule legitimately removes the
    # classification too; nothing else may disappear, which is what keeps this a test of the diff rather than of the graph.
    assert removed_rules <= {"NS-R001", "NS-R017"}, removed_rules
    assert "gone" in diff["verdict"]


def test_baseline_listing_and_delete(server, scenario_dir):
    cap, _ = server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    st, base, _ = server.request("POST", f"{A}/regression/baselines", {"capture_id": cap["id"], "label": "benign"})
    assert st == 201 and base["findings"] == 0
    st, listing, _ = server.request("GET", f"{A}/regression/baselines")
    assert st == 200 and listing["count"] == 1 and listing["note"]
    st, gone, _ = server.request("DELETE", f"{A}/regression/baselines?baseline_id={base['id']}")
    assert st == 200 and gone["deleted"] == base["id"]
    st, listing, _ = server.request("GET", f"{A}/regression/baselines")
    assert listing["count"] == 0


def test_unknown_capture_or_baseline_is_an_error(server):
    st, body, _ = server.request("POST", f"{A}/regression/baselines", {"capture_id": 999, "label": "x"})
    assert st == 422 and "does not exist" in json.dumps(body)
    st, body, _ = server.request("POST", f"{A}/regression/compare", {"baseline_id": 4242})
    assert st == 422


# ---------------------------------------------------------------- evidence packs
def test_evidence_pack_carries_rule_flows_capture_hash_and_signature(server, scenario_dir):
    cap, _ = server.analyze_file(scenario_dir / "10_mixed.pcap")
    fid = server.get(f"{A}/findings?limit=1")[1]["items"][0]["id"]
    # the signed artifact is the unredacted pack; the default pack is redacted and therefore unsigned by design
    st, pack, headers = server.request("GET", f"{A}/findings/{fid}/evidence-pack?redact=0")
    assert st == 200, pack
    assert pack["pack_version"] == 1 and len(pack["signature"]) == 64
    assert pack["rule"]["source_sha256"] and pack["rule"]["limitations"]
    assert pack["rule"]["parameters"]
    assert pack["capture"]["sha256"] == cap["sha256"]
    assert pack["flows"] and "flow_reference_note" in pack
    assert pack["flow_selection"] in ("entity and its destinations", "any flow involving the entity, inside the finding's window", "the capture's flows inside the finding's window")
    assert all(f["src_ip"] == pack["finding"]["src_ip"] or f["dst_ip"] == pack["finding"]["src_ip"] for f in pack["flows"])
    assert "attachment" in headers.get("content-disposition", "")
    st, ver, _ = server.request("POST", f"{A}/evidence/verify", {"pack": pack})
    assert st == 200 and ver["valid"] is True and ver["finding_id"] == fid


def test_an_edited_pack_fails_verification(server, scenario_dir):
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    fid = server.get(f"{A}/findings?limit=1")[1]["items"][0]["id"]
    pack = server.request("GET", f"{A}/findings/{fid}/evidence-pack")[1]
    pack["finding"]["severity"] = "critical"
    st, ver, _ = server.request("POST", f"{A}/evidence/verify", {"pack": pack})
    assert st == 200 and ver["valid"] is False


def test_a_pack_pasted_as_text_still_verifies(server, scenario_dir):
    """The Evidence Packs page posts the pasted pack as text. Parsing and re-serialising it in the browser turns 1.0
    into 1, which changes the manifest and fails the HMAC on a pack nobody edited, so the server parses the text."""
    server.analyze_file(scenario_dir / "10_mixed.pcap")
    fid = server.get(f"{A}/findings?limit=1")[1]["items"][0]["id"]
    pack = server.request("GET", f"{A}/findings/{fid}/evidence-pack?redact=0")[1]
    text = json.dumps(pack)  # 1.0 stays 1.0 here, as it is in the file the page hands out
    assert "1.0" in text
    st, ver, _ = server.request("POST", f"{A}/evidence/verify", {"pack": text})
    assert st == 200 and ver["valid"] is True, ver
    # text that is not a pack is a clear 422, not a 500
    st2, body, _ = server.request("POST", f"{A}/evidence/verify", {"pack": "{not json"})
    assert st2 == 422 and "valid JSON" in json.dumps(body), body


def test_a_pack_without_a_signature_is_rejected(server):
    st, body, _ = server.request("POST", f"{A}/evidence/verify", {"pack": {"finding": {"id": 1}}})
    assert st == 422 and "signature" in json.dumps(body)


def test_pack_for_an_unknown_finding_is_404(server):
    st, _, _ = server.request("GET", f"{A}/findings/999999/evidence-pack")
    assert st == 404


def test_signing_key_is_created_once_and_is_private(tmp_path):
    class S:
        data_dir = tmp_path / "d"

    k1 = evidence.signing_key(S())
    k2 = evidence.signing_key(S())
    assert k1 == k2 and len(k1) >= 32
    assert oct((evidence.key_path(S()).stat().st_mode & 0o777)) == "0o600"


def test_rule_fingerprint_is_honest_about_an_unknown_rule():
    assert evidence.rule_fingerprint("NS-R001")["source_sha256"]
    missing = evidence.rule_fingerprint("CUS-not-here")
    assert missing["present"] is False and "not registered" in missing["note"]


# ---------------------------------------------------------------- evaluation page
def test_evaluation_endpoint_reports_a_missing_artifact_clearly(server, monkeypatch, tmp_path):
    from app.api.v1.endpoints import evaluation as ev

    monkeypatch.setattr(ev, "ARTIFACT", tmp_path / "nope.json")
    st, body, _ = server.request("GET", f"{A}/evaluation/latest")
    assert st == 404 and "no evaluation artifact" in json.dumps(body)


def test_evaluation_endpoint_serves_the_recorded_run(server, monkeypatch, tmp_path):
    from app.api.v1.endpoints import evaluation as ev

    art = tmp_path / "last_run.json"
    art.write_text(json.dumps({
        "generated_at": "2026-12-27 00:00:00 UTC", "environment": {"python": "3.10.12"},
        "evaluation": {"seeds": [1, 2], "scenarios": 21, "runs": 42,
                       "device_level": {"tp": 10, "fp": 1, "fn": 0, "tn": 400, "precision": 0.909, "recall": 1.0, "f1": 0.95, "false_positive_rate": 0.002},
                       "per_rule_recall": {"NS-R001": {"detected": 4, "expected": 4, "recall": 1.0}},
                       "per_scenario": {}, "false_positives": [{"scenario": "x"}], "false_negatives": []},
        "evasion_probes": {"slow_port_scan": {"expected_actor": "192.168.1.14", "expected_rules": ["NS-R001"], "detected_expected_rule_for_actor": False, "all_findings": []}},
    }))
    monkeypatch.setattr(ev, "ARTIFACT", art)
    st, body, _ = server.request("GET", f"{A}/evaluation/latest")
    assert st == 200, body
    assert body["device_level"]["tp"] == 10 and body["corpus"]["captures"] == 42
    assert body["evasion"]["caught"] == 0 and body["evasion"]["total"] == 1
    assert len(body["honesty"]) >= 3 and "synthetic" in body["honesty"][0]
    assert body["reproduce"].startswith("python3 -m app.evaluation.evaluate")
