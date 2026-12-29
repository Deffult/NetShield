"""The NSL rule language, its test harness and rule versioning (Detection Studio).

These tests exercise the language itself (parsing, expressions, aggregates, windows), the harness
against deterministic demo captures, and the API surface an analyst uses: create, validate, version,
test, enable, export and delete.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from app.core.config import Settings
from app.database.db import Database
from app.detection.dsl import DslError, aggregate, compile_rule, evaluate, grammar, parse_document, parse_expr, validate
from app.detection.engine import run_detection
from app.detection.harness import run_rule_source
from app.services.pipeline import process_capture

A = "/api/v1"

SCAN_RULE = """
id: CUS-scan-probe
name: Many refused connections to one host
severity: medium
category: Custom detection
match: flow
where: dst_scope == 'internal' and failed and dst_port < 1024
window_seconds: 60
group_by: [src_ip, dst_ip]
aggregate:
  attempts: count()
  ports: count_distinct(dst_port)
having:
  - attempts >= 100
  - ports >= 50
entity: src_ip
title: "{attempts} refused probes from {src_ip} to {dst_ip}"
summary: "{attempts} failed connections to {ports} ports on {dst_ip} within {window_seconds}s."
"""


# ---------------------------------------------------------------- language
def test_yaml_subset_parses_mappings_lists_and_scalars():
    doc = parse_document(
        """
        # a comment
        id: CUS-x1
        name: "Quoted: name"
        severity: high
        window_seconds: 60
        group_by: [src_ip, dst_ip]
        aggregate:
          n: count()
          sent: sum(bytes_fwd)
        having:
          - n >= 3
          - sent > 1000
        enabled: true
        """
    )
    assert doc["id"] == "CUS-x1" and doc["name"] == "Quoted: name"
    assert doc["window_seconds"] == 60 and doc["enabled"] is True
    assert doc["group_by"] == ["src_ip", "dst_ip"]
    assert doc["aggregate"] == {"n": "count()", "sent": "sum(bytes_fwd)"}
    assert doc["having"] == ["n >= 3", "sent > 1000"]


def test_json_document_is_accepted_too():
    doc = parse_document(json.dumps({"id": "CUS-j1", "name": "n", "severity": "low", "category": "c", "match": "flow", "aggregate": {"n": "count()"}}))
    assert doc["id"] == "CUS-j1"


def test_tabs_are_rejected_with_a_line_number():
    with pytest.raises(DslError) as exc:
        parse_document("id: CUS-x1\n\tname: n\n")
    assert "tab" in str(exc.value) and "line 2" in str(exc.value)


def test_expressions_respect_precedence_and_functions():
    row = {"src_scope": "internal", "bytes_fwd": 900, "dst_ip": "203.0.113.9", "qname": "A1b2.example.test"}
    assert evaluate(parse_expr("src_scope == 'internal' and bytes_fwd > 100"), row) is True
    assert evaluate(parse_expr("src_scope == 'external' or bytes_fwd * 2 > 1000"), row) is True
    assert evaluate(parse_expr("not (bytes_fwd > 1000)"), row) is True
    assert evaluate(parse_expr("startswith(lower(qname), 'a1b2')"), row) is True
    assert evaluate(parse_expr("matches(qname, '^[A-Za-z0-9]{4}\\.')"), row) is True
    assert evaluate(parse_expr("len(qname) > 10 and dst_ip in ['203.0.113.9']"), row) is True


def test_missing_fields_compare_false_instead_of_raising():
    assert evaluate(parse_expr("no_such_field > 1"), {}) is False
    assert evaluate(parse_expr("no_such_field == 'x'"), {}) is False
    assert evaluate(parse_expr("coalesce(no_such_field, 'fallback') == 'fallback'"), {}) is True


def test_validation_reports_missing_unknown_and_malformed_keys():
    problems = validate({"id": "x", "name": "n", "severity": "urgent", "category": "c", "match": "packets", "wat": 1})
    text = " | ".join(problems)
    assert "missing required key 'aggregate'" not in text  # aggregate is not required, having/aggregate presence is checked together
    assert "unknown key 'wat'" in text
    assert "severity must be one of" in text
    assert "match must be one of" in text
    assert "id must start with a letter" in text


def test_rule_without_aggregate_or_having_is_rejected():
    problems = validate({"id": "CUS-1", "name": "n", "severity": "low", "category": "c", "match": "flow"})
    assert any("at least one of aggregate or having" in p for p in problems)


def test_invalid_regular_expression_is_reported_not_crashed():
    with pytest.raises(DslError) as exc:
        evaluate(parse_expr("matches(qname, '([')"), {"qname": "a.test"})
    assert "invalid regular expression" in str(exc.value)


def test_aggregates_count_sum_distinct_and_median():
    spec = compile_rule(
        """
id: CUS-agg
name: agg
severity: low
category: c
match: flow
aggregate:
  n: count()
  total: sum(bytes_fwd)
  ports: count_distinct(dst_port)
  targets: distinct(dst_ip)
  mid: median(bytes_fwd)
  biggest: max(bytes_fwd)
having: ["n > 0"]
"""
    ).aggregates
    rows = [{"bytes_fwd": 100, "dst_port": 80, "dst_ip": "a"}, {"bytes_fwd": 300, "dst_port": 80, "dst_ip": "b"}, {"bytes_fwd": 200, "dst_port": 443, "dst_ip": "a"}]
    out = aggregate(spec, rows)
    assert out == {"n": 3, "total": 600, "ports": 2, "targets": ["a", "b"], "mid": 200, "biggest": 300}


def test_windows_are_tumbling_so_two_separated_bursts_give_two_findings():
    rule = compile_rule(
        """
id: CUS-windows
name: windows
severity: low
category: c
match: dns
where: src == '192.168.1.10'
window_seconds: 60
group_by: [src]
aggregate:
  n: count()
having: ["n >= 3"]
entity: src
title: "burst of {n}"
"""
    )
    from app.detection.context import AnalysisContext, DnsEvent

    ctx = AnalysisContext(window_seconds=10)
    base = 1_700_000_000.0
    for k in range(3):
        ctx.dns.append(DnsEvent(base + k, "192.168.1.10", "192.168.1.53", f"a{k}.example.test", 1, False, 0))
    for k in range(4):
        ctx.dns.append(DnsEvent(base + 120 + k, "192.168.1.10", "192.168.1.53", f"b{k}.example.test", 1, False, 0))
    ctx.finalize()
    found = rule.run(ctx)
    assert len(found) == 2
    assert {f.title for f in found} == {"burst of 3", "burst of 4"}


def test_grammar_endpoint_describes_the_language():
    g = grammar()
    assert g["document"]["required"] == ["id", "name", "severity", "category", "match"]
    assert "flow" in g["streams"] and "dst_port" in g["streams"]["flow"]
    assert "count_distinct(expr)" in g["aggregates"]
    assert "tumbling" in g["semantics"]["windows"]
    assert compile_rule(g["example"]).spec.id == "CUS-large-uploads"


# ---------------------------------------------------------------- harness
def _settings(tmp_path: Path) -> Settings:
    return Settings(data_dir=tmp_path / "data")


def _db(tmp_path: Path) -> Database:
    db = Database(tmp_path / "t.db")
    db.init_schema()
    return db


def test_harness_finds_the_scan_and_leaves_benign_traffic_alone(tmp_path):
    db, settings = _db(tmp_path), _settings(tmp_path)
    hit = run_rule_source(SCAN_RULE, db, settings, "scenario:02_port_scan", {"min_findings": 1, "expect_entity": "192.168.1.14"})
    assert hit.ok, hit.problems
    assert hit.findings[0]["entity"] == "192.168.1.14"
    assert hit.findings[0]["metrics"]["attempts"] > 100
    clean = run_rule_source(SCAN_RULE, db, settings, "scenario:01_normal_browsing", {"min_findings": 0, "max_findings": 0})
    assert clean.ok and clean.findings == []


def test_harness_reports_a_failed_expectation_instead_of_passing(tmp_path):
    res = run_rule_source(SCAN_RULE, _db(tmp_path), _settings(tmp_path), "scenario:01_normal_browsing", {"min_findings": 3})
    assert res.ok is False
    assert any("expected at least 3" in p for p in res.problems)


def test_harness_reports_a_bad_capture_reference(tmp_path):
    res = run_rule_source(SCAN_RULE, _db(tmp_path), _settings(tmp_path), "scenario:does_not_exist")
    assert res.ok is False and "unknown demo scenario" in res.problems[0]


def test_engine_isolates_a_crashing_custom_rule(tmp_path):
    class Boom:
        spec = type("S", (), {"id": "CUS-boom"})()

        def run(self, ctx: Any) -> Any:
            raise RuntimeError("kaboom")

    ctx = process_capture(str(Path(__file__).parent.parent / "app" / "testdata" / ".." / ".." / ".." / "data" / "samples" / "01_normal_browsing.pcap"), _settings(tmp_path)).ctx
    det = run_detection(ctx, {}, [Boom()])
    assert "CUS-boom" in det.rule_errors and "kaboom" in det.rule_errors["CUS-boom"]
    assert det.rule_counts["CUS-boom"] == 0


# ---------------------------------------------------------------- API
def test_create_read_and_list_a_rule(server):
    st, rule, _ = server.request("POST", f"{A}/studio/rules", {"source": SCAN_RULE})
    assert st == 201, rule
    assert rule["id"] == "CUS-scan-probe" and rule["version"] == 1 and rule["enabled"] is True
    assert rule["versions"][0]["version"] == 1
    _, listed, _ = server.get(f"{A}/studio/rules")
    assert [r["id"] for r in listed["items"]] == ["CUS-scan-probe"]
    assert listed["counts"]["rules"] == 1
    _, one, _ = server.get(f"{A}/studio/rules/CUS-scan-probe")
    assert one["source"].strip().startswith("id: CUS-scan-probe")


def test_saving_unchanged_source_does_not_create_a_version(server):
    server.request("POST", f"{A}/studio/rules", {"source": SCAN_RULE})
    st, same, _ = server.request("PUT", f"{A}/studio/rules/CUS-scan-probe", {"source": SCAN_RULE})
    assert st == 200 and same["version"] == 1 and len(same["versions"]) == 1
    changed = SCAN_RULE.replace("attempts >= 100", "attempts >= 200")
    st, bumped, _ = server.request("PUT", f"{A}/studio/rules/CUS-scan-probe", {"source": changed})
    assert st == 200 and bumped["version"] == 2 and len(bumped["versions"]) == 2
    assert bumped["versions"][0]["content_hash"] != bumped["versions"][1]["content_hash"]


def test_a_rule_that_does_not_validate_is_rejected_with_reasons(server):
    st, body, _ = server.request("POST", f"{A}/studio/rules", {"source": "id: CUS-bad\nname: bad\nseverity: nope\ncategory: c\nmatch: flow\naggregate:\n  n: count()\n"})
    assert st == 422 and body["error"]["code"] == "rule_invalid"
    assert any("severity" in p for p in body["error"]["details"]["problems"])
    _, listed, _ = server.get(f"{A}/studio/rules")
    assert listed["items"] == []


def test_validate_endpoint_returns_the_compiled_spec_and_hash(server):
    st, body, _ = server.request("POST", f"{A}/studio/validate", {"source": SCAN_RULE})
    assert st == 200 and body["ok"] is True
    assert body["spec"]["id"] == "CUS-scan-probe" and len(body["hash"]) == 64
    st, bad, _ = server.request("POST", f"{A}/studio/validate", {"source": "id: CUS-x\nname: n\nseverity: low\ncategory: c\nmatch: dns\nhaving: ['n >=']"})
    assert st == 200 and bad["ok"] is False and bad["problems"]


def test_adhoc_run_reports_findings_for_a_demo_scenario(server):
    st, body, _ = server.request("POST", f"{A}/studio/run", {"source": SCAN_RULE, "capture_ref": "scenario:02_port_scan", "min_findings": 1, "expect_entity": "192.168.1.14"})
    assert st == 200 and body["ok"] is True, body
    assert body["findings"][0]["entity"] == "192.168.1.14"
    assert body["events_considered"] > 0


def test_harness_test_cases_record_pass_and_fail(server):
    server.request("POST", f"{A}/studio/rules", {"source": SCAN_RULE})
    st, case, _ = server.request("POST", f"{A}/studio/rules/CUS-scan-probe/tests",
                                 {"name": "finds the scan", "capture_ref": "scenario:02_port_scan", "min_findings": 1, "expect_entity": "192.168.1.14"})
    assert st == 201, case
    st, run, _ = server.request("POST", f"{A}/studio/tests/{case['id']}/run", {})
    assert st == 200 and run["ok"] == 1 and run["findings"] == 1
    st, bad, _ = server.request("POST", f"{A}/studio/rules/CUS-scan-probe/tests",
                                {"name": "must be quiet on browsing", "capture_ref": "scenario:01_normal_browsing", "min_findings": 1})
    assert st == 201
    st, fail, _ = server.request("POST", f"{A}/studio/tests/{bad['id']}/run", {})
    assert st == 200 and fail["ok"] == 0 and json.loads(fail["problems"])[0].startswith("expected at least 1")
    st, allr, _ = server.request("POST", f"{A}/studio/rules/CUS-scan-probe/run", {})
    assert st == 200 and allr["tests"] == 2 and allr["passed"] == 1
    _, one, _ = server.get(f"{A}/studio/rules/CUS-scan-probe")
    assert len(one["tests"]) == 2 and one["runs"] and one["tests"][0]["last_run"] is not None


def test_enabled_custom_rule_runs_in_a_real_analysis(server, scenario_dir: Path):
    server.request("POST", f"{A}/studio/rules", {"source": SCAN_RULE})
    cap, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, findings, _ = server.get(f"{A}/findings?capture_id={cap['id']}&rule_id=CUS-scan-probe")
    assert findings["total"] >= 1, findings
    f = findings["items"][0]
    assert f["src_ip"] == "192.168.1.14"
    _, detail, _ = server.get(f"{A}/findings/{f['id']}")
    assert len(detail["evidence"]["rule_hash"]) == 64
    assert "id: CUS-scan-probe" in detail["evidence"]["rule_source"]


def test_disabled_custom_rule_does_not_run(server, scenario_dir: Path):
    server.request("POST", f"{A}/studio/rules", {"source": SCAN_RULE})
    st, _, _ = server.request("PATCH", f"{A}/studio/rules/CUS-scan-probe", {"enabled": False})
    assert st == 200
    cap, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, findings, _ = server.get(f"{A}/findings?capture_id={cap['id']}&rule_id=CUS-scan-probe")
    assert findings["total"] == 0


def test_export_bundle_and_delete(server):
    server.request("POST", f"{A}/studio/rules", {"source": SCAN_RULE})
    server.request("POST", f"{A}/studio/rules/CUS-scan-probe/tests", {"name": "t", "capture_ref": "scenario:02_port_scan"})
    _, bundle, _ = server.get(f"{A}/studio/export")
    assert bundle["format"] == "netshield-nsl-bundle/1"
    assert bundle["rules"][0]["content_hash"] == compile_rule(SCAN_RULE).spec.content_hash
    st, _, _ = server.request("DELETE", f"{A}/studio/rules/CUS-scan-probe", {})
    assert st == 200
    _, after, _ = server.get(f"{A}/studio/rules")
    assert after["items"] == [] and after["counts"]["tests"] == 0


def test_unknown_rule_and_test_ids_return_404(server):
    st, body, _ = server.get(f"{A}/studio/rules/CUS-nope")
    assert st == 404 and body["error"]["code"] == "not_found"
    st, _, _ = server.request("POST", f"{A}/studio/tests/999/run", {})
    assert st == 404
    st, _, _ = server.request("DELETE", f"{A}/studio/tests/999", {})
    assert st == 404
