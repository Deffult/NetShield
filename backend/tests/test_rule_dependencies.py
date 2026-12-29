"""Rule dependencies: declared, ordered, validated at import, and every drop recorded rather than silent."""
from __future__ import annotations

import pytest

from app.core.config import Settings
from app.detection.engine import (ALL_RULES, ORDERED_RULES, RULES_BY_ID, DependencyError, dependency_graph,
                                  dependency_order, run_detection)
from app.detection.rules.base import Rule
from app.services.analysis import load_enabled_rules, load_rule_config
from app.services.pipeline import process_capture

A = "/api/v1"


def test_the_declared_graph_is_consistent_and_every_edge_says_why():
    graph = dependency_graph()
    assert graph, "the shipped rules should declare at least one dependency, otherwise the feature has no user"
    ids = {r.id for r in ALL_RULES}
    for edge in graph:
        assert edge["requires"] or edge["excludes"]
        assert edge["why"].strip(), f"{edge['rule_id']} declares a dependency without saying why"
        for dep in edge["requires"] + edge["excludes"]:
            assert dep in ids, f"{edge['rule_id']} depends on {dep}, which is not a rule"
            assert dep != edge["rule_id"]
    # the order is a real topological order: every required rule comes first
    position = {r.id: i for i, r in enumerate(ORDERED_RULES)}
    for rule in ALL_RULES:
        for dep in rule.requires:
            assert position[dep] < position[rule.id], f"{rule.id} runs before its requirement {dep}"
    assert len(ORDERED_RULES) == len(ALL_RULES)


def test_an_unknown_dependency_or_a_cycle_is_refused_at_declaration_time():
    class Orphan(Rule):
        id, name, category = "T-TEST-1", "orphan", "test"
        requires = ("NS-NOPE",)

        def evaluate(self, ctx, params):  # pragma: no cover - never reached
            return []

    with pytest.raises(DependencyError):
        dependency_order([*ALL_RULES, Orphan()])

    class A1(Rule):
        id, name, category = "T-TEST-A", "a", "test"
        requires = ("T-TEST-B",)

        def evaluate(self, ctx, params):  # pragma: no cover
            return []

    class B1(Rule):
        id, name, category = "T-TEST-B", "b", "test"
        requires = ("T-TEST-A",)

        def evaluate(self, ctx, params):  # pragma: no cover
            return []

    with pytest.raises(DependencyError) as err:
        dependency_order([A1(), B1()])
    assert "cycle" in str(err.value)


def _detect(scenario_dir, name: str, rule_config=None):
    settings = Settings(data_dir=scenario_dir / "data", host="127.0.0.1", auth_enabled=False)
    from app.main import create_app

    app = create_app(settings)
    db = app.state.svc.db
    try:
        config = rule_config if rule_config is not None else load_rule_config(db)
        res = process_capture(str(scenario_dir / name), settings)
        det = run_detection(res.ctx, config, load_enabled_rules(db))
    finally:
        app.state.svc.shutdown()
    return det


def test_a_scan_classification_without_a_scan_is_dropped_and_the_drop_is_recorded(scenario_dir):
    """NS-R017 uses its own port thresholds, so with NS-R001 blinded it would still classify. The edge stops that."""
    config = {"NS-R001": {"enabled": True, "params": {"min_unique_ports": 5000, "slow_min_unique_ports": 5000}},
              "NS-R002": {"enabled": True, "params": {"min_hosts": 5000}}}
    det = _detect(scenario_dir, "02_port_scan.pcap", config)
    assert "NS-R001" not in det.rule_counts or det.rule_counts.get("NS-R001", 0) == 0
    assert not [f for f in det.findings if f.rule_id == "NS-R017"], "a classification with no scan must not stand"
    dropped = [d for d in det.dependency_drops if d["rule_id"] == "NS-R017"]
    assert dropped and dropped[0]["reason"] == "requires_missing" and set(dropped[0]["missing"]) == {"NS-R001", "NS-R002"}


def test_a_behavioural_deviation_on_a_scanning_host_is_explained_by_the_scan(scenario_dir):
    det = _detect(scenario_dir, "02_port_scan.pcap")
    assert det.rule_counts.get("NS-R001", 0) >= 1, "the scenario must fire the scan rule for this test"
    assert not [f for f in det.findings if f.rule_id == "NS-B001"], "the deviation is explained by the scan finding"
    explained = [d for d in det.dependency_drops if d["rule_id"] == "NS-B001"]
    assert explained and explained[0]["reason"] == "explained_by" and "NS-R001" in explained[0]["by"]


def test_a_disabled_dependency_keeps_the_findings_and_says_it_could_not_be_evaluated(scenario_dir):
    """Switching off NS-R001 must not silently delete NS-R017's output: the dependency simply cannot be evaluated."""
    config = {"NS-R001": {"enabled": False}, "NS-R002": {"enabled": False}}
    det = _detect(scenario_dir, "02_port_scan.pcap", config)
    notes = [n for n in det.dependency_notes if n["rule_id"] == "NS-R017"]
    assert notes and notes[0]["reason"] == "dependency_disabled"
    assert det.rule_counts.get("NS-R017", 0) >= 1, "with the dependency unavailable the rule's own output stands"
    assert [f for f in det.findings if f.rule_id == "NS-R017"]


def test_the_graph_is_visible_over_the_api(server):
    st, out, _ = server.request("GET", f"{A}/detection-dependencies")
    assert st == 200, out
    edges = {e["rule_id"]: e for e in out["edges"]}
    assert "NS-R017" in edges and edges["NS-R017"]["requires"] == ["NS-R001", "NS-R002"]
    assert "NS-B001" in edges and edges["NS-B001"]["excludes"] == ["NS-R001", "NS-R002"]
    assert edges["NS-R017"]["why"]
    assert out["order"].index("NS-R001") < out["order"].index("NS-R017")


def test_the_analysis_audit_entry_carries_the_drop_count(server, scenario_dir):
    import json

    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    assert job["status"] == "completed"
    db = server.app.state.svc.db
    row = db.one("SELECT detail FROM audit_logs WHERE action='analysis.completed' AND target=? ORDER BY id DESC LIMIT 1",
                 (f"capture:{cap['id']}",))
    assert row is not None, "the analysis must record an audit entry"
    detail = json.loads(row["detail"])
    assert "dependency_drops" in detail, detail
    assert detail["dependency_drops"] >= 1, "the scan capture drops the behavioural finding the scan explains"
