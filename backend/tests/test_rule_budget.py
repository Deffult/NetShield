"""Per-rule timing and the budget that flags an outlier.

The number is a wall-clock measurement of one rule on one capture on one host. It is not a benchmark and the tests do not
treat it as one: what they check is that the measurement exists for every rule that ran, that a rule made deliberately
slow is flagged with its id and its measured time, that a rule under budget is not flagged, and that a rule which did not
run reports no time rather than 0 ms pretending it did.
"""
from __future__ import annotations

import json
import time

import pytest

from app.core.config import Settings
from app.detection.engine import ALL_RULES, run_detection
from app.services.pipeline import process_capture


@pytest.fixture(scope="module")
def analysed(scenario_dir, tmp_path_factory):
    return process_capture(str(scenario_dir / "10_mixed.pcap"), Settings(data_dir=tmp_path_factory.mktemp("budget")))


def test_every_rule_that_ran_reports_a_time(analysed):
    det = run_detection(analysed.ctx, {}, [])
    assert det.rule_counts, "no rule ran, so timing anything would prove nothing"
    assert set(det.rule_counts) == set(det.rule_ms), (
        f"rules that ran without a measurement: {sorted(set(det.rule_counts) - set(det.rule_ms))}"
    )
    for rid, ms in det.rule_ms.items():
        assert ms >= 0, f"{rid} reported a negative time"
    # a sanity bound, not a precision claim: the rules cannot have taken longer than the pass that contains them
    assert sum(det.rule_ms.values()) < 60_000


def test_a_rule_over_its_budget_is_flagged_with_its_measurement(analysed):
    det = run_detection(analysed.ctx, {}, [], budget_ms=1)  # 1 ms: every real rule will exceed it
    assert det.rule_budget_exceeded, "a 1 ms budget flagged nothing"
    for rid, info in det.rule_budget_exceeded.items():
        assert info["budget_ms"] == 1
        assert info["ms"] >= det.rule_ms[rid] - 0.001
        assert rid in det.rule_ms


def test_a_rule_under_its_budget_is_not_flagged(analysed):
    det = run_detection(analysed.ctx, {}, [], budget_ms=600_000)  # ten minutes: nothing here comes close
    assert det.rule_budget_exceeded == {}, f"flagged under a generous budget: {det.rule_budget_exceeded}"


def test_a_per_rule_override_beats_the_global_budget(analysed):
    rid = next(iter(run_detection(analysed.ctx, {}, [], budget_ms=1).rule_ms))
    det = run_detection(analysed.ctx, {rid: {"budget_ms": 600_000}}, [], budget_ms=1)
    assert rid not in det.rule_budget_exceeded, f"{rid} kept the global 1 ms budget instead of its own override"
    assert any(k != rid for k in det.rule_budget_exceeded), "the global budget stopped applying to the other rules"


def test_a_slow_rule_is_caught_by_name(analysed, monkeypatch):
    """The case the budget exists for: one rule orders of magnitude slower than the rest."""
    victim = ALL_RULES[0]
    real = victim.evaluate

    def slow(ctx, params):
        time.sleep(0.3)
        return real(ctx, params)

    monkeypatch.setattr(victim, "evaluate", slow)
    det = run_detection(analysed.ctx, {}, [], budget_ms=100)
    assert victim.id in det.rule_budget_exceeded, f"{victim.id} slept 300 ms under a 100 ms budget and was not flagged"
    assert det.rule_budget_exceeded[victim.id]["ms"] >= 250
    assert det.rule_budget_exceeded[victim.id]["budget_ms"] == 100


def test_a_rule_that_did_not_run_reports_no_time(analysed):
    rid = ALL_RULES[0].id
    det = run_detection(analysed.ctx, {rid: {"enabled": False}}, [], budget_ms=1)
    assert rid not in det.rule_ms, "a disabled rule must not carry a measurement that implies it ran"
    assert rid in det.rule_counts and det.rule_counts[rid] == 0


def test_a_rule_that_failed_reports_an_error_and_no_time(analysed, monkeypatch):
    victim = ALL_RULES[0]

    def boom(ctx, params):
        raise RuntimeError("rule exploded")

    monkeypatch.setattr(victim, "evaluate", boom)
    det = run_detection(analysed.ctx, {}, [], budget_ms=1)
    assert victim.id in det.rule_errors
    assert victim.id not in det.rule_ms


def test_the_measurements_survive_into_the_capture_stats(server, scenario_dir):
    svc = server.app.state.svc
    cap, _job = server.analyze_file(scenario_dir / "10_mixed.pcap")
    cid = cap["id"] if isinstance(cap, dict) else int(cap)
    stats = json.loads(svc.db.scalar("SELECT stats FROM capture_sessions WHERE id=?", (cid,)))
    assert stats.get("rule_ms"), "the per-rule timings did not reach the capture's stats"
    assert all(isinstance(v, (int, float)) for v in stats["rule_ms"].values())
    assert stats["rule_budget_ms"] == svc.settings.rule_budget_ms
    # sorted slowest first, so the interesting rule is at the top of the field rather than buried
    values = list(stats["rule_ms"].values())
    assert values == sorted(values, reverse=True)
