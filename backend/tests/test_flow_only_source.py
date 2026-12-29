"""What a source carries, and what a rule does when it does not carry it.

A log-only import (Suricata EVE flows, Zeek conn.log) has flow records and no packets, no payload, no DNS events. A rule
that reads those must say so at evaluation time instead of evaluating on empty data and producing a finding that looks
complete. Two declarations, two behaviours:

* ``needs`` - hard: the rule is not evaluated, and ``rule_skipped`` says what was missing and what the source does carry.
* ``partial_without`` - soft: the rule runs, and every finding it produces carries ``not_checked`` in its evidence.
"""
from __future__ import annotations

from typing import Any

import app.detection.engine as engine
from app.detection.context import CAPABILITIES, AnalysisContext
from app.detection.engine import ALL_RULES, run_detection
from app.detection.rules.base import Finding, Rule


class NeedsPayload(Rule):
    id = "NS-T900"
    name = "test rule that needs payload"
    category = "test"
    needs = ("payload",)

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        return [Finding(rule_id=self.id, title="found", entity="10.0.0.5", src_ip="10.0.0.5", dst_ips=[],
                        first_seen=0.0, last_seen=1.0, summary="", evidence={})]


class PartialWithoutDns(Rule):
    id = "NS-T901"
    name = "test rule that degrades without DNS"
    category = "test"
    partial_without = {"dns": "domain indicators were not checked: this source carries no DNS events"}

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        return [Finding(rule_id=self.id, title="found", entity="10.0.0.5", src_ip="10.0.0.5", dst_ips=[],
                        first_seen=0.0, last_seen=1.0, summary="", evidence={"matched": "10.0.0.5"})]


def test_a_rule_that_needs_what_the_source_lacks_is_skipped_with_a_reason(monkeypatch):
    monkeypatch.setattr(engine, "ORDERED_RULES", [NeedsPayload(), PartialWithoutDns()])
    ctx = AnalysisContext()
    ctx.capabilities = {"flows"}  # a log-only import
    res = run_detection(ctx)
    assert "NS-T900" not in res.rule_counts or res.rule_counts["NS-T900"] == 0
    assert "NS-T900" in res.rule_skipped, "a rule that cannot run has to be visible, not silently absent"
    assert "payload" in res.rule_skipped["NS-T900"] and "flows" in res.rule_skipped["NS-T900"]
    assert not any(f.rule_id == "NS-T900" for f in res.findings), "it must not produce a finding from empty data"


def test_a_rule_that_can_only_partly_check_marks_its_findings(monkeypatch):
    monkeypatch.setattr(engine, "ORDERED_RULES", [PartialWithoutDns()])
    ctx = AnalysisContext()
    ctx.capabilities = {"flows"}
    res = run_detection(ctx)
    found = [f for f in res.findings if f.rule_id == "NS-T901"]
    assert found, "the rule still runs: IP matching works from flows"
    assert found[0].evidence["matched"] == "10.0.0.5", "the finding keeps what it did check"
    assert "not_checked" in found[0].evidence and "domain indicators" in found[0].evidence["not_checked"][0]
    assert res.rule_partial["NS-T901"], "and the analysis says which rule was only partly checked"


def test_a_packet_capture_skips_nothing():
    """The default context carries everything a capture produces, so none of the built-in rules is skipped."""
    assert set(CAPABILITIES) <= AnalysisContext().capabilities
    res = run_detection(AnalysisContext())
    assert res.rule_skipped == {} and res.rule_partial == {}, res.rule_skipped


def test_every_declaration_names_a_real_capability():
    """A typo in `needs` would silently skip a rule for ever; a typo in `partial_without` would silently never warn."""
    known = set(CAPABILITIES)
    for rule in ALL_RULES:
        for cap in rule.needs:
            assert cap in known, f"{rule.id} needs unknown capability {cap!r}"
        for cap in rule.partial_without:
            assert cap in known, f"{rule.id} declares partial_without for unknown capability {cap!r}"


def test_the_rules_that_cannot_run_on_a_log_only_source_are_the_ones_that_read_payload_data():
    declared = {r.id: r.needs for r in ALL_RULES if r.needs}
    # NS-R023 reads ICMP payload sizes, which a flow-only source does not carry: it must be skipped there, not evaluated
    # on empty data
    # NS-R025 and NS-R026 read parsed DHCP messages, which a flow-only source does not carry either.
    assert declared == {"NS-R003": ("dns",), "NS-R005": ("arp",), "NS-R011": ("tls_hello",), "NS-R013": ("dns",),
                        "NS-R023": ("packets",), "NS-R025": ("dhcp",), "NS-R026": ("dhcp",)}, declared
