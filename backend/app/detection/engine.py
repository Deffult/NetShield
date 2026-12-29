"""Detection engine: runs enabled rules, isolates rule failures, scores findings, suppresses duplicates."""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any

from .context import AnalysisContext
from .rules.arp_spoof import ArpSpoof
from .rules.auth_attacks import BruteForce, LateralMovement
from .rules.base import Finding, Rule
from .rules.beaconing import Beaconing
from .rules.behavioral import BehavioralDeviation
from .rules.dhcp_anomaly import DhcpStarvation, RogueDhcp
from .rules.dns_anomaly import DnsAnomaly
from .rules.dns_tunnel import DnsTunnel
from .rules.icmp_tunnel import IcmpTunnel
from .rules.amplification import Amplification
from .rules.cloud_metadata import CloudMetadata
from .rules.host_egress import HostEgress
from .rules.file_transfer import FileTransfer
from .rules.auth_anomaly import AuthAnomaly
from .rules.lateral_path import LateralPath
from .rules.periodicity import BeaconPeriodicity
from .rules.scan_class import ScanClass
from .tls_history import TlsFingerprintChange
from .rules.exfiltration import Exfiltration
from .rules.tls_client import TlsClient
from .rules.external import SuricataAlerts, SyslogEvents, ZeekNotices
from .profiles import DeviceDrift
from .rules.ioc_match import IocMatch
from .rules.scans import HostScan, PortScan
from .rules.traffic_anomaly import TrafficAnomaly
from .scoring import band, score_finding

log = logging.getLogger("netshield.detection")

ALL_RULES: list[Rule] = [PortScan(), HostScan(), DnsAnomaly(), Beaconing(), ArpSpoof(), TrafficAnomaly(), Exfiltration(), BruteForce(), LateralMovement(), IocMatch(), TlsClient(), SuricataAlerts(), ZeekNotices(), SyslogEvents(), BehavioralDeviation(), DeviceDrift(), BeaconPeriodicity(), DnsTunnel(), IcmpTunnel(), Amplification(), HostEgress(), ScanClass(), LateralPath(), TlsFingerprintChange(), FileTransfer(), AuthAnomaly(), CloudMetadata(), RogueDhcp(), DhcpStarvation()]
RULES_BY_ID = {r.id: r for r in ALL_RULES}


@dataclass
class DetectionResult:
    findings: list[Finding] = field(default_factory=list)
    rule_errors: dict[str, str] = field(default_factory=dict)
    rule_counts: dict[str, int] = field(default_factory=dict)
    duplicates_suppressed: int = 0
    cold_start_devices: list[str] = field(default_factory=list)
    # rule dependencies: what was dropped and why, and dependencies that could not be evaluated
    dependency_drops: list[dict[str, Any]] = field(default_factory=list)
    dependency_notes: list[dict[str, Any]] = field(default_factory=list)
    # rules not evaluated because the source does not carry the data they read: rule id -> why
    rule_skipped: dict[str, str] = field(default_factory=dict)
    # rules that ran but could not check everything: rule id -> what was not checked, and why
    rule_partial: dict[str, list[str]] = field(default_factory=dict)
    # measured wall time per rule for this capture on this host, in milliseconds (rules that ran only)
    rule_ms: dict[str, float] = field(default_factory=dict)
    # rules that took longer than their budget: rule id -> {"ms", "budget_ms"}; a measurement, not a verdict
    rule_budget_exceeded: dict[str, dict[str, float]] = field(default_factory=dict)


class DependencyError(RuntimeError):
    """A declared dependency is impossible: an unknown rule id, or a cycle the rules cannot be ordered by."""


def dependency_order(rules: list[Rule]) -> list[Rule]:
    """Rules in dependency order: a rule that requires another runs after it.

    Validated loudly rather than tolerated: an unknown rule id or a cycle is a programming error in a rule declaration,
    and silently falling back to declaration order would evaluate a dependency before its evidence exists.
    """
    by_id = {r.id: r for r in rules}
    for rule in rules:
        for dep in rule.requires + rule.excludes:
            if dep not in by_id:
                raise DependencyError(f"rule {rule.id} declares a dependency on {dep}, which is not a rule")
            if dep == rule.id:
                raise DependencyError(f"rule {rule.id} declares a dependency on itself")
    ordered: list[Rule] = []
    state: dict[str, int] = {}  # 1 = visiting, 2 = done

    def visit(rule: Rule, path: tuple[str, ...]) -> None:
        mark = state.get(rule.id)
        if mark == 2:
            return
        if mark == 1:
            raise DependencyError(f"dependency cycle: {' -> '.join(path + (rule.id,))}")
        state[rule.id] = 1
        for dep in rule.requires:  # only `requires` constrains order; `excludes` is evaluated on the complete set
            visit(by_id[dep], path + (rule.id,))
        state[rule.id] = 2
        ordered.append(rule)

    for rule in rules:
        visit(rule, ())
    return ordered


def apply_dependencies(res: DetectionResult, rule_config: dict[str, dict[str, Any]]) -> None:
    """Drop findings whose declared dependency is not satisfied, and record every drop.

    * ``requires``: the finding only stands when at least one required rule also produced a finding for the same entity.
      If every required rule is switched off, the dependency cannot be evaluated: the finding is kept and a note says so,
      because a deliberate configuration change must not silently delete a rule's output.
    * ``excludes``: the finding is explained by another rule's finding on the same entity (the same event seen twice).

    Nothing disappears quietly: every drop lands in ``dependency_drops`` with the rule, the entity and the reason, and the
    analysis summary and audit entry carry the count.
    """
    if not res.findings:
        return
    present: dict[str, set[str]] = {}
    for f in res.findings:
        present.setdefault(f.rule_id, set()).add(f.entity)
    kept: list[Finding] = []
    for f in res.findings:
        rule = RULES_BY_ID.get(f.rule_id)
        if rule is None:
            kept.append(f)
            continue
        drop: dict[str, Any] | None = None
        if rule.requires:
            enabled = [d for d in rule.requires if rule_config.get(d, {}).get("enabled", True)]
            if enabled:
                if not any(f.entity in present.get(d, set()) for d in enabled):
                    drop = {"rule_id": f.rule_id, "entity": f.entity, "title": f.title, "reason": "requires_missing",
                            "missing": enabled}
            else:
                res.dependency_notes.append({"rule_id": f.rule_id, "entity": f.entity, "reason": "dependency_disabled",
                                             "disabled": list(rule.requires),
                                             "note": "every rule this one depends on is switched off, so the dependency was not evaluated"})
        if drop is None and rule.excludes:
            explaining = [d for d in rule.excludes if f.entity in present.get(d, set())]
            if explaining:
                drop = {"rule_id": f.rule_id, "entity": f.entity, "title": f.title, "reason": "explained_by",
                        "by": explaining}
        if drop is None:
            kept.append(f)
        else:
            res.dependency_drops.append(drop)
    res.findings = kept


def dependency_graph(rules: list[Rule] | None = None) -> list[dict[str, Any]]:
    """The declared graph, for the API and the docs: every edge with the reason it exists."""
    out = []
    for rule in rules or ALL_RULES:
        if not (rule.requires or rule.excludes):
            continue
        out.append({"rule_id": rule.id, "name": rule.name, "requires": list(rule.requires), "excludes": list(rule.excludes),
                    "why": rule.dependency_note})
    return out


# Validated at import: an unknown dependency or a cycle is a rule declaration bug and must not reach an analysis.
ORDERED_RULES = dependency_order(ALL_RULES)


def default_rule_rows() -> list[dict[str, Any]]:
    return [{"id": r.id, "name": r.name, "description": r.description, "category": r.category, "severity": r.severity, "params": r.default_params} for r in ALL_RULES]


DEFAULT_RULE_BUDGET_MS = 2000.0


def run_detection(ctx: AnalysisContext, rule_config: dict[str, dict[str, Any]] | None = None, custom_rules: list[Any] | None = None,
                  budget_ms: float | None = None) -> DetectionResult:
    """``rule_config``: rule_id -> {"enabled": bool, "params": {...}, "severity": str} (missing = defaults).

    ``custom_rules``: compiled NSL rules (see detection/dsl.py) written by an analyst in the Detection Studio.
    They run after the built-in rules, under the same isolation: one broken custom rule is reported in
    ``rule_errors`` and the rest of the analysis continues.

    ``budget_ms``: the wall-clock budget one rule may take on this capture before it is flagged in
    ``rule_budget_exceeded``. It is a measurement on this host for this capture, not a benchmark: the point is to notice a
    rule that is orders of magnitude out of line with the rest, which is what a badly written custom rule looks like.
    A per-rule ``budget_ms`` in ``rule_config`` overrides it.
    """
    budget = float(budget_ms if budget_ms is not None else DEFAULT_RULE_BUDGET_MS)
    rule_config = rule_config or {}
    res = DetectionResult()
    ctx.finalize()
    for rule in ORDERED_RULES:
        cfg = rule_config.get(rule.id, {})
        if not cfg.get("enabled", True):
            res.rule_counts[rule.id] = 0
            continue
        missing = [n for n in getattr(rule, "needs", ()) if n not in ctx.capabilities]
        if missing:
            # never evaluate on data the source does not carry: a finding from empty input is a false claim of coverage
            res.rule_skipped[rule.id] = (f"needs {', '.join(missing)}, which this source does not carry "
                                        f"(it carries: {', '.join(sorted(ctx.capabilities)) or 'nothing'})")
            res.rule_counts[rule.id] = 0
            continue
        started = time.perf_counter()
        try:
            found = rule.evaluate(ctx, rule.merged_params(cfg.get("params")))
        except Exception as exc:  # a faulty rule must not abort the analysis, but must be visible
            log.exception("rule %s failed", rule.id)
            res.rule_errors[rule.id] = f"{type(exc).__name__}: {exc}"
            res.rule_counts[rule.id] = 0
            continue
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        res.rule_ms[rule.id] = round(elapsed_ms, 3)
        limit = float(cfg.get("budget_ms", budget))
        if elapsed_ms > limit:
            res.rule_budget_exceeded[rule.id] = {"ms": round(elapsed_ms, 3), "budget_ms": limit}
        gaps = [why for cap, why in getattr(rule, "partial_without", {}).items() if cap not in ctx.capabilities]
        if getattr(ctx, "flows_dropped_by_retention", 0):
            # the flow table was bounded, so a rule that counts connections saw fewer than the capture contained. The
            # finding must not look like it examined everything.
            gaps = gaps + [
                f"{ctx.flows_dropped_by_retention} finished flows before ts {ctx.dropped_last_ts:.0f} were folded into "
                f"per-source totals to bound memory (NETSHIELD_MAX_RETAINED_FLOWS={ctx.max_retained_flows}); "
                f"per-flow detail for them was not available to this rule"
            ]
        if gaps:
            # the rule ran, but the finding must not look like it checked everything
            res.rule_partial[rule.id] = gaps
            for f in found:
                f.evidence["not_checked"] = list(gaps)
        sev = cfg.get("severity", rule.severity)
        for f in found:
            f.rule_severity = sev
            f.risk_score, f.confidence_score, f.score_breakdown = score_finding(sev, f)
            f.severity = band(f.risk_score)
        res.rule_counts[rule.id] = len(found)
        res.findings.extend(found)
    for rule in custom_rules or []:
        rid = getattr(getattr(rule, "spec", None), "id", "custom")
        started = time.perf_counter()
        try:
            found = rule.run(ctx)
        except Exception as exc:  # an analyst-written rule must not abort an analysis either
            log.exception("custom rule %s failed", rid)
            res.rule_errors[rid] = f"{type(exc).__name__}: {exc}"
            res.rule_counts[rid] = 0
            continue
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        res.rule_ms[rid] = round(elapsed_ms, 3)
        if elapsed_ms > budget:
            res.rule_budget_exceeded[rid] = {"ms": round(elapsed_ms, 3), "budget_ms": budget}
        for f in found:
            f.risk_score, f.confidence_score, f.score_breakdown = score_finding(f.rule_severity, f)
            f.severity = band(f.risk_score)
        res.rule_counts[rid] = len(found)
        res.findings.extend(found)
    res.cold_start_devices = list(getattr(ctx, "cold_start_devices", []))
    # duplicate suppression: same rule + entity + targets + start within 1s
    seen: set[tuple[Any, ...]] = set()
    uniq: list[Finding] = []
    for f in sorted(res.findings, key=lambda x: (x.first_seen, x.rule_id, x.entity)):
        k = (f.rule_id, f.entity, tuple(f.dst_ips), int(f.first_seen))
        if k in seen:
            res.duplicates_suppressed += 1
            continue
        seen.add(k)
        uniq.append(f)
    res.findings = uniq
    apply_dependencies(res, rule_config)
    return res
