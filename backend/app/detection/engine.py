"""Detection engine: runs enabled rules, isolates rule failures, scores findings, suppresses duplicates."""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from .context import AnalysisContext
from .rules.arp_spoof import ArpSpoof
from .rules.auth_attacks import BruteForce, LateralMovement
from .rules.base import Finding, Rule
from .rules.beaconing import Beaconing
from .rules.behavioral import BehavioralDeviation
from .rules.dns_anomaly import DnsAnomaly
from .rules.exfiltration import Exfiltration
from .rules.tls_client import TlsClient
from .rules.external import SuricataAlerts, ZeekNotices
from .rules.ioc_match import IocMatch
from .rules.scans import HostScan, PortScan
from .rules.traffic_anomaly import TrafficAnomaly
from .scoring import band, score_finding

log = logging.getLogger("netshield.detection")

ALL_RULES: list[Rule] = [PortScan(), HostScan(), DnsAnomaly(), Beaconing(), ArpSpoof(), TrafficAnomaly(), Exfiltration(), BruteForce(), LateralMovement(), IocMatch(), TlsClient(), SuricataAlerts(), ZeekNotices(), BehavioralDeviation()]
RULES_BY_ID = {r.id: r for r in ALL_RULES}


@dataclass
class DetectionResult:
    findings: list[Finding] = field(default_factory=list)
    rule_errors: dict[str, str] = field(default_factory=dict)
    rule_counts: dict[str, int] = field(default_factory=dict)
    duplicates_suppressed: int = 0
    cold_start_devices: list[str] = field(default_factory=list)


def default_rule_rows() -> list[dict[str, Any]]:
    return [{"id": r.id, "name": r.name, "description": r.description, "category": r.category, "severity": r.severity, "params": r.default_params} for r in ALL_RULES]


def run_detection(ctx: AnalysisContext, rule_config: dict[str, dict[str, Any]] | None = None) -> DetectionResult:
    """``rule_config``: rule_id -> {"enabled": bool, "params": {...}, "severity": str} (missing = defaults)."""
    rule_config = rule_config or {}
    res = DetectionResult()
    ctx.finalize()
    for rule in ALL_RULES:
        cfg = rule_config.get(rule.id, {})
        if not cfg.get("enabled", True):
            res.rule_counts[rule.id] = 0
            continue
        try:
            found = rule.evaluate(ctx, rule.merged_params(cfg.get("params")))
        except Exception as exc:  # a faulty rule must not abort the analysis, but must be visible
            log.exception("rule %s failed", rule.id)
            res.rule_errors[rule.id] = f"{type(exc).__name__}: {exc}"
            res.rule_counts[rule.id] = 0
            continue
        sev = cfg.get("severity", rule.severity)
        for f in found:
            f.rule_severity = sev
            f.risk_score, f.confidence_score, f.score_breakdown = score_finding(sev, f)
            f.severity = band(f.risk_score)
        res.rule_counts[rule.id] = len(found)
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
    return res
