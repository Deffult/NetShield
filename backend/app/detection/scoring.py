"""Transparent heuristic scoring. Risk and Confidence are computed separately.

These are *heuristic scores in 0-100*, NOT calibrated probabilities. Every score is
returned together with its additive contribution breakdown (see docs/DETECTION_RULES.md).

Finding level
-------------
risk       = 100 * (0.50*severity_weight + 0.25*magnitude + 0.15*breadth + 0.10*exposure)
confidence = 100 * (0.40*indicator_ratio  + 0.30*evidence_quality + 0.30*temporal_consistency)

  severity_weight : prior harm of the rule category when malicious (info .15 .. critical .90)
  magnitude       : how far the main metric exceeds its threshold, log2(value/threshold)/3 clamped 0..1
  breadth         : number of distinct targets, normalised by a rule-specific cap
  exposure        : 1.0 internal targets, 0.6 external targets
  indicator_ratio : independent indicators met / indicators evaluated
  evidence_quality: how directly the evidence was observed (e.g. handshake outcomes visible)
  temporal_consistency: sustained/regular activity vs. one-off spike (rule-specific)

Incident level (correlation)
----------------------------
risk       = min(100, max(finding risk) + 6 * (independent_sources - 1))
confidence = 100 * (0.55*max_conf + 0.15*mean_conf + 0.30*correlation_strength)
  independent_sources = distinct detection source groups in the incident (NS-R006 and NS-B001
                        analyse the same window metrics and count as one 'baseline-anomaly' source)
Confidence is capped at 95 at every level: a heuristic never reports certainty.
  correlation_strength = min(1, (independent_sources - 1) / 2)
"""
from __future__ import annotations

import math
from typing import Any

SEVERITY_WEIGHT = {"info": 0.15, "low": 0.30, "medium": 0.50, "high": 0.70, "critical": 0.90}
RISK_BANDS = [(85, "critical"), (65, "high"), (40, "medium"), (20, "low"), (0, "info")]
MAX_CONFIDENCE = 95.0  # a heuristic never reports certainty
# Detection sources that analyse the same underlying window metrics count as ONE independent source.
SOURCE_GROUP = {"NS-R006": "baseline-anomaly", "NS-B001": "baseline-anomaly"}


def clamp(x: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if x < lo else hi if x > hi else x


def magnitude(value: float, threshold: float) -> float:
    if threshold <= 0 or value <= 0:
        return 0.0
    return clamp(math.log2(max(value / threshold, 1e-9)) / 3.0)


def band(risk: float) -> str:
    for lo, name in RISK_BANDS:
        if risk >= lo:
            return name
    return "info"


def temporal_consistency(timestamps: list[float], bins: int = 10) -> float:
    """Fraction of equal-width time bins over [min,max] that contain >=1 event (0 if <3 events)."""
    n = len(timestamps)
    if n < 3:
        return 0.0
    lo, hi = min(timestamps), max(timestamps)
    if hi <= lo:
        return 0.0
    k = min(bins, n)
    seen = {min(k - 1, int((t - lo) / (hi - lo) * k)) for t in timestamps}
    return len(seen) / k


def _entry(name: str, raw: float, weight: float, note: str) -> dict[str, Any]:
    return {"component": name, "value": round(raw, 3), "weight": weight, "contribution": round(100 * weight * raw, 1), "note": note}


def score_finding(rule_severity: str, f: Any) -> tuple[float, float, dict[str, Any]]:
    """Return (risk, confidence, breakdown) for a finding exposing the scoring inputs as attributes."""
    sw = SEVERITY_WEIGHT.get(rule_severity, 0.5)
    ind = f.evidence.get("indicators", [])
    ratio = (sum(1 for i in ind if i.get("met")) / len(ind)) if ind else 0.0
    risk_parts = [
        _entry("rule_severity", sw, 0.50, f"rule severity '{rule_severity}'"),
        _entry("magnitude", f.magnitude, 0.25, "how far the key metric exceeds its threshold (log scale)"),
        _entry("breadth", f.breadth, 0.15, "number of distinct targets involved"),
        _entry("exposure", f.exposure, 0.10, "internal targets weigh more than external"),
    ]
    conf_parts = [
        _entry("indicator_ratio", ratio, 0.40, f"{sum(1 for i in ind if i.get('met'))}/{len(ind)} independent indicators met"),
        _entry("evidence_quality", f.quality, 0.30, "how directly the behaviour was observed"),
        _entry("temporal_consistency", f.temporal, 0.30, "sustained/regular vs. one-off"),
    ]
    risk = round(sum(p["contribution"] for p in risk_parts), 1)
    conf = round(min(MAX_CONFIDENCE, sum(p["contribution"] for p in conf_parts)), 1)
    return risk, conf, {"risk": risk_parts, "confidence": conf_parts, "note": f"Heuristic scores 0-100, not calibrated probabilities. Confidence is capped at {MAX_CONFIDENCE:.0f}."}


def score_incident(findings: list[dict[str, Any]]) -> tuple[float, float, dict[str, Any]]:
    """Combine finding scores (dicts with rule_id, risk_score, confidence_score)."""
    sources = {SOURCE_GROUP.get(f["rule_id"], f["rule_id"]) for f in findings}
    n = len(sources)
    max_risk = max(f["risk_score"] for f in findings)
    max_conf = max(f["confidence_score"] for f in findings)
    mean_conf = sum(f["confidence_score"] for f in findings) / len(findings)
    corr = min(1.0, (n - 1) / 2)
    risk = round(min(100.0, max_risk + 6 * (n - 1)), 1)
    conf_parts = [
        {"component": "max_finding_confidence", "value": round(max_conf, 1), "weight": 0.55, "contribution": round(0.55 * max_conf, 1), "note": "strongest single finding"},
        {"component": "mean_finding_confidence", "value": round(mean_conf, 1), "weight": 0.15, "contribution": round(0.15 * mean_conf, 1), "note": f"mean over {len(findings)} findings"},
        {"component": "correlation_strength", "value": round(corr, 3), "weight": 0.30, "contribution": round(100 * 0.30 * corr, 1), "note": f"{n} independent detection source(s): {', '.join(sorted(sources))} (R006 and B001 share one source: same window metrics)"},
    ]
    conf = round(sum(p["contribution"] for p in conf_parts), 1)
    risk_parts = [
        {"component": "max_finding_risk", "value": max_risk, "weight": 1.0, "contribution": max_risk, "note": "highest finding risk"},
        {"component": "correlation_bonus", "value": n - 1, "weight": 6, "contribution": 6 * (n - 1), "note": "+6 per additional independent source"},
    ]
    return risk, min(conf, MAX_CONFIDENCE), {"risk": risk_parts, "confidence": conf_parts, "note": "Heuristic scores 0-100, not calibrated probabilities."}
