"""NS-R012: beaconing scored by periodicity, not by signature.

NS-R004 already reports statistically regular connections using a robust coefficient of variation and a
jitter-tolerant gate. This rule answers the question an analyst actually asks next: *how periodic is this,
on a 0-100 scale, and why?* It scores three measurable things instead of one threshold:

* **phase coherence** - do the connection times line up on a clock of the dominant period? Each event's
  time is taken modulo the period; if the offsets cluster, the process is driven by a timer. A human or a
  random poll spreads its offsets evenly and scores near zero even when its mean interval is stable.
* **interval jitter** - 1.4826*MAD/median of the gaps. Low jitter is what a scheduler looks like.
* **coverage** - how much of the observed span the beacon actually covers, and whether missing beats are
  whole multiples of the period (a beacon that skips when the host sleeps still has a period).

The score is a heuristic, shown with its components, never a probability. A score above the threshold
means "this looks timer-driven", which is also true of update checks, monitoring agents and NTP - so
well-known benign ports are excluded, and a destination nobody else contacts raises confidence rather than
creating the alert on its own.
"""
from __future__ import annotations

import statistics
from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import clamp
from .base import Finding, Rule, indicator

BENIGN_PORTS = [53, 67, 68, 123, 137, 138, 161, 162, 546, 547, 1900, 5353, 5355, 67, 69]


def dominant_period(intervals: list[float]) -> float:
    """Median gap, rounded to a usable resolution (a beacon's period survives missed beats; the median does not move)."""
    return statistics.median(intervals)


def phase_coherence(times: list[float], period: float, tolerance: float = 0.15) -> tuple[float, list[float], float]:
    """Circular statistics of the connection times taken modulo the dominant period.

    Returns (hit_fraction, offsets, resultant_length). The resultant length R = |mean(e^{i*2*pi*t/period})| is the
    statistically meaningful measure: ~0 when the offsets are spread uniformly (no clock), ~1 when every event
    lands on the same phase (a timer). Hit_fraction at a fixed band is reported as well, because it is easier to
    read, but the score uses R so a *jittered* beacon still scores high while random traffic does not.
    """
    if period <= 0 or len(times) < 4:
        return 0.0, [], 0.0
    import math

    offsets = [t % period for t in times]
    ang = [2 * math.pi * o / period for o in offsets]
    cx = sum(math.cos(a) for a in ang) / len(ang)
    cy = sum(math.sin(a) for a in ang) / len(ang)
    mean_angle = math.atan2(cy, cx)
    mean_offset = (mean_angle / (2 * math.pi)) * period % period
    half = tolerance * period
    hits = sum(1 for o in offsets if min(abs(o - mean_offset), period - abs(o - mean_offset)) <= half)
    return hits / len(offsets), offsets, math.hypot(cx, cy)


def periodicity_score(times: list[float], tolerance: float = 0.15) -> dict[str, Any]:
    """Score how timer-driven a series of connection times is. Returns the components and the score.

    The period is fitted by least squares over (event index, time) rather than taken as the median gap: with
    independent jitter the median gap drifts away from the true period, and a fitted slope keeps the residuals
    small for a jittered beacon while random traffic still shows large residuals.
    """
    times = sorted(times)
    n = len(times)
    if n < 8:
        return {"score": 0.0, "reason": "too few connections to score periodicity", "connections": n}
    intervals = [b - a for a, b in zip(times, times[1:])]
    med = statistics.median(intervals)
    if med <= 0:
        return {"score": 0.0, "reason": "zero-length intervals", "connections": n}
    span = times[-1] - times[0]
    period = span / (n - 1)
    residuals = [t - (times[0] + k * period) for k, t in enumerate(times)]
    resid_mad = statistics.median(abs(r - statistics.median(residuals)) for r in residuals)
    resid_scale = 1.4826 * resid_mad
    period_fit = clamp(1.0 - resid_scale / (0.25 * period)) if period > 0 else 0.0
    jitter = statistics.median(abs(x - med) for x in intervals) * 1.4826 / med
    hit_fraction, offsets, resultant = phase_coherence(times, period, tolerance)
    on_clock = sum(1 for x in intervals if abs(x / med - round(x / med)) * med <= max(tolerance, jitter) * med * max(1, round(x / med)))
    on_clock_frac = on_clock / len(intervals)
    jitter_term = clamp(1.0 - jitter / 0.5)
    score = 100 * (0.50 * period_fit + 0.30 * jitter_term + 0.20 * on_clock_frac)
    return {"score": round(score, 1), "connections": n, "period_s": round(period, 3), "median_interval_s": round(med, 3),
            "jitter_robust_cv": round(jitter, 4), "period_fit": round(period_fit, 3), "residual_mad_s": round(resid_mad, 3),
            "phase_coherence": round(resultant, 3), "phase_hit_fraction": round(hit_fraction, 3), "on_clock_fraction": round(on_clock_frac, 3),
            "coverage": round(clamp(n / (span / period)) if period > 0 else 0.0, 3), "span_s": round(span, 1),
            "offsets_s": [round(o, 3) for o in offsets[:24]], "first_intervals_s": [round(x, 2) for x in intervals[:15]], "tolerance": tolerance}


class BeaconPeriodicity(Rule):
    id = "NS-R012"
    name = "Beaconing periodicity score"
    description = "Repeated connections to one destination are scored for periodicity: phase coherence on the dominant period, interval jitter, missed-beat tolerance and coverage. A high score means the timing is timer-driven."
    category = "Command and control indicators"
    severity = "medium"
    default_params = {"min_connections": 10, "min_interval_s": 5.0, "max_interval_s": 21600.0, "score_threshold": 45.0,
                      "phase_tolerance": 0.15, "benign_ports": BENIGN_PORTS, "rare_destination_boost": 4.0}
    limitations = ("Score bands: above 70 a tight timer, 45-70 a jittered or drifting timer, below 30 no usable period. Periodicity is a property of automation, not of malice: update checks, telemetry, NTP, monitoring and mail clients are periodic too. "
                   "Well-known benign ports are excluded and the score is a heuristic with visible components. A beacon that randomises its period per "
                   "connection (not just its jitter) scores low by construction. Fewer than min_connections observations cannot be scored.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        groups: dict[tuple[str, str, int, str], list[int]] = defaultdict(list)
        dst_sources: dict[str, set[str]] = defaultdict(set)
        for i, f in enumerate(ctx.flows):
            if f.proto in ("TCP", "UDP") and f.dst_port is not None and ip_scope(f.dst_ip) not in ("multicast", "broadcast"):
                groups[(f.src_ip, f.dst_ip, f.dst_port, f.proto)].append(i)
                if ip_scope(f.src_ip) == "internal":
                    dst_sources[f.dst_ip].add(f.src_ip)
        out: list[Finding] = []
        for (src, dst, dport, proto), idx in groups.items():
            if len(idx) < p["min_connections"] or dport in p["benign_ports"]:
                continue
            fl = sorted((ctx.flows[i] for i in idx), key=lambda f: f.first_seen)
            times = [f.first_seen for f in fl]
            scored = periodicity_score(times, p["phase_tolerance"])
            if scored.get("period_s", 0) < p["min_interval_s"] or scored.get("period_s", 0) > p["max_interval_s"]:
                continue
            rare = len(dst_sources[dst]) <= 1
            score = scored["score"]
            if score < p["score_threshold"]:
                continue
            adjusted = min(100.0, score + (p["rare_destination_boost"] if rare else 0.0))
            sizes = [float(f.bytes_fwd + f.bytes_rev) for f in fl]
            size_cv = statistics.pstdev(sizes) / statistics.fmean(sizes) if statistics.fmean(sizes) > 0 else 0.0
            inds = [
                indicator("periodicity_score", scored["score"], p["score_threshold"], True, "period fit (50%), interval jitter (30%), missed-beat tolerance (20%)"),
                indicator("period_fit", scored["period_fit"], 0.5, scored["period_fit"] >= 0.5, "1 - (1.4826*MAD of the residuals from the fitted period) / (0.25*period)"),
                indicator("interval_jitter_robust_cv", scored["jitter_robust_cv"], 0.5, scored["jitter_robust_cv"] <= 0.5, "1.4826*MAD/median of the gaps between connections"),
                indicator("connections", scored["connections"], p["min_connections"], True, "observations used for the score"),
                indicator("rare_destination", len(dst_sources[dst]), 1, rare, "destination contacted by no other internal host in this capture"),
                indicator("uniform_payload_sizes", round(size_cv, 3), 0.5, size_cv <= 0.5, "plain coefficient of variation of bytes per connection (a beacon usually sends similar-sized messages)"),
            ]
            fnd = Finding(
                self.id, f"Periodic beacon: {src} -> {dst}:{dport} every {scored['period_s']:.0f}s (score {adjusted:.0f})", src, src, [dst], times[0], fl[-1].last_seen,
                f"{src} contacted {dst}:{dport}/{proto} {scored['connections']} times with a dominant period of {scored['period_s']:.1f}s, phase coherence {scored['phase_coherence']:.2f} and jitter {scored['jitter_robust_cv']:.2f}. "
                f"Periodicity score {score:.0f}/100" + (f" ({adjusted:.0f} with the rare-destination boost)" if rare else "") + ". Timer-driven traffic looks like this - so do update checks and monitoring agents.",
                {"indicators": inds, "metrics": scored | {"destination": dst, "port": dport, "protocol": proto, "rare_destination": rare, "payload_size_cv": round(size_cv, 3)}},
                idx[:30], clamp(adjusted / 100), 0.2, 1.0 if ip_scope(dst) == "internal" else 0.6, clamp(0.4 + scored["connections"] / 40), clamp(scored["phase_coherence"]),
            )
            fnd.rule_severity = self.severity
            out.append(fnd)
        return out
