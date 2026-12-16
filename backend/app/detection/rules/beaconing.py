"""NS-R004 beaconing indicators: statistically regular repeated connections to one destination."""
from __future__ import annotations

import statistics
from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import clamp, magnitude
from .base import Finding, Rule, indicator


def robust_cv(values: list[float]) -> float:
    """1.4826*MAD/median - dimensionless spread estimate resistant to missed beats and outliers."""
    if not values:
        return float("inf")
    med = statistics.median(values)
    if med <= 0:
        return float("inf")
    mad = statistics.median(abs(v - med) for v in values)
    return 1.4826 * mad / med


class Beaconing(Rule):
    id = "NS-R004"
    name = "Beaconing indicators"
    description = "Repeated connections from one host to one destination:port at statistically regular intervals (low robust coefficient of variation of inter-arrival times)."
    category = "Command and control indicators"
    severity = "medium"
    default_params = {
        "min_connections": 8, "min_interval_seconds": 5.0, "max_interval_seconds": 3600.0, "max_robust_cv": 0.15,
        "regular_tolerance": 0.2, "min_regular_fraction": 0.8, "max_size_cv": 0.25, "jitter_enabled": True, "jitter_min_connections": 20, "jitter_band": 0.5, "jitter_min_fraction": 0.9, "jitter_max_robust_cv": 0.4, "benign_ports": [53, 67, 68, 123, 137, 138, 161, 546, 547, 1900, 5353, 5355],
    }
    limitations = "Legitimate periodic software (update checks, heartbeats, monitoring agents, NTP) is regular too; well-known benign ports are excluded and a rare destination merely raises confidence. Jittered beacons (>~15% robust CV) and very slow beacons are not detected. Needs >= min_connections observations."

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
            fl = [ctx.flows[i] for i in idx]
            ts = [f.first_seen for f in fl]
            iv = [b - a for a, b in zip(ts, ts[1:])]
            med = statistics.median(iv)
            if not (p["min_interval_seconds"] <= med <= p["max_interval_seconds"]):
                continue
            rcv = robust_cv(iv)
            jitter_mode = False
            regular = sum(1 for x in iv if abs(x - med) <= p["regular_tolerance"] * med) / len(iv)
            if rcv > p["max_robust_cv"] or regular < p["min_regular_fraction"]:
                # robust CV tolerates up to 50% outliers; with few samples a chance cluster can pass it, so the strict gate also
                # requires most intervals to sit close to the median. A beacon with random jitter fails that by design, so a second,
                # stricter-on-count gate accepts a long run whose intervals all stay inside a band around the median AND whose
                # transfer sizes are uniform (human browsing has heavy-tailed gaps and varied sizes).
                band = sum(1 for x in iv if abs(x - med) <= p["jitter_band"] * med) / len(iv)
                if not (p["jitter_enabled"] and len(fl) >= p["jitter_min_connections"] and rcv <= p["jitter_max_robust_cv"] and band >= p["jitter_min_fraction"]):
                    continue
                jitter_mode = True
                regular = band
            sizes = [float(f.bytes_fwd + f.bytes_rev) for f in fl]
            scv = robust_cv(sizes) if statistics.median(sizes) > 0 else float("inf")
            if jitter_mode and scv > p["max_size_cv"]:
                continue
            rare = len(dst_sources[dst]) <= 1
            mean = statistics.fmean(iv)
            sd = statistics.pstdev(iv)
            inds = [
                indicator("interval_regularity_robust_cv", round(rcv, 4), p["jitter_max_robust_cv"] if jitter_mode else p["max_robust_cv"], True, "1.4826*MAD/median of inter-arrival times (lower = more regular)"),
                indicator("interval_consistency_fraction", round(regular, 3), p["min_regular_fraction"], True, f"share of intervals within +-{(p['jitter_band'] if jitter_mode else p['regular_tolerance']):.0%} of the median{' (jittered-beacon gate)' if jitter_mode else ''}"),
                indicator("connection_count", len(fl), p["min_connections"], True, "number of repeated connections observed"),
                indicator("payload_size_regularity", None if scv == float("inf") else round(scv, 4), p["max_size_cv"], scv <= p["max_size_cv"], "similar bytes per connection (robust CV)"),
                indicator("rare_destination", len(dst_sources[dst]), 1, rare, "destination contacted by at most one internal host in this capture"),
            ]
            regularity = clamp(1 - rcv / (p["jitter_max_robust_cv"] if jitter_mode else p["max_robust_cv"]))
            fnd = Finding(
                self.id, f"Beaconing indicators: {src} -> {dst}:{dport}", src, src, [dst], ts[0], fl[-1].last_seen,
                f"{src} connected to {dst}:{dport}/{proto} {len(fl)} times at a median interval of {med:.1f}s (robust CV {rcv:.3f}). Regular timing is an indicator of automated/periodic communication; benign software behaves similarly.",
                {"indicators": inds, "metrics": {"connections": len(fl), "median_interval_s": round(med, 3), "mean_interval_s": round(mean, 3), "interval_stdev_s": round(sd, 3), "robust_cv": round(rcv, 4), "plain_cv": round(sd / mean, 4) if mean else None, "first_intervals_s": [round(x, 2) for x in iv[:15]], "destination": dst, "port": dport, "protocol": proto}},
                idx[:30], clamp(0.3 + 0.7 * regularity), 0.2, 1.0 if ip_scope(dst) == "internal" else 0.6, clamp(0.4 + len(fl) / 40), regularity,
            )
            fnd.rule_severity = self.severity
            out.append(fnd)
        return out
