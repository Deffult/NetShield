"""NS-R006 traffic anomaly indicators using rolling windows and robust statistics."""
from __future__ import annotations

from collections import Counter
from typing import Any

from ...processing.normalizer import ip_scope
from ..baseline import SCALE_FLOOR, device_window_metrics, proto_mix_shift, robust_z
from ..context import AnalysisContext
from ..scoring import clamp, magnitude, temporal_consistency
from .base import Finding, Rule, indicator

FAMILIES = {
    "volume": ["packets_out", "bytes_out", "packets_in", "bytes_in"],
    "connection_rate": ["conn_count"],
    "unique_destinations": ["unique_dsts"],
}


class TrafficAnomaly(Rule):
    id = "NS-R006"
    name = "Traffic anomaly indicators"
    description = "A device's traffic deviates from its own rolling history in at least two independent dimensions (volume, connection rate, unique destinations, protocol mix) in the same window."
    category = "Traffic anomaly"
    severity = "low"
    default_params = {
        "z_threshold": 6.0, "lookback_windows": 30, "min_reference_windows": 8, "min_families": 2,
        "min_abs_packets": 200, "min_abs_bytes": 100_000, "min_abs_conns": 10, "min_abs_dsts": 10,
        "mix_shift_threshold": 0.5, "min_mix_flows": 10,
    }
    limitations = "Uses only the capture's own preceding windows (no persistent baseline), so the first min_reference_windows windows of a device are cold-start and never flagged. Volume alone (e.g. one large download) deliberately does not trigger it: at least two independent dimensions must deviate. Slowly growing traffic adapts the rolling reference and is not flagged."

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        min_abs = {"packets_out": p["min_abs_packets"], "packets_in": p["min_abs_packets"], "bytes_out": p["min_abs_bytes"], "bytes_in": p["min_abs_bytes"], "conn_count": p["min_abs_conns"], "unique_dsts": p["min_abs_dsts"]}
        out: list[Finding] = []
        for ip, series in device_window_metrics(ctx).items():
            wins = sorted(series)
            flagged: dict[int, dict[str, Any]] = {}
            for pos, w in enumerate(wins):
                lo = max(0, pos - p["lookback_windows"])
                ref_ws = [x for x in wins[lo:pos] if x not in flagged]
                if len(ref_ws) < p["min_reference_windows"]:
                    continue  # cold start for this device/window
                dev: dict[str, dict[str, Any]] = {}
                fams: set[str] = set()
                for fam, metrics in FAMILIES.items():
                    for m in metrics:
                        x = series[w][m]
                        if x < min_abs[m]:
                            continue
                        z, med, scale = robust_z(x, [series[r][m] for r in ref_ws], SCALE_FLOOR[m])
                        if z >= p["z_threshold"]:
                            dev[m] = {"value": x, "reference_median": med, "scale": round(scale, 3), "robust_z": round(z, 1), "family": fam}
                            fams.add(fam)
                shift, nflows = proto_mix_shift(series[w]["_mix"], [series[r]["_mix"] for r in ref_ws])
                if nflows >= p["min_mix_flows"] and shift >= p["mix_shift_threshold"]:
                    dev["protocol_mix"] = {"value": round(shift, 3), "reference_median": 0.0, "scale": 1.0, "robust_z": None, "family": "protocol_mix"}
                    fams.add("protocol_mix")
                if len(fams) >= p["min_families"]:
                    flagged[w] = {"dev": dev, "fams": fams}
            if not flagged:
                continue
            ws = sorted(flagged)
            groups: list[list[int]] = []
            for w in ws:
                if groups and w - groups[-1][-1] <= 1:
                    groups[-1].append(w)
                else:
                    groups.append([w])
            for g in groups:
                start, end = g[0] * ctx.window, (g[-1] + 1) * ctx.window
                fams = set().union(*(flagged[w]["fams"] for w in g))
                peak: dict[str, dict[str, Any]] = {}
                for w in g:
                    for m, d in flagged[w]["dev"].items():
                        if m not in peak or d["value"] > peak[m]["value"]:
                            peak[m] = d
                idx = [i for i, f in enumerate(ctx.flows) if f.src_ip == ip and start <= f.first_seen < end]
                dsts = sorted({ctx.flows[i].dst_ip for i in idx})
                inds = [indicator(f"family:{fam}", sorted(m for m, d in peak.items() if d["family"] == fam), "deviates", True, f"robust z >= {p['z_threshold']} vs rolling reference") for fam in sorted(fams)]
                for fam in FAMILIES:
                    if fam not in fams:
                        inds.append(indicator(f"family:{fam}", [], "deviates", False, "no deviation in this dimension"))
                if "protocol_mix" not in fams:
                    inds.append(indicator("family:protocol_mix", [], "deviates", False, "no deviation in this dimension"))
                zs = [d["robust_z"] for d in peak.values() if d["robust_z"]]
                best_z = max(zs) if zs else p["z_threshold"]
                sc = Counter(ctx.flows[i].proto for i in idx)
                fnd = Finding(
                    self.id, f"Traffic anomaly indicators for {ip}", ip, ip, dsts[:30], max(start, ctx.first_ts or start), min(end, ctx.last_ts or end),
                    f"{ip} deviated from its rolling history in {len(fams)} independent dimensions ({', '.join(sorted(fams))}) over {len(g)} window(s) of {ctx.window}s; peak robust z={best_z:.1f}. An anomaly is not necessarily an attack.",
                    {"indicators": inds, "metrics": {"deviating_metrics": peak, "windows": len(g), "window_seconds": ctx.window, "protocols": dict(sc), "unique_destinations": len(dsts), "reference": f"previous up to {p['lookback_windows']} windows of this device, excluding already-flagged windows"}},
                    idx[:30], magnitude(best_z, p["z_threshold"]), min(1.0, len(dsts) / 100), 0.6 if any(ip_scope(d) == "external" for d in dsts) else 1.0,
                    clamp(0.5 + 0.5 * min(1.0, len(g) / 3)), temporal_consistency([ctx.flows[i].first_seen for i in idx]),
                )
                fnd.rule_severity = self.severity
                out.append(fnd)
        return out
