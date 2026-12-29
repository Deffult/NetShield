"""NS-B001 behavioural baseline deviation (per-device, persisted baselines, robust z-scores)."""
from __future__ import annotations

from typing import Any

from ...processing.normalizer import ip_scope
from ..baseline import ALL_METRICS, PATTERN_METRICS, SCALE_FLOOR, device_window_metrics, robust_ref, robust_z
from ..context import AnalysisContext
from ..scoring import clamp, magnitude
from .base import Finding, Rule, indicator


class BehavioralDeviation(Rule):
    id = "NS-B001"
    name = "Behavioural baseline deviation"
    description = "An established device's access pattern (unique destinations, unique ports, connection count, DNS query count) deviates strongly from its own baseline built from earlier windows and earlier captures of the project."
    category = "Behavioural anomaly"
    severity = "low"
    default_params = {
        "z_threshold": 6.0, "min_windows": 12, "trim_z": 4.0,
        "min_abs_unique_dsts": 15, "min_abs_unique_ports": 20, "min_abs_conn_count": 25, "min_abs_dns_queries": 25,
    }
    # On a host that is scanning, the deviation and the scan are one event: the scan is the explanation, and reporting
    # both inflates the incident with a second finding that says the same thing in a weaker way.
    excludes = ("NS-R001", "NS-R002")
    dependency_note = "a baseline deviation on a host that is scanning is explained by the scan finding"
    limitations = "Devices with fewer than min_windows reference windows are cold-start and never flagged. Volume-only deviations (bytes/packets) are shown as context but do not create findings by themselves, because single large transfers are common and benign. A device that is already misbehaving when first observed contaminates its own baseline. Baselines are heuristic summaries, not models of 'normal'."

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        min_abs = {m: p[f"min_abs_{m}"] for m in PATTERN_METRICS}
        out: list[Finding] = []
        cold: list[str] = []
        for ip, series in device_window_metrics(ctx).items():
            wins = sorted(series)
            hits: dict[int, dict[str, dict[str, Any]]] = {}
            n_ref_seen = 0
            exact = len(wins) <= 60  # exact leave-one-out for short series; one global trimmed reference for long ones
            global_ref: dict[str, tuple[float, float, int]] = {}
            if not exact:
                for m in ALL_METRICS:
                    allv = list(ctx.persisted.get((ip, m), [])) + [series[o][m] for o in wins]
                    mm, ss = robust_ref(allv, SCALE_FLOOR[m], p["trim_z"])
                    global_ref[m] = (mm, ss, len(allv) - 1)
            for w in wins:
                dev: dict[str, dict[str, Any]] = {}
                for m in ALL_METRICS:
                    x = series[w][m]
                    if exact:
                        # reference = stored baseline + all OTHER windows of this capture (leave-one-out)
                        ref = list(ctx.persisted.get((ip, m), [])) + [series[o][m] for o in wins if o != w]
                        nref = len(ref)
                        if nref >= p["min_windows"]:
                            z, med, scale = robust_z(x, ref, SCALE_FLOOR[m], p["trim_z"])
                    else:
                        med, scale, nref = global_ref[m]
                        z = (x - med) / scale
                    n_ref_seen = max(n_ref_seen, nref)
                    if nref < p["min_windows"]:
                        continue
                    floor_ok = x >= min_abs.get(m, 0)
                    if z >= p["z_threshold"] and (m not in PATTERN_METRICS or floor_ok):
                        dev[m] = {"value": x, "baseline_median": round(med, 3), "scale": round(scale, 3), "robust_z": round(z, 1), "reference_windows": nref, "pattern_metric": m in PATTERN_METRICS}
                if any(d["pattern_metric"] for d in dev.values()):
                    hits[w] = dev
            if n_ref_seen < p["min_windows"]:
                cold.append(ip)
                continue
            if not hits:
                continue
            groups: list[list[int]] = []
            for w in sorted(hits):
                if groups and w - groups[-1][-1] <= 1:
                    groups[-1].append(w)
                else:
                    groups.append([w])
            for g in groups:
                start, end = g[0] * ctx.window, (g[-1] + 1) * ctx.window
                peak: dict[str, dict[str, Any]] = {}
                for w in g:
                    for m, hit in hits[w].items():
                        if m not in peak or hit["robust_z"] > peak[m]["robust_z"]:
                            peak[m] = hit
                idx = [i for i, f in enumerate(ctx.flows) if f.src_ip == ip and start <= f.first_seen < end]
                dsts = sorted({ctx.flows[i].dst_ip for i in idx})
                inds = []
                for m in ALL_METRICS:
                    d = peak.get(m)
                    inds.append(indicator(m, None if d is None else d["value"], f"baseline {d['baseline_median']} (z>={p['z_threshold']})" if d else f"z>={p['z_threshold']}", d is not None, "deviation of this window metric from the device baseline"))
                pat = [m for m in PATTERN_METRICS if m in peak]
                best_z = max(peak[m]["robust_z"] for m in pat)
                top = max(pat, key=lambda m: peak[m]["robust_z"])
                nref = max(d["reference_windows"] for d in peak.values())
                fnd = Finding(
                    self.id, f"Behavioural deviation on {ip}", ip, ip, dsts[:30], max(start, ctx.first_ts or start), min(end, ctx.last_ts or end),
                    f"{ip}: {top} = {peak[top]['value']:.0f} vs baseline median {peak[top]['baseline_median']} (robust z={best_z:.1f}, {len(pat)} pattern metric(s) deviating over {len(g)} window(s)). Deviation from a device's own history is not proof of an attack.",
                    {"indicators": inds, "metrics": {"deviating_metrics": peak, "windows": len(g), "window_seconds": ctx.window, "baseline_reference_windows": nref, "baseline_kind": "persisted+leave-one-out" if any(ctx.persisted.get((ip, m)) for m in ALL_METRICS) else "leave-one-out (capture-local; no stored baseline yet)"}},
                    idx[:30], magnitude(best_z, p["z_threshold"]), min(1.0, len(pat) / 4), 0.6 if any(ip_scope(d) == "external" for d in dsts) else 1.0,
                    clamp(nref / 60), clamp(len(g) / 3),
                )
                fnd.rule_severity = self.severity
                out.append(fnd)
        ctx.cold_start_devices = cold  # type: ignore[attr-defined]
        return out
