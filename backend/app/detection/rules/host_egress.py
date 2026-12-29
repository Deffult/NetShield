"""NS-R014: host egress profile - upload volume and ratio per host.

NS-R007 asks "did this host send a lot to *one* external host?". This rule asks the host-level question an
analyst asks during triage: "for this host, how much did it send out compared with what came back, to how
many places, and is that normal for *this* host?" That last part is why it exists as a separate rule: the
answer is compared with the host's own egress history stored by the analysis (``ctx.persisted`` style
profiles), not with a global constant.

Evidence is the host's own egress ledger: total bytes out and in, the out/in ratio, the number of external
destinations, the share of traffic that was upload, the busiest destinations, and - when there is history -
the host's usual ratio and how far this capture departs from it.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import clamp, magnitude, temporal_consistency
from .base import Finding, Rule, indicator


class HostEgress(Rule):
    id = "NS-R014"
    name = "Host egress volume and ratio"
    description = "An internal host's total upload volume and out/in ratio to external hosts exceed both an absolute floor and (when history exists) the host's own usual egress profile."
    category = "Data exfiltration indicators"
    severity = "high"
    default_params = {
        "min_out_bytes": 8_000_000, "min_ratio": 6.0, "min_destinations": 1, "history_factor": 2.0,
        "min_history_captures": 1, "require_history": False, "allow_sources": [], "allow_destinations": [],
    }
    limitations = ("Volume and direction only: content is never inspected, so backups, cloud sync, video uploads and software updates look the same. "
                   "Known upload sources and destinations can be listed in allow_sources / allow_destinations. With no history the rule falls back to the "
                   "absolute floor and says so in the evidence (require_history=true makes it silent until it has a baseline). Split transfers under the "
                   "floor, and tunnelling inside DNS, are other rules' ground (NS-R007 aggregate pass, NS-R013).")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        from .exfiltration import in_allowlist

        out_b: dict[str, int] = defaultdict(int)
        in_b: dict[str, int] = defaultdict(int)
        dst_bytes: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        times: dict[str, list[float]] = defaultdict(list)
        for f in ctx.flows:
            if ip_scope(f.src_ip) == "internal" and ip_scope(f.dst_ip) == "external" and f.proto in ("TCP", "UDP"):
                if in_allowlist(f.src_ip, p["allow_sources"]) or in_allowlist(f.dst_ip, p["allow_destinations"]):
                    continue
                out_b[f.src_ip] += f.bytes_fwd
                in_b[f.src_ip] += f.bytes_rev
                dst_bytes[f.src_ip][f.dst_ip] += f.bytes_fwd
                times[f.src_ip].append(f.first_seen)
        out: list[Finding] = []
        history: dict[tuple[str, str], list[float]] = getattr(ctx, "persisted", {}) or {}
        for ip, sent in out_b.items():
            recv = in_b[ip]
            ratio = sent / max(recv, 1)
            dsts = {d: v for d, v in dst_bytes[ip].items() if v > 0}
            if sent < p["min_out_bytes"] or ratio < p["min_ratio"] or len(dsts) < p["min_destinations"]:
                continue
            hist = [x for x in history.get((ip, "egress_ratio"), []) if x > 0]
            hist_bytes = [x for x in history.get((ip, "egress_bytes"), []) if x > 0]
            usable = len(hist) >= p["min_history_captures"]
            if p["require_history"] and not usable:
                continue
            if usable:
                usual = sorted(hist)[len(hist) // 2]
                usual_bytes = sorted(hist_bytes)[len(hist_bytes) // 2] if hist_bytes else 0.0
                ratio_ok = ratio >= usual * p["history_factor"]
                bytes_ok = usual_bytes == 0 or sent >= usual_bytes * p["history_factor"]
                if not (ratio_ok or bytes_ok):
                    continue
            else:
                usual, usual_bytes = 0.0, 0.0
            top = sorted(dsts.items(), key=lambda kv: -kv[1])[:5]
            share_top = top[0][1] / sent if top else 0.0
            inds = [
                indicator("outbound_bytes", sent, p["min_out_bytes"], True, "bytes this host sent to external addresses in this capture"),
                indicator("out_in_ratio", round(ratio, 2), p["min_ratio"], ratio >= p["min_ratio"], "bytes sent / bytes received for this host overall"),
                indicator("external_destinations", len(dsts), p["min_destinations"], True, "distinct external hosts that received data"),
                indicator("departure_from_own_history", round(ratio / usual, 2) if usual else None, p["history_factor"], (ratio / usual >= p["history_factor"]) if usual else False,
                          "this capture's ratio against the host's usual ratio (needs earlier captures)"),
                indicator("history_available", len(hist), p["min_history_captures"], usable, "earlier captures with an egress record for this host"),
                indicator("concentrated_on_one_destination", round(share_top, 3), 0.8, share_top >= 0.8, "share of the upload that went to the single busiest destination"),
            ]
            fnd = Finding(
                self.id, f"Host egress anomaly on {ip}", ip, ip, list(dsts)[:20], min(times[ip]), max(times[ip]),
                f"{ip} sent {sent / 1e6:.1f} MB to {len(dsts)} external host(s) and received {recv / 1e6:.2f} MB back (ratio {ratio:.1f}:1). "
                + (f"Its usual ratio in {len(hist)} earlier capture(s) is {usual:.1f}:1. " if usable else "No earlier egress record for this host, so this is judged against the absolute floor only. ")
                + "Volume and direction only: content is not inspected.",
                {"indicators": inds, "metrics": {"bytes_out": sent, "bytes_in": recv, "ratio": round(ratio, 2), "destinations": len(dsts),
                                                 "top_destinations": [{"ip": d, "bytes": v} for d, v in top], "history_captures": len(hist),
                                                 "usual_ratio": round(usual, 2) if usable else None, "usual_bytes_out": round(usual_bytes) if usable else None}},
                [], magnitude(sent, p["min_out_bytes"]), clamp(len(dsts) / 10), 0.6, 0.6,
                temporal_consistency(times[ip]) if len(times[ip]) >= 3 else 0.4,
            )
            fnd.rule_severity = self.severity
            out.append(fnd)
        return out


def egress_totals(ctx: AnalysisContext) -> dict[str, tuple[float, float]]:
    """(bytes_out, ratio) per internal host for this capture, before any thresholding."""
    out_b: dict[str, int] = defaultdict(int)
    in_b: dict[str, int] = defaultdict(int)
    for f in ctx.flows:
        if ip_scope(f.src_ip) == "internal" and ip_scope(f.dst_ip) == "external" and f.proto in ("TCP", "UDP"):
            out_b[f.src_ip] += f.bytes_fwd
            in_b[f.src_ip] += f.bytes_rev
    return {ip: (float(v), float(v) / max(in_b[ip], 1)) for ip, v in out_b.items()}


def update_egress_history(db: Any, project_id: int, capture_id: int, ctx: AnalysisContext) -> int:
    """Record this capture's egress ratio and volume per host as one baseline sample each.

    Stored in the same table as the volume baselines (metric names ``egress_ratio`` / ``egress_bytes``), with one
    contribution per capture so re-analysing a capture replaces its own sample instead of adding a duplicate.
    """
    import time as _time

    from ...database.db import dumps, loads

    totals = egress_totals(ctx)
    if not totals:
        return 0
    now = _time.time()
    written = 0
    with db.transaction() as c:
        for ip, (sent, ratio) in totals.items():
            for metric, value in (("egress_ratio", ratio), ("egress_bytes", sent)):
                row = c.execute("SELECT config FROM behavioral_baselines WHERE project_id=? AND device_ip=? AND metric=?", (project_id, ip, metric)).fetchone()
                cfg = loads(row["config"], {}) if row else {}
                contrib = cfg.get("contrib", {})
                order = [x for x in cfg.get("order", []) if x != capture_id] + [capture_id]
                contrib[str(capture_id)] = [value]
                while len(order) > 60:
                    contrib.pop(str(order.pop(0)), None)
                samples = [v for cid in order for v in contrib[str(cid)]][-60:]
                c.execute(
                    """INSERT INTO behavioral_baselines(project_id,device_ip,metric,samples,median,mad,n,window_seconds,config,created_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(project_id,device_ip,metric) DO UPDATE SET samples=excluded.samples, median=excluded.median, mad=excluded.mad,
                         n=excluded.n, config=excluded.config, updated_at=excluded.updated_at""",
                    (project_id, ip, metric, dumps(samples), value, 0.0, len(samples), 0, dumps({"contrib": contrib, "order": order, "kind": "egress-per-capture"}), now, now),
                )
                written += 1
    return written
