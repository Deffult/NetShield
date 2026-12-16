"""NS-R007 data exfiltration indicators: large, one-sided outbound transfers to a single external host."""
from __future__ import annotations

import ipaddress
from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import magnitude, temporal_consistency
from .base import Finding, Rule, indicator


def in_allowlist(ip: str, entries: list[Any]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for e in entries:
        try:
            if a in ipaddress.ip_network(str(e).strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


class Exfiltration(Rule):
    id = "NS-R007"
    name = "Data exfiltration indicators"
    description = "An internal host sends a large volume to one external host, far more than it receives back, in a sustained transfer."
    category = "Data exfiltration indicators"
    severity = "high"
    default_params = {"min_out_bytes": 20_000_000, "min_out_in_ratio": 8.0, "session_gap_seconds": 300.0, "min_duration_seconds": 10.0, "allow_destinations": [],
                      "agg_enabled": True, "agg_window_seconds": 1800.0, "agg_min_destinations": 3, "agg_min_total_bytes": 25_000_000, "agg_min_dest_bytes": 1_000_000, "allow_sources": []}
    limitations = ("Only volume and direction are visible (no content, encrypted or not). Backups, cloud sync, software or video uploads and legitimate large submissions look identical: list known destinations in `allow_destinations` (IPs or CIDRs). "
                   "Exfiltration split into many small transfers below the threshold, over many destinations, or hidden inside DNS (see NS-R003) is not caught here. Volume is read from original packet lengths, so snaplen-truncated captures are measured correctly.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        by_pair: dict[tuple[str, str], list[int]] = defaultdict(list)
        out_total: dict[str, int] = defaultdict(int)
        for i, f in enumerate(ctx.flows):
            if ip_scope(f.src_ip) == "internal" and ip_scope(f.dst_ip) == "external" and f.proto in ("TCP", "UDP"):
                by_pair[(f.src_ip, f.dst_ip)].append(i)
                out_total[f.src_ip] += f.bytes_fwd
        out: list[Finding] = []
        flagged_src: set[str] = set()
        for (src, dst), idxs in by_pair.items():
            if in_allowlist(dst, p["allow_destinations"]):
                continue
            idxs.sort(key=lambda i: ctx.flows[i].first_seen)
            sessions: list[list[int]] = []
            end = -1e30
            for i in idxs:
                f = ctx.flows[i]
                if sessions and f.first_seen - end <= p["session_gap_seconds"]:
                    sessions[-1].append(i)
                    end = max(end, f.last_seen)
                else:
                    sessions.append([i])
                    end = f.last_seen
            for sess in sessions:
                fl = [ctx.flows[i] for i in sess]
                sent, recv = sum(f.bytes_fwd for f in fl), sum(f.bytes_rev for f in fl)
                if sent < p["min_out_bytes"]:
                    continue
                ratio = sent / max(recv, 1)
                if ratio < p["min_out_in_ratio"]:
                    continue  # large but two-way (video call, sync, download with big requests): not exfiltration-shaped
                start, stop = min(f.first_seen for f in fl), max(f.last_seen for f in fl)
                dur = max(stop - start, 0.0)
                share = sent / max(out_total[src], 1)
                n_sessions = len(sessions)
                inds = [
                    indicator("outbound_bytes", sent, p["min_out_bytes"], sent >= p["min_out_bytes"], "bytes sent from the internal host to this one external host in one session"),
                    indicator("out_in_ratio", round(ratio, 1), p["min_out_in_ratio"], ratio >= p["min_out_in_ratio"], "bytes sent / bytes received: a one-sided transfer"),
                    indicator("sustained_transfer_seconds", round(dur, 1), p["min_duration_seconds"], dur >= p["min_duration_seconds"], "the transfer lasts, rather than being a short burst"),
                    indicator("single_destination_share", round(share, 3), 0.8, share >= 0.8, "share of this host's external upload volume that went to this one destination"),
                    indicator("rare_destination", n_sessions, 1, n_sessions == 1, "this destination was contacted in only one session in the capture"),
                ]
                temporal = temporal_consistency([f.first_seen for f in fl]) if len(fl) >= 3 else min(1.0, dur / 60.0)
                fnd = Finding(
                    self.id, f"Possible data exfiltration from {src} to {dst}", src, src, [dst], start, stop,
                    f"{src} sent {sent / 1e6:.1f} MB to {dst} in {dur:.0f}s and received only {recv / 1e3:.0f} kB back (ratio {ratio:.0f}:1). Large one-sided uploads are an indicator of exfiltration; backups, cloud sync and submissions look the same.",
                    {"indicators": inds, "metrics": {"bytes_out": sent, "bytes_in": recv, "ratio": round(ratio, 1), "duration_s": round(dur, 1), "flows": len(fl), "destination": dst, "sessions_to_destination": n_sessions}},
                    sess[:30], magnitude(sent, p["min_out_bytes"]), min(1.0, sent / (10 * p["min_out_bytes"])), 0.6, 0.6, temporal,
                )
                fnd.rule_severity = self.severity
                out.append(fnd)
                flagged_src.add(src)
        if p["agg_enabled"]:
            out.extend(self._aggregate(ctx, p, flagged_src))
        return out

    def _aggregate(self, ctx: AnalysisContext, p: dict[str, Any], skip: set[str]) -> list[Finding]:
        """Split exfiltration: several uploads to different external hosts, each under the per-destination threshold, that together
        exceed a total within a sliding window. Each destination must itself be below `min_out_bytes` and one-sided."""
        per_src: dict[str, list[int]] = defaultdict(list)
        for i, f in enumerate(ctx.flows):
            if (ip_scope(f.src_ip) == "internal" and ip_scope(f.dst_ip) == "external" and f.proto in ("TCP", "UDP")
                    and not in_allowlist(f.dst_ip, p["allow_destinations"]) and not in_allowlist(f.src_ip, p["allow_sources"])):
                per_src[f.src_ip].append(i)
        res: list[Finding] = []
        win = p["agg_window_seconds"]
        for src, idxs in per_src.items():
            if src in skip:
                continue
            idxs.sort(key=lambda i: ctx.flows[i].first_seen)
            best: list[int] = []
            lo = 0
            for hi in range(len(idxs)):
                while ctx.flows[idxs[hi]].first_seen - ctx.flows[idxs[lo]].first_seen > win:
                    lo += 1
                cand = idxs[lo:hi + 1]
                if len(cand) > len(best) or (best and len(cand) == len(best)):
                    sent_c = sum(ctx.flows[i].bytes_fwd for i in cand)
                    if sent_c >= p["agg_min_total_bytes"] and len(cand) >= len(best):
                        best = cand
            if not best:
                continue
            # only destinations that themselves received a meaningful upload count: ordinary browsing touches many hosts
            by_dst: dict[str, int] = defaultdict(int)
            for i in best:
                by_dst[ctx.flows[i].dst_ip] += ctx.flows[i].bytes_fwd
            big = {d for d, v in by_dst.items() if v >= p["agg_min_dest_bytes"]}
            fl = [ctx.flows[i] for i in best if ctx.flows[i].dst_ip in big]
            if not fl:
                continue
            sent, recv = sum(f.bytes_fwd for f in fl), sum(f.bytes_rev for f in fl)
            dsts = {f.dst_ip for f in fl}
            ratio = sent / max(recv, 1)
            if sent < p["agg_min_total_bytes"] or len(dsts) < p["agg_min_destinations"] or ratio < p["min_out_in_ratio"]:
                continue
            top = max(sum(f.bytes_fwd for f in fl if f.dst_ip == d) for d in dsts)
            if top >= p["min_out_bytes"]:
                continue  # a single destination already qualifies on its own
            start, stop = min(f.first_seen for f in fl), max(f.last_seen for f in fl)
            inds = [
                indicator("aggregate_outbound_bytes", sent, p["agg_min_total_bytes"], True, f"bytes sent to external hosts within {win:.0f}s, each destination below the per-destination threshold"),
                indicator("out_in_ratio", round(ratio, 1), p["min_out_in_ratio"], True, "bytes sent / bytes received over the whole window"),
                indicator("distinct_destinations", len(dsts), p["agg_min_destinations"], True, f"external destinations that each received >= {p['agg_min_dest_bytes'] / 1e6:.0f} MB in the window"),
                indicator("largest_single_destination_bytes", top, p["min_out_bytes"], False, "no single destination reaches the per-destination threshold (this is the split-transfer shape)"),
            ]
            fnd = Finding(
                self.id, f"Possible split data exfiltration from {src} to {len(dsts)} external hosts", src, src, sorted(dsts)[:20], start, stop,
                f"{src} sent {sent / 1e6:.1f} MB to {len(dsts)} different external hosts within {stop - start:.0f}s (ratio {ratio:.0f}:1), each below the per-destination threshold. Splitting an upload across destinations is an indicator of exfiltration; cloud sync, CDN uploads and backups look the same, so use allow_destinations / allow_sources for known ones.",
                {"indicators": inds, "metrics": {"bytes_out": sent, "bytes_in": recv, "ratio": round(ratio, 1), "destinations": len(dsts), "window_s": round(stop - start, 1), "pass": "aggregate"}},
                best[:30], magnitude(sent, p["agg_min_total_bytes"]), min(1.0, len(dsts) / 10), 0.6, 0.45, temporal_consistency([f.first_seen for f in fl]) if len(fl) >= 3 else 0.3,
            )
            fnd.rule_severity = self.severity
            res.append(fnd)
        return res
