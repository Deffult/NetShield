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
    default_params = {"min_out_bytes": 20_000_000, "min_out_in_ratio": 8.0, "session_gap_seconds": 300.0, "min_duration_seconds": 10.0, "allow_destinations": []}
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
        return out
