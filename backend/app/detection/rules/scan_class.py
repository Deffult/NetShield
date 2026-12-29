"""NS-R017: scan classification - not just "many ports", but which kind of scan it was.

NS-R001 counts ports and outcomes. An analyst triaging a scan needs the next fact: *what kind of scan*.
This rule classifies the probe pattern from TCP flags and outcomes and reports the classification with the
evidence behind it:

* **syn** - bare SYNs, answered by RST/ACK or nothing (half-open scan).
* **connect** - full handshakes to many ports (SYN, SYN/ACK, ACK), i.e. the scanner completed connections.
* **stealth** - FIN, XMAS or NULL probes (no SYN at all), the classic attempts to slip past stateless filters.
* **udp** - UDP probes with no reply.
* **service_discovery** - a scan that found open ports and then held conversations with them (banner or version
  probing), which is discovery, not just enumeration.

The classification is a judgement over observed flags; it is stated as a classification with its counts, not as
proof of intent, and the finding says which signals decided it.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import clamp, magnitude, temporal_consistency
from .base import Finding, Rule, indicator

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def classify(flags: Counter[int], opened: int, closed: int, filtered: int, udp: int, talked: int) -> tuple[str, dict[str, Any]]:
    """Pick the scan type from the flag histogram and the outcome counts."""
    total = sum(flags.values()) or 1
    bare_syn = sum(v for f, v in flags.items() if f & SYN and not f & ACK)
    synack = sum(v for f, v in flags.items() if f & SYN and f & ACK)
    fin_only = sum(v for f, v in flags.items() if f & FIN and not f & SYN)
    null = flags.get(0, 0)
    xmas = sum(v for f, v in flags.items() if (f & (FIN | PSH | URG)) == (FIN | PSH | URG))
    detail = {"bare_syn": bare_syn, "syn_ack": synack, "fin": fin_only, "null": null, "xmas": xmas, "udp_probes": udp,
              "opened": opened, "closed": closed, "filtered": filtered, "conversations": talked, "probes": sum(flags.values())}
    if udp / total >= 0.6:
        return "udp", detail
    if null / total >= 0.2:
        return "stealth", detail
    if xmas / total >= 0.2:
        return "stealth", detail
    if fin_only / total >= 0.5 and bare_syn / total < 0.2:
        return "stealth", detail
    if opened >= 3 and talked >= 3:  # open ports AND real conversations with them: banner/version probing
        return "service_discovery", detail
    if opened >= max(3, 0.5 * (opened + closed)) and talked >= 1:
        return "connect", detail
    if bare_syn / total >= 0.5:
        return "syn", detail
    if opened >= 3:
        return "connect", detail
    return "mixed", detail


class ScanClass(Rule):
    id = "NS-R017"
    name = "Scan type classification"
    description = "A source probes many ports on one host; the probe flags and outcomes are classified as a SYN scan, a connect scan, a stealth (FIN/XMAS/NULL) scan, a UDP scan, or service discovery after open ports were found."
    category = "Reconnaissance"
    severity = "medium"
    default_params = {"window_seconds": 300, "min_ports": 15, "min_probes": 15, "include_host_scan": True, "max_ports_reported": 40}
    # A classification of a scan presupposes a scan: this rule uses its own port thresholds, so without the edge it can
    # report "this was a SYN scan" for a source that neither scan rule reported, which reads as a scan finding that the
    # detector does not actually have.
    requires = ("NS-R001", "NS-R002")
    dependency_note = "a scan classification only stands when the port-scan or host-scan rule also reported that source"
    limitations = ("A classification of the probes that were visible, nothing more: encrypted or fragmented probes, scans spread over several sources, and scans "
                   "slower than the window are not classified. A busy proxy or a monitoring sweep can produce the same pattern. The window is tumbling, anchored at "
                   "the source's first probe, so a very long scan is classified per window.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        per_pair: dict[tuple[str, str], list[int]] = defaultdict(list)
        for i, f in enumerate(ctx.flows):
            if ip_scope(f.dst_ip) in ("multicast", "broadcast") or f.dst_port is None:
                continue
            per_pair[(f.src_ip, f.dst_ip)].append(i)
        out: list[Finding] = []
        for (src, dst), idxs in per_pair.items():
            idxs.sort(key=lambda i: ctx.flows[i].first_seen)
            windows: dict[int, list[int]] = defaultdict(list)
            t0 = ctx.flows[idxs[0]].first_seen
            for i in idxs:
                windows[int((ctx.flows[i].first_seen - t0) // p["window_seconds"])].append(i)
            for w, widx in windows.items():
                fl = [ctx.flows[i] for i in widx]
                ports = {f.dst_port for f in fl if f.dst_port is not None}
                if len(ports) < p["min_ports"] or len(fl) < p["min_probes"]:
                    continue
                flags: Counter[int] = Counter()
                opened = closed = filtered = udp = talked = 0
                for f in fl:
                    if f.proto == "UDP":
                        udp += 1
                        continue
                    flags[f.flags_fwd & ~ACK if not f.first_is_syn else f.flags_fwd] += 1
                    if f.state in ("established", "closed"):
                        opened += 1
                        if f.packets_fwd > 3:
                            talked += 1
                    elif f.state == "rejected":
                        closed += 1
                    elif f.state in ("attempt", "unidirectional"):
                        filtered += 1
                kind, detail = classify(flags, opened, closed, filtered, udp, talked)
                if kind == "mixed":
                    continue
                start = min(f.first_seen for f in fl)
                end = max(f.last_seen for f in fl)
                sample_ports = sorted(ports)[: p["max_ports_reported"]]
                inds = [
                    indicator("distinct_ports", len(ports), p["min_ports"], True, f"ports probed on {dst} inside one {p['window_seconds']}s window"),
                    indicator("probes", len(fl), p["min_probes"], True, "connection attempts observed"),
                    indicator("classification", kind, None, True, "the scan type this pattern matches, from the flag histogram and outcomes"),
                    indicator("open_ports_found", opened, 3, opened >= 3, "attempts that completed a handshake (open services)"),
                    indicator("filtered_or_closed", closed + filtered, 1, (closed + filtered) > 0, "attempts reset or unanswered"),
                ]
                fnd = Finding(
                    self.id, f"{kind.replace('_', ' ').capitalize()} scan from {src} against {dst}", src, src, [dst], start, end,
                    f"{src} probed {len(ports)} ports on {dst} in {max(end - start, 1):.0f}s; the pattern is classified as a {kind.replace('_', ' ')} scan "
                    f"({detail['bare_syn']} bare SYN, {detail['opened']} open, {detail['closed']} closed, {detail['filtered']} filtered, {detail['udp_probes']} UDP probes).",
                    {"indicators": inds, "metrics": {"classification": kind, **detail, "ports_sampled": sample_ports, "window_seconds": p["window_seconds"]}},
                    widx[:30], magnitude(len(ports), p["min_ports"]), clamp(len(ports) / 1024), 1.0 if ip_scope(dst) == "internal" else 0.6, 0.7,
                    temporal_consistency([f.first_seen for f in fl]),
                )
                fnd.rule_severity = "medium" if kind in ("syn", "connect") else "low"
                out.append(fnd)
        if p["include_host_scan"]:
            out.extend(self._host_sweep(ctx, p, {f.entity for f in out}))
        return out

    def _host_sweep(self, ctx: AnalysisContext, p: dict[str, Any], skip: set[str]) -> list[Finding]:
        """A sweep probes one service across many hosts: the classification is 'host_sweep', not a port scan."""
        per_src: dict[str, list[int]] = defaultdict(list)
        for i, f in enumerate(ctx.flows):
            if f.dst_port is not None and ip_scope(f.dst_ip) not in ("multicast", "broadcast") and f.proto in ("TCP", "UDP"):
                per_src[f.src_ip].append(i)
        out: list[Finding] = []
        for src, idxs in per_src.items():
            if src in skip:
                continue
            idxs.sort(key=lambda i: ctx.flows[i].first_seen)
            t0 = ctx.flows[idxs[0]].first_seen
            windows: dict[int, list[int]] = defaultdict(list)
            for i in idxs:
                windows[int((ctx.flows[i].first_seen - t0) // p["window_seconds"])].append(i)
            for widx in windows.values():
                fl = [ctx.flows[i] for i in widx]
                hosts = {f.dst_ip for f in fl}
                ports = Counter(f.dst_port for f in fl if f.dst_port is not None)
                if len(hosts) < 20 or not ports:
                    continue
                top_port, top_n = ports.most_common(1)[0]
                if top_n / len(fl) < 0.7:
                    continue  # a sweep targets one service; a diverse fan-out is browsing or a proxy
                unanswered = sum(1 for f in fl if f.failed) / len(fl)
                start, end = min(f.first_seen for f in fl), max(f.last_seen for f in fl)
                inds = [
                    indicator("distinct_hosts", len(hosts), 20, True, "hosts contacted inside one window"),
                    indicator("service_concentration", round(top_n / len(fl), 3), 0.7, True, f"share of probes on the top port ({top_port})"),
                    indicator("unanswered_ratio", round(unanswered, 3), 0.3, unanswered >= 0.3, "share of probes with no useful answer"),
                    indicator("classification", "host_sweep", None, True, "one service probed across many hosts"),
                ]
                fnd = Finding(
                    self.id, f"Host sweep from {src} on port {top_port}", src, src, sorted(hosts)[:50], start, end,
                    f"{src} probed port {top_port} on {len(hosts)} hosts in {max(end - start, 1):.0f}s ({unanswered:.0%} unanswered): classified as a host sweep of one service.",
                    {"indicators": inds, "metrics": {"classification": "host_sweep", "hosts": len(hosts), "top_port": top_port, "probes": len(fl), "unanswered_ratio": round(unanswered, 3)}},
                    widx[:30], magnitude(len(hosts), 20), clamp(len(hosts) / 254), 1.0, 0.6, temporal_consistency([f.first_seen for f in fl]),
                )
                fnd.rule_severity = "medium"
                out.append(fnd)
        return out
