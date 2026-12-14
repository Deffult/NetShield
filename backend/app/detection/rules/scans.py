"""NS-R001 port scanning and NS-R002 host scanning indicators."""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from ...processing.flow_extractor import Flow
from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import magnitude, temporal_consistency
from .base import Finding, Rule, indicator, unique_episodes

SCAN_PROTOS = ("TCP", "UDP")


def unanswered(f: Flow) -> bool:
    """A connection attempt that produced no useful answer (unanswered SYN, RST, or one-way UDP)."""
    return f.failed or (f.proto != "TCP" and f.packets_rev == 0)


def _sample(idx: list[int]) -> list[int]:
    return idx if len(idx) <= 30 else idx[:15] + idx[-15:]


def _merge_groups(eps: list[tuple[float, float, str, int]], gap: float) -> list[list[tuple[float, float, str, int]]]:
    eps = sorted(eps)
    groups: list[list[tuple[float, float, str, int]]] = []
    end = -1e30
    for e in eps:
        if groups and e[0] <= end + gap:
            groups[-1].append(e)
            end = max(end, e[1])
        else:
            groups.append([e])
            end = e[1]
    return groups


class PortScan(Rule):
    id = "NS-R001"
    name = "Port scanning indicators"
    description = "A source contacts an unusually large number of distinct destination ports on one host within a time window, mostly without completing useful connections."
    category = "Reconnaissance"
    severity = "medium"
    default_params = {
        "window_seconds": 60, "min_unique_ports": 25, "min_failed_ratio": 0.3, "min_low_data_ratio": 0.8,
        "min_rate_per_sec": 2.0,
        # second, slow pass: a long window with stricter outcome requirements (set slow_window_seconds to 0 to disable)
        "slow_window_seconds": 1800, "slow_min_unique_ports": 40, "slow_min_failed_ratio": 0.5,
    }
    limitations = "Scans slower than the slow window (default 30 min) or spreading probes across several source addresses are not detected. Full-connect scans of open services look like normal clients unless many ports are touched quickly. UDP port-scan outcomes (ICMP unreachable) are not evaluated."

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        modes: list[tuple[str, float, int, float, float]] = [("", p["window_seconds"], p["min_unique_ports"], p["min_failed_ratio"], p["min_low_data_ratio"])]
        if p["slow_window_seconds"] > p["window_seconds"]:
            modes.append(("slow", p["slow_window_seconds"], p["slow_min_unique_ports"], p["slow_min_failed_ratio"], 2.0))  # slow pass: only the failed-share gate can open it
        out: list[Finding] = []
        fast_spans: list[tuple[str, str, float, float]] = []  # (src, dst, start, end) of fast findings: the slow pass must not re-report them
        pair_events: dict[tuple[str, str], list[tuple[float, int]]] = defaultdict(list)
        for f in ctx.flows:
            if f.proto in SCAN_PROTOS and f.dst_port is not None and ip_scope(f.dst_ip) not in ("multicast", "broadcast"):
                pair_events[(f.src_ip, f.dst_ip)].append((f.first_seen, f.dst_port))
        for mode, window, min_unique, min_failed, min_low in modes:
            per_src: dict[str, list[tuple[float, float, str, int]]] = defaultdict(list)
            for (src, dst), ev in pair_events.items():
                if len({port for _, port in ev}) < min_unique:
                    continue
                for s, e, u in unique_episodes(ev, window, min_unique):
                    per_src[src].append((s, e, dst, u))
            by_src_idx: dict[str, list[int]] = defaultdict(list)
            for i, f in enumerate(ctx.flows):
                if f.src_ip in per_src and f.proto in SCAN_PROTOS:
                    by_src_idx[f.src_ip].append(i)
            for src, eps in per_src.items():
                for grp in _merge_groups(eps, window):
                    dsts = sorted({g[2] for g in grp})
                    start, end = min(g[0] for g in grp), max(g[1] for g in grp)
                    if mode == "slow" and any(fs == src and fd in dsts and fa <= end and start <= fb for fs, fd, fa, fb in fast_spans):
                        continue  # already reported by the fast pass
                    idx = [i for i in by_src_idx[src] if start <= ctx.flows[i].first_seen <= end and ctx.flows[i].dst_ip in dsts]
                    fl = [ctx.flows[i] for i in idx]
                    ports_by_dst: dict[str, set[int]] = defaultdict(set)
                    for f in fl:
                        ports_by_dst[f.dst_ip].add(f.dst_port or 0)
                    top_dst = max(ports_by_dst, key=lambda d: len(ports_by_dst[d]))
                    ports = sorted(ports_by_dst[top_dst])
                    uniq = len(ports)
                    failed = sum(1 for f in fl if unanswered(f)) / len(fl)
                    low = sum(1 for f in fl if f.packets_fwd + f.packets_rev <= 4 and f.bytes_fwd + f.bytes_rev < 400) / len(fl)
                    dur = max(end - start, 1.0)
                    rate = len(fl) / dur
                    seq = sum(1 for a, b in zip(ports, ports[1:]) if b - a <= 2) / max(1, len(ports) - 1)
                    # Gate: many ports AND (mostly failed OR mostly empty connections). Never alert on port count alone.
                    if not (failed >= min_failed or low >= min_low):
                        continue
                    tcp_share = sum(1 for f in fl if f.proto == "TCP") / len(fl)
                    inds = [
                        indicator("unique_destination_ports", uniq, min_unique, uniq >= min_unique, f"distinct ports contacted on {top_dst} within {window:.0f}s"),
                        indicator("failed_or_unanswered_ratio", round(failed, 3), min_failed, failed >= min_failed, "share of attempts reset or unanswered"),
                        indicator("low_data_connections_ratio", round(low, 3), min_low, low >= min_low, "share of connections with <=4 packets and <400 bytes"),
                        indicator("attempt_rate_per_sec", round(rate, 2), p["min_rate_per_sec"], rate >= p["min_rate_per_sec"], "connection attempts per second over the episode"),
                        indicator("sequential_port_pattern", round(seq, 3), 0.5, seq >= 0.5, "ports probed in (near-)consecutive order"),
                    ]
                    exposure = 1.0 if all(ip_scope(d) == "internal" for d in dsts) else 0.6
                    fnd = Finding(
                        self.id, f"{'Slow port' if mode else 'Port'} scan indicators from {src}", src, src, dsts, start, max(end, ctx.flows[idx[-1]].last_seen) if idx else end,
                        f"{src} contacted {uniq} distinct ports on {top_dst} in {dur:.0f}s ({len(fl)} attempts, {failed:.0%} failed/unanswered). This is an indicator of port scanning, not proof of malicious intent.",
                        {"indicators": inds, "metrics": {"attempts": len(fl), "unique_ports_top_target": uniq, "targets": dsts[:20], "sample_ports": ports[:30], "failed_ratio": round(failed, 3), "duration_s": round(dur, 2), "protocols": dict(Counter(f.proto for f in fl))}},
                        _sample(idx), magnitude(uniq, min_unique), min(1.0, uniq / 1024), exposure, 0.5 + 0.5 * tcp_share,
                        temporal_consistency([f.first_seen for f in fl]),
                    )
                    fnd.rule_severity = self.severity
                    out.append(fnd)
                    if mode == "":
                        fast_spans.extend((src, d, start, end) for d in dsts)
        return out


class HostScan(Rule):
    id = "NS-R002"
    name = "Host scanning indicators"
    description = "A source contacts an unusually large number of distinct destination hosts within a time window, mostly without answers."
    category = "Reconnaissance"
    severity = "medium"
    default_params = {
        "window_seconds": 60, "min_unique_hosts": 20, "min_unanswered_ratio": 0.3, "min_rate_per_sec": 1.0, "port_concentration": 0.7,
        # second, slow pass (set slow_window_seconds to 0 to disable)
        "slow_window_seconds": 1800, "slow_min_unique_hosts": 30, "slow_min_unanswered_ratio": 0.6,
    }
    limitations = ("Legitimate discovery tools (monitoring, inventory, printers/mDNS) and busy proxies can look similar; multicast/broadcast destinations are excluded. ARP-based host discovery is not covered. "
                   "Scans slower than the slow window (default 30 min) are missed. The reported evidence starts at the first unanswered attempt of the episode, so earlier ordinary traffic of the same host is not attributed to the scan.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        modes: list[tuple[str, float, int, float]] = [("", p["window_seconds"], p["min_unique_hosts"], p["min_unanswered_ratio"])]
        if p["slow_window_seconds"] > p["window_seconds"]:
            modes.append(("slow", p["slow_window_seconds"], p["slow_min_unique_hosts"], p["slow_min_unanswered_ratio"]))
        events: dict[str, list[tuple[float, str]]] = defaultdict(list)
        for f in ctx.flows:
            if ip_scope(f.dst_ip) not in ("multicast", "broadcast"):
                events[f.src_ip].append((f.first_seen, f.dst_ip))
        out: list[Finding] = []
        fast_spans: list[tuple[str, float, float]] = []
        for mode, window, min_hosts, min_unanswered in modes:
            for src, ev in events.items():
                if len({d for _, d in ev}) < min_hosts:
                    continue
                eps = [(s, e, src, u) for s, e, u in unique_episodes(ev, window, min_hosts)]
                for grp in _merge_groups(eps, window):
                    start, end = min(g[0] for g in grp), max(g[1] for g in grp)
                    if mode == "slow" and any(fs == src and fa <= end and start <= fb for fs, fa, fb in fast_spans):
                        continue  # already reported by the fast pass
                    idx = [i for i, f in enumerate(ctx.flows) if f.src_ip == src and start <= f.first_seen <= end and ip_scope(f.dst_ip) not in ("multicast", "broadcast")]
                    # The episode window can reach back over ordinary traffic that preceded the scan; evidence starts at the first unanswered attempt.
                    onset = next((ctx.flows[i].first_seen for i in idx if unanswered(ctx.flows[i])), start)
                    idx = [i for i in idx if ctx.flows[i].first_seen >= onset]
                    start = onset
                    fl = [ctx.flows[i] for i in idx]
                    if not fl:
                        continue
                    dsts = sorted({f.dst_ip for f in fl})
                    un = sum(1 for f in fl if unanswered(f)) / len(fl)
                    if len(dsts) < min_hosts or un < min_unanswered:
                        continue  # many hosts but they answered: ordinary fan-out (CDN, proxy, ...), not scan-like
                    dur = max(end - start, 1.0)
                    rate = len(fl) / dur
                    ports = Counter(f.dst_port for f in fl if f.dst_port is not None)
                    top_port, top_n = (ports.most_common(1)[0] if ports else (None, 0))
                    conc = top_n / len(fl)
                    inds = [
                        indicator("unique_destination_hosts", len(dsts), min_hosts, len(dsts) >= min_hosts, f"distinct hosts contacted within {window:.0f}s"),
                        indicator("unanswered_ratio", round(un, 3), min_unanswered, un >= min_unanswered, "share of attempts with no/failed reply"),
                        indicator("connection_rate_per_sec", round(rate, 2), p["min_rate_per_sec"], rate >= p["min_rate_per_sec"], "attempts per second"),
                        indicator("port_concentration", round(conc, 3), p["port_concentration"], conc >= p["port_concentration"], f"share of attempts on the top port ({top_port}) - sweeps target one service"),
                    ]
                    internal = all(ip_scope(d) == "internal" for d in dsts)
                    fnd = Finding(
                        self.id, f"{'Slow host' if mode else 'Host'} scan indicators from {src}", src, src, dsts[:50], start, end,
                        f"{src} contacted {len(dsts)} distinct hosts in {dur:.0f}s ({un:.0%} unanswered, top port {top_port}). Indicator of host scanning/sweeping, not proof of malicious intent.",
                        {"indicators": inds, "metrics": {"attempts": len(fl), "unique_hosts": len(dsts), "unanswered_ratio": round(un, 3), "top_port": top_port, "protocol_distribution": dict(Counter(f.proto for f in fl)), "duration_s": round(dur, 2), "sample_targets": dsts[:20]}},
                        _sample(idx), magnitude(len(dsts), min_hosts), min(1.0, len(dsts) / 254), 1.0 if internal else 0.6,
                        0.5 + 0.5 * (sum(1 for f in fl if f.proto == "TCP") / len(fl)), temporal_consistency([f.first_seen for f in fl]),
                    )
                    fnd.rule_severity = self.severity
                    out.append(fnd)
                    if mode == "":
                        fast_spans.append((src, start, end))
        return out
