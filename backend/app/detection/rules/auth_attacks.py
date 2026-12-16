"""NS-R008 credential brute-force indicators and NS-R009 lateral-movement indicators (flow metadata only)."""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from ...processing.flow_extractor import Flow
from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import magnitude, temporal_consistency
from .base import Finding, Rule, indicator, unique_episodes

AUTH_PORTS = [21, 22, 23, 110, 143, 445, 1433, 3306, 3389, 5432, 5900, 5985]
ADMIN_PORTS = [22, 135, 139, 445, 3389, 5900, 5985, 5986]
SERVICE = {21: "FTP", 22: "SSH", 23: "Telnet", 110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP", 445: "SMB", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 5986: "WinRM-TLS"}


def completed(f: Flow) -> bool:
    """The handshake finished and data went both ways: the service really answered."""
    return f.proto == "TCP" and f.packets_rev > 0 and f.state in ("established", "closed", "midstream") and f.packets_fwd + f.packets_rev > 4


def episodes_two_pass(ev: list[tuple[float, Any]], window: float, minimum: int, p: dict[str, Any], slow_prefix: str = "slow") -> list[tuple[float, float, float]]:
    """Fast episodes plus slow-and-low episodes (longer window, own minimum) that do not overlap a fast one."""
    fast = [(s, e, 0.0) for s, e, _ in unique_episodes(ev, window, minimum)]
    if not p.get(f"{slow_prefix}_enabled", True):
        return [(s, e, window) for s, e, _ in fast]
    res = [(s, e, window) for s, e, _ in fast]
    sw, sm = p[f"{slow_prefix}_window_seconds"], p[f"{slow_prefix}_min"]
    for s, e, _ in unique_episodes(ev, sw, sm):
        if not any(s <= fe and fs <= e for fs, fe, _ in fast):
            res.append((s, e, sw))
    return res


class BruteForce(Rule):
    id = "NS-R008"
    name = "Credential brute-force indicators"
    description = "Many short, completed connections from one source to the same login service (SSH, RDP, SMB, FTP, ...) of one host within minutes."
    category = "Credential attack indicators"
    severity = "high"
    default_params = {"ports": AUTH_PORTS, "window_seconds": 120.0, "min_attempts": 15, "max_session_seconds": 10.0, "min_short_ratio": 0.8, "min_completed_ratio": 0.6, "allow_sources": [],
                      "slow_enabled": True, "slow_window_seconds": 1800.0, "slow_min": 30}
    limitations = ("The traffic is encrypted, so the *outcome* of each login is invisible: this sees the shape of repeated short sessions, not failed passwords. Automation (configuration management, monitoring checks, CI, backup jobs, scripts using one connection per command) looks identical: list them in `allow_sources`. "
                   "Slow brute force below the window rate, distributed attacks from many sources, and services on non-standard ports are not covered.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        ports = {int(x) for x in p["ports"]}
        allow = {str(x) for x in p["allow_sources"]}
        groups: dict[tuple[str, str, int], list[int]] = defaultdict(list)
        for i, f in enumerate(ctx.flows):
            if f.proto == "TCP" and f.dst_port in ports and f.src_ip not in allow and ip_scope(f.dst_ip) != "multicast":
                groups[(f.src_ip, f.dst_ip, f.dst_port or 0)].append(i)
        out: list[Finding] = []
        for (src, dst, port), idxs in groups.items():
            if len(idxs) < p["min_attempts"]:
                continue
            idxs.sort(key=lambda i: ctx.flows[i].first_seen)
            ev = [(ctx.flows[i].first_seen, k) for k, i in enumerate(idxs)]
            for s, e, win in episodes_two_pass(ev, p["window_seconds"], p["min_attempts"], p):
                sel = [ctx.flows[i] for i in idxs if s <= ctx.flows[i].first_seen <= e]
                n = len(sel)
                short = sum(1 for f in sel if f.duration <= p["max_session_seconds"]) / n
                comp = sum(1 for f in sel if completed(f)) / n
                if short < p["min_short_ratio"] or comp < p["min_completed_ratio"]:
                    continue  # refused/unanswered attempts are a scan; long sessions are ordinary use
                dur = max(e - s, 1.0)
                rate = n / dur * 60
                slow = win > p["window_seconds"]
                if slow and (n < p["slow_min"]):
                    continue
                inds = [
                    indicator("connection_attempts", n, p["min_attempts"], n >= p["min_attempts"], f"connections to {dst}:{port} ({SERVICE.get(port, port)}) within {win:.0f}s"),
                    indicator("short_session_ratio", round(short, 3), p["min_short_ratio"], short >= p["min_short_ratio"], f"share of sessions lasting <= {p['max_session_seconds']:.0f}s"),
                    indicator("completed_ratio", round(comp, 3), p["min_completed_ratio"], comp >= p["min_completed_ratio"], "share of attempts where the service answered and data was exchanged"),
                    indicator("attempts_per_minute", round(rate, 1), 5.0, rate >= 5.0 or slow, "sustained attempt rate (a slow-and-low pass is expected to be below this)"),
                    indicator("distinct_source_ports", len({f.src_port for f in sel}), p["min_attempts"], len({f.src_port for f in sel}) >= p["min_attempts"], "each attempt is a fresh connection"),
                ]
                svc = SERVICE.get(port, str(port))
                fnd = Finding(
                    self.id, f"Possible {svc} brute force from {src} to {dst}", src, src, [dst], s, max(f.last_seen for f in sel),
                    f"{src} made {n} short {svc} connections to {dst}:{port} in {dur:.0f}s ({short:.0%} short, {comp:.0%} completed). This pattern is typical of repeated login attempts; automation looks the same and login outcomes are encrypted.",
                    {"indicators": inds, "metrics": {"attempts": n, "service": svc, "port": port, "target": dst, "attempts_per_minute": round(rate, 1), "short_ratio": round(short, 3), "completed_ratio": round(comp, 3), "duration_s": round(dur, 1)}},
                    idxs[:30], magnitude(n, p["min_attempts"]), min(1.0, n / 200), 1.0 if ip_scope(dst) == "internal" else 0.6, 0.7, temporal_consistency([f.first_seen for f in sel]),
                )
                fnd.rule_severity = self.severity
                out.append(fnd)
        return out


class LateralMovement(Rule):
    id = "NS-R009"
    name = "Lateral-movement indicators"
    description = "An internal host completes administrative-protocol sessions (SMB, RDP, SSH, WinRM, ...) with several different internal hosts within minutes."
    category = "Lateral movement indicators"
    severity = "high"
    default_params = {"ports": ADMIN_PORTS, "window_seconds": 600.0, "min_hosts": 5, "min_completed_ratio": 0.6, "min_services": 1, "allow_sources": [],
                      "slow_enabled": True, "slow_window_seconds": 3600.0, "slow_min": 6}
    limitations = ("Completed admin sessions to many hosts is exactly what administrators, patching/inventory/backup systems, domain controllers' clients and file-server users do too: list management hosts in `allow_sources`. "
                   "There is no per-host history of 'normal' admin relationships beyond the capture; unusual-for-this-host detection needs the behavioural baseline. Encrypted payloads hide what was done.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        ports = {int(x) for x in p["ports"]}
        allow = {str(x) for x in p["allow_sources"]}
        by_src: dict[str, list[int]] = defaultdict(list)
        for i, f in enumerate(ctx.flows):
            if f.proto == "TCP" and f.dst_port in ports and ip_scope(f.src_ip) == "internal" and ip_scope(f.dst_ip) == "internal" and f.src_ip not in allow and f.src_ip != f.dst_ip:
                by_src[f.src_ip].append(i)
        out: list[Finding] = []
        for src, idxs in by_src.items():
            if len({ctx.flows[i].dst_ip for i in idxs}) < p["min_hosts"]:
                continue
            idxs.sort(key=lambda i: ctx.flows[i].first_seen)
            done = [i for i in idxs if completed(ctx.flows[i])]
            ev = [(ctx.flows[i].first_seen, ctx.flows[i].dst_ip) for i in done]
            for s, e, win in episodes_two_pass(ev, p["window_seconds"], p["min_hosts"], p):
                sel_all = [ctx.flows[i] for i in idxs if s <= ctx.flows[i].first_seen <= e]
                sel = [f for f in sel_all if completed(f)]
                hosts = sorted({f.dst_ip for f in sel})
                comp = len(sel) / len(sel_all)
                services = Counter(SERVICE.get(f.dst_port or 0, str(f.dst_port)) for f in sel)
                if comp < p["min_completed_ratio"] or len(services) < p["min_services"]:
                    continue
                dur = max(e - s, 1.0)
                inds = [
                    indicator("admin_session_hosts", len(hosts), p["min_hosts"], len(hosts) >= p["min_hosts"], f"distinct internal hosts with a completed admin session within {win:.0f}s"),
                    indicator("completed_ratio", round(comp, 3), p["min_completed_ratio"], comp >= p["min_completed_ratio"], "share of admin connection attempts that completed (the hosts answered: not a blind scan)"),
                    indicator("multiple_admin_services", len(services), 2, len(services) >= 2, "more than one admin protocol used (e.g. SMB then RDP)"),
                    indicator("fan_out_rate_per_minute", round(len(hosts) / dur * 60, 2), 1.0, len(hosts) / dur * 60 >= 1.0, "new hosts reached per minute"),
                ]
                fnd = Finding(
                    self.id, f"Possible lateral movement from {src}", src, src, hosts[:50], s, max(f.last_seen for f in sel),
                    f"{src} completed {', '.join(f'{c} {k}' for k, c in services.most_common())} session(s) with {len(hosts)} different internal hosts in {dur:.0f}s. An indicator of lateral movement; administrators and management systems behave the same.",
                    {"indicators": inds, "metrics": {"hosts": len(hosts), "sample_hosts": hosts[:20], "sessions": len(sel), "services": dict(services), "completed_ratio": round(comp, 3), "duration_s": round(dur, 1)}},
                    [i for i in idxs if s <= ctx.flows[i].first_seen <= e][:30], magnitude(len(hosts), p["min_hosts"]), min(1.0, len(hosts) / 20), 1.0, 0.7,
                    temporal_consistency([f.first_seen for f in sel]),
                )
                fnd.rule_severity = self.severity
                out.append(fnd)
        return out
