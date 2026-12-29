"""NS-R016: lateral movement across administrative protocols, with the evidence path.

NS-R009 counts one host's admin sessions. This rule reconstructs the *path*: it builds a directed graph of
internal host-to-host sessions on administrative services (SMB 445/139, RDP 3389, WinRM 5985/5986, WMI 135,
and optionally SSH 22) and reports chains - A -> B -> C - where a host that was reached then reached further
hosts inside the same window. A chain is the difference between "a host talked to many servers" (an admin
workstation, a backup job) and "movement that started somewhere and continued".

Evidence is the path itself: every hop with its service, the flows that carried it, how many hops, how many
distinct hosts, and whether the first host was itself reached from inside the network. Fan-out from a single
origin with no predecessor is reported as a fan-out, not as a path, because that is what an admin host or a
vulnerability scanner looks like.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import clamp, magnitude, temporal_consistency
from .base import Finding, Rule, indicator

ADMIN_SERVICES = {445: "SMB", 139: "SMB", 3389: "RDP", 5985: "WinRM", 5986: "WinRM", 135: "WMI", 22: "SSH"}


class LateralPath(Rule):
    id = "NS-R016"
    name = "Lateral movement path"
    description = "Internal hosts are reached over administrative services and then reach further internal hosts inside one window: the rule reports the chain of hops, not just the count of sessions."
    category = "Lateral movement"
    severity = "high"
    default_params = {"window_seconds": 1800, "min_hops": 2, "min_hosts": 3, "include_ssh": False, "max_depth": 6}
    limitations = ("Only the services listed (SMB, RDP, WinRM, WMI, optionally SSH) are followed, and only when the session completed a handshake: a failed or "
                   "blocked attempt breaks the chain. Legitimate administration, patch deployment, backup and vulnerability scanning produce the same shape - the path "
                   "is a lead to investigate, not proof of compromise. Encrypted protocols reveal the connection, never the command that ran in it.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        services = dict(ADMIN_SERVICES)
        if not p["include_ssh"]:
            services.pop(22, None)
        edges: dict[tuple[str, str], list[int]] = defaultdict(list)
        for i, f in enumerate(ctx.flows):
            if (f.proto == "TCP" and f.dst_port in services and ip_scope(f.src_ip) == "internal" and ip_scope(f.dst_ip) == "internal"
                    and f.state in ("established", "closed") and f.packets_fwd > 2):
                edges[(f.src_ip, f.dst_ip)].append(i)
        if not edges:
            return []
        t0 = min(ctx.flows[i[0]].first_seen for i in edges.values())
        windows: dict[int, dict[tuple[str, str], list[int]]] = defaultdict(lambda: defaultdict(list))
        for pair, idxs in edges.items():
            for i in idxs:
                windows[int((ctx.flows[i].first_seen - t0) // p["window_seconds"])][pair].append(i)
        out: list[Finding] = []
        for w, pairs in windows.items():
            graph: dict[str, set[str]] = defaultdict(set)
            for (a, b) in pairs:
                graph[a].add(b)
            reached_by: dict[str, set[str]] = defaultdict(set)
            for a, targets in graph.items():
                for b in targets:
                    reached_by[b].add(a)
            origins = [h for h in graph if h not in reached_by]
            seen_paths: set[tuple[str, ...]] = set()
            for origin in sorted(origins):
                for path in self._walk(graph, origin, p["max_depth"]):
                    if len(path) - 1 < p["min_hops"] or len(set(path)) < p["min_hosts"]:
                        continue
                    key = tuple(path)
                    if key in seen_paths:
                        continue
                    seen_paths.add(key)
                    hops = [(path[i], path[i + 1]) for i in range(len(path) - 1)]
                    hop_detail: list[dict[str, Any]] = []
                    all_idx: list[int] = []
                    for a, b in hops:
                        idxs = pairs.get((a, b), [])
                        all_idx.extend(idxs)
                        hop_ports = [ctx.flows[i].dst_port for i in idxs]
                        ports = sorted({dp for dp in hop_ports if dp})
                        hop_detail.append({"from": a, "to": b, "services": [services.get(pt, str(pt)) for pt in ports], "ports": ports,
                                           "sessions": len(idxs), "first_seen": min(ctx.flows[i].first_seen for i in idxs) if idxs else None})
                    if not all_idx:
                        continue
                    start = min(ctx.flows[i].first_seen for i in all_idx)
                    end = max(ctx.flows[i].last_seen for i in all_idx)
                    fanout = len(graph.get(path[-1], ()))
                    inds = [
                        indicator("hops", len(hops), p["min_hops"], True, "consecutive internal admin sessions in the chain"),
                        indicator("distinct_hosts", len(set(path)), p["min_hosts"], True, "hosts involved in the path"),
                        indicator("origin_not_reached_from_inside", int(origin not in reached_by), 1, True, "the first host was not itself reached from inside, so the chain starts here"),
                        indicator("continued_after_arrival", fanout, 1, fanout >= 1, f"the last host reached {fanout} further host(s) itself"),
                    ]
                    fnd = Finding(
                        self.id, f"Lateral movement path: {' -> '.join(path)}", origin, origin, sorted({h for hop in hops for h in hop})[:20], start, end,
                        f"{' -> '.join(path)}: {len(hops)} administrative hops across {len(set(path))} internal hosts inside one {p['window_seconds']}s window "
                        f"({', '.join(sorted({s for h in hop_detail for s in h['services']}))}). Each hop completed a session; the chain shows movement continuing from a reached host.",
                        {"indicators": inds, "metrics": {"path": path, "hops": hop_detail, "hosts": len(set(path)), "window_seconds": p["window_seconds"],
                                                         "origin_reached_from_inside": origin in reached_by}},
                        all_idx[:30], magnitude(len(hops), p["min_hops"]), clamp(len(set(path)) / 6), 1.0, 0.7,
                        temporal_consistency([ctx.flows[i].first_seen for i in all_idx]),
                    )
                    fnd.rule_severity = self.severity
                    out.append(fnd)
            # a star with no path is still worth naming: one host reaching many, never itself reached
            for origin in sorted(origins):
                targets = graph.get(origin, set())
                if len(targets) < p["min_hosts"] or len(targets) < p["min_hops"]:
                    continue
                if any(origin in path for path in seen_paths):
                    continue  # already described as the start of a chain
                idxs = [i for t in targets for i in pairs.get((origin, t), [])]
                if not idxs:
                    continue
                fanout_ports = [ctx.flows[i].dst_port for i in idxs]
                services_used = sorted({services.get(dp, "") for dp in fanout_ports if dp} - {""})
                start = min(ctx.flows[i].first_seen for i in idxs)
                end = max(ctx.flows[i].last_seen for i in idxs)
                inds = [
                    indicator("admin_hosts_reached", len(targets), p["min_hosts"], True, "internal hosts reached over administrative services in this window"),
                    indicator("origin_not_reached_from_inside", int(origin not in reached_by), 1, True, "nothing reached this host first, so it is the origin of the activity"),
                    indicator("services", len(services_used), 1, len(services_used) >= 1, f"services used: {', '.join(services_used)}"),
                ]
                fnd = Finding(
                    self.id, f"Administrative fan-out from {origin} to {len(targets)} hosts", origin, origin, sorted(targets)[:20], start, end,
                    f"{origin} opened completed administrative sessions to {len(targets)} internal hosts inside one {p['window_seconds']}s window "
                    f"({', '.join(services_used)}), and was not itself reached from inside the capture. A fan-out is what an admin workstation, a patch server or a "
                    "scanner looks like; a chain of hops would be reported as a path.",
                    {"indicators": inds, "metrics": {"path": [origin], "fanout_hosts": sorted(targets), "services": services_used, "window_seconds": p["window_seconds"],
                                                     "origin_reached_from_inside": origin in reached_by, "shape": "fan_out"}},
                    idxs[:30], magnitude(len(targets), p["min_hosts"]), clamp(len(targets) / 10), 1.0, 0.6,
                    temporal_consistency([ctx.flows[i].first_seen for i in idxs]),
                )
                fnd.rule_severity = "medium"
                out.append(fnd)
        return out

    def _walk(self, graph: dict[str, set[str]], start: str, max_depth: int) -> list[list[str]]:
        """Depth-first enumeration of simple paths from ``start``, bounded by depth and count."""
        paths: list[list[str]] = []
        stack: list[list[str]] = [[start]]
        while stack and len(paths) < 50:
            path = stack.pop()
            if len(path) > 1:
                paths.append(path)
            if len(path) >= max_depth:
                continue
            for nxt in sorted(graph.get(path[-1], ())):
                if nxt in path:
                    continue
                stack.append(path + [nxt])
        return paths
