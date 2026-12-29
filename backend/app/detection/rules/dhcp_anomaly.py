"""NS-R025 rogue DHCP server, and NS-R026 DHCP starvation and rapid lease change.

Both rules read parsed DHCP messages (UDP 67/68): the fixed header and four options - message type (53), server
identifier (54), requested IP (50) and lease time (51). Nothing else in the packet is kept.

NS-R025 looks for the one signal that needs no configuration: a single transaction identifier answered by two different
servers. Two servers answering one DHCP transaction is a race, and the loser is either a misconfigured second server or
somebody who put one there on purpose. When an operator knows their servers, ``allow_servers`` turns the rule into the
simpler check - an offer from any server not on the list.

NS-R026 looks for the two shapes of a DHCP denial of service: one source asking for a very large number of leases under
many different client MACs (starvation, which exhausts the pool so real clients cannot get an address), one client
claiming many different addresses in a short window (rapid lease change), and a burst of DHCPNAKs to one client (a
server or a spoofer tearing a working lease down).

Both rules are indicator rules and say so. A rogue server is dangerous because of what it hands out - its own gateway,
its own DNS server - and this rule cannot see options 3 and 6, so it reports the server, not the damage. A spoofed MAC
is indistinguishable from a real one in the message; the frame's source MAC is reported when the capture has one, and it
is spoofable too. DHCPv6 (UDP 546/547) is not parsed at all.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from ..context import AnalysisContext, DhcpEvent
from ..scoring import clamp, magnitude
from .base import Finding, Rule, indicator

OFFER = 2
REQUEST = 3
ACK = 5
NAK = 6

NOT_CHECKED_COMMON = [
    "DHCP options beyond 50/51/53/54 are not parsed, so what a server handed out (gateway option 3, DNS option 6, "
    "WPAD option 252) is unknown: the finding is about the server, not about what it configured.",
    "DHCPv6 (UDP 546/547) is not parsed at all, so an IPv6-only network produces no DHCP events.",
    "A message is what the sender claims: a spoofed chaddr and a spoofed server identifier look exactly like real ones.",
]


def _servers(events: list[DhcpEvent]) -> list[DhcpEvent]:
    """Messages a DHCP server sends: OFFER and ACK, which carry the server identifier."""
    return [e for e in events if e.op == 2 and e.msg_type in (OFFER, ACK) and e.server_id]


class RogueDhcp(Rule):
    id = "NS-R025"
    name = "Rogue DHCP server"
    description = ("Two different servers answering the same DHCP transaction, or a server answering that is not on the "
                   "operator's list of known servers: somebody is racing the real DHCP server for clients.")
    category = "DHCP anomaly"
    severity = "high"
    needs = ("dhcp",)
    default_params = {
        "allow_servers": [],  # server identifiers (IPs) the operator knows about; empty means "decide by conflict only"
        "min_conflict_xids": 1,
    }
    limitations = ("Needs parsed DHCP (a packet capture): a flow-only import has no DHCP messages. Cannot see which "
                   "options a server handed out, so it reports the server rather than the misconfiguration. A capture "
                   "that misses one side of the race sees one server and no conflict. With no allow_servers the rule "
                   "only fires on a conflict, so a lone rogue server that wins every transaction is invisible.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        allow = {str(a) for a in (p["allow_servers"] or [])}
        offers = _servers(ctx.dhcp)
        if not offers:
            return []

        by_xid: dict[int, list[DhcpEvent]] = defaultdict(list)
        for e in offers:
            by_xid[e.xid].append(e)

        # server -> the evidence against it
        offenders: dict[str, dict[str, Any]] = {}

        def note(server: str, e: DhcpEvent, why: str) -> None:
            o = offenders.setdefault(server, {"events": [], "xids": set(), "why": set(), "first": e.ts})
            o["events"].append(e)
            o["xids"].add(e.xid)
            o["why"].add(why)
            o["first"] = min(o["first"], e.ts)

        if allow:
            for e in offers:
                if e.server_id not in allow:
                    note(str(e.server_id), e, "not on the known-servers list")
        else:
            for xid, evs in by_xid.items():
                ids = {e.server_id for e in evs}
                if len(ids) < 2:
                    continue
                evs = sorted(evs, key=lambda e: e.ts)
                winner = evs[0].server_id
                for e in evs[1:]:
                    if e.server_id != winner:
                        note(str(e.server_id), e, "answered a transaction another server answered first")

        if not offenders:
            return []

        findings: list[Finding] = []
        for server, o in sorted(offenders.items()):
            server_events: list[DhcpEvent] = sorted(o["events"], key=lambda e: e.ts)
            n_xid = len(o["xids"])
            if n_xid < int(p["min_conflict_xids"]):
                continue
            clients = {e.chaddr for e in server_events}
            competing: set[str] = set()
            for xid in o["xids"]:
                competing.update(str(e.server_id) for e in by_xid.get(xid, []) if e.server_id != server)
            summary = (
                f"DHCP server {server} answered {n_xid} transaction(s) it should not have: "
                + ("it is not on the known-servers list" if allow else f"another server ({', '.join(sorted(competing))}) answered the same transactions first")
                + f". It offered addresses to {len(clients)} client(s)."
            )
            findings.append(
                Finding(
                    rule_id=self.id,
                    title=f"Rogue DHCP server {server}",
                    entity=f"dhcp-server:{server}",
                    src_ip=server,
                    dst_ips=sorted({e.dst for e in server_events})[:20],
                    first_seen=server_events[0].ts,
                    last_seen=server_events[-1].ts,
                    summary=summary,
                    evidence={
                        "server_id": server,
                        "mode": "known-servers list" if allow else "transaction conflict",
                        "known_servers": sorted(allow),
                        "competing_servers": sorted(competing),
                        "transactions": n_xid,
                        "sample_xids": sorted(o["xids"])[:10],
                        "clients_offered": len(clients),
                        "sample_clients": sorted(clients)[:10],
                        "reasons": sorted(o["why"]),
                        "indicators": [
                            indicator("Transactions answered", n_xid, f">= {int(p['min_conflict_xids'])}",
                                      n_xid >= int(p["min_conflict_xids"]),
                                      "Separate DHCP transactions this server answered"),
                            indicator("Competing servers", len(competing), ">= 1", bool(competing) or bool(allow),
                                      "Other servers that answered the same transactions (empty in list mode)"),
                        ],
                        "not_checked": list(NOT_CHECKED_COMMON),
                        "audit": "which servers are known is set by allow_servers in the rule parameters; changing it is "
                                 "an audited rule-parameter change (the parameters endpoint records who changed what).",
                    },
                    magnitude=magnitude(n_xid, int(p["min_conflict_xids"])),
                    breadth=clamp(len(clients) / 20.0),
                    exposure=0.9,
                    quality=0.7,
                    temporal=0.5,
                )
            )
        return findings


class DhcpStarvation(Rule):
    id = "NS-R026"
    name = "DHCP starvation and rapid lease change"
    description = ("One source asking for addresses under many different client MACs, one client claiming many different "
                   "addresses in a short window, or a burst of DHCPNAKs to one client: the pool being exhausted, or a "
                   "working lease being torn down.")
    category = "DHCP anomaly"
    severity = "medium"
    needs = ("dhcp",)
    default_params = {
        "window_seconds": 120.0,
        "min_distinct_macs": 20,
        "min_leases_per_client": 10,
        "nak_window_seconds": 60.0,
        "min_naks": 15,
    }
    limitations = ("Needs parsed DHCP (a packet capture). A busy provisioning server, a PXE boot farm or a VM host "
                   "creating many guests asks for many addresses under many MACs and looks exactly like starvation; the "
                   "source address and the frame MAC are the only things that tell them apart, and both can be spoofed. "
                   "Rogue DHCPv6 and DHCP relay traffic are not evaluated.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        W = float(p["window_seconds"])
        nw = float(p["nak_window_seconds"])
        requests = [e for e in ctx.dhcp if e.op == 1]
        naks = [e for e in ctx.dhcp if e.msg_type == NAK]
        if not requests and not naks:
            return []

        findings: list[Finding] = []
        if requests:
            findings.extend(self._starvation(requests, p, W))
            findings.extend(self._rapid_lease(requests, p, W))
        if naks:
            findings.extend(self._nak_burst(naks, p, nw))
        return findings

    # -- one source, many client MACs -------------------------------------------------------------
    def _starvation(self, requests: list[DhcpEvent], p: dict[str, Any], W: float) -> list[Finding]:
        by_src: dict[tuple[str, int], list[DhcpEvent]] = defaultdict(list)
        for e in requests:
            by_src[(e.src, int(e.ts // W))].append(e)
        out: list[Finding] = []
        for (src, _w), evs in by_src.items():
            macs = {e.chaddr for e in evs}
            if len(macs) < int(p["min_distinct_macs"]):
                continue
            eth = Counter(e.eth_src for e in evs if e.eth_src)
            entity = f"mac:{eth.most_common(1)[0][0]}" if eth else (f"dhcp-src:{src}")
            span = max(e.ts for e in evs) - min(e.ts for e in evs)
            out.append(
                Finding(
                    rule_id=self.id,
                    title=f"DHCP starvation attempt from {src}",
                    entity=entity,
                    src_ip=None if src in ("0.0.0.0", "::") else src,
                    dst_ips=sorted({e.dst for e in evs})[:10],
                    first_seen=min(e.ts for e in evs),
                    last_seen=max(e.ts for e in evs),
                    summary=(
                        f"{len(evs)} DHCP requests claiming {len(macs)} different client MACs from {src} in "
                        f"{span:.0f}s: the pool is being taken so real clients cannot get an address."
                    ),
                    evidence={
                        "shape": "starvation",
                        "source": src,
                        "requests": len(evs),
                        "distinct_client_macs": len(macs),
                        "frame_source_macs": dict(eth.most_common(5)),
                        "window_seconds": W,
                        "indicators": [
                            indicator("Distinct client MACs from one source", len(macs), f">= {int(p['min_distinct_macs'])}",
                                      len(macs) >= int(p["min_distinct_macs"]),
                                      "One host asking for addresses as many different clients"),
                            indicator("Requests", len(evs), f">= {int(p['min_distinct_macs'])}",
                                      len(evs) >= int(p["min_distinct_macs"]), "DHCPREQUEST/DISCOVER messages in the window"),
                        ],
                        "not_checked": NOT_CHECKED_COMMON + [
                            "Whether the pool was actually exhausted: the lease table of the real server is not visible here.",
                            "A provisioning server, a PXE farm or a hypervisor creating guests asks for many addresses "
                            "under many MACs; if the source above is one of those, this is its normal behaviour.",
                        ],
                        "audit": "thresholds are rule parameters (min_distinct_macs, window_seconds); changing them is an "
                                 "audited rule-parameter change.",
                    },
                    magnitude=magnitude(len(macs), int(p["min_distinct_macs"])),
                    breadth=clamp(len(eth) / 5.0) if eth else 0.3,
                    exposure=0.6,
                    quality=0.6,
                    temporal=0.5,
                )
            )
        return out

    # -- one client, many addresses ----------------------------------------------------------------
    def _rapid_lease(self, requests: list[DhcpEvent], p: dict[str, Any], W: float) -> list[Finding]:
        by_client: dict[tuple[str, int], list[DhcpEvent]] = defaultdict(list)
        for e in requests:
            key = e.chaddr or e.src
            by_client[(key, int(e.ts // W))].append(e)
        out: list[Finding] = []
        for (client, _w), evs in by_client.items():
            ips = {(e.requested_ip or e.yiaddr) for e in evs}
            ips.discard("0.0.0.0")
            if len(ips) < int(p["min_leases_per_client"]):
                continue
            span = max(e.ts for e in evs) - min(e.ts for e in evs)
            out.append(
                Finding(
                    rule_id=self.id,
                    title=f"Rapid DHCP lease change by {client}",
                    entity=f"mac:{client}",
                    src_ip=None if evs[0].src in ("0.0.0.0", "::") else evs[0].src,
                    dst_ips=sorted({e.dst for e in evs})[:10],
                    first_seen=min(e.ts for e in evs),
                    last_seen=max(e.ts for e in evs),
                    summary=(
                        f"One client MAC ({client}) asked for {len(ips)} different addresses in {span:.0f}s: either a "
                        f"misconfigured client or a host cycling the pool on purpose."
                    ),
                    evidence={
                        "shape": "rapid_lease_change",
                        "client_mac": client,
                        "addresses_requested": sorted(ips)[:20],
                        "distinct_addresses": len(ips),
                        "window_seconds": W,
                        "indicators": [
                            indicator("Distinct addresses for one client", len(ips), f">= {int(p['min_leases_per_client'])}",
                                      len(ips) >= int(p["min_leases_per_client"]),
                                      "A client that keeps asking for a new address instead of renewing one"),
                        ],
                        "not_checked": NOT_CHECKED_COMMON + [
                            "Whether the addresses were granted: only what the client asked for is visible here.",
                            "A test bench, a PXE client or a laptop switching networks can legitimately ask for several "
                            "addresses in a short time.",
                        ],
                        "audit": "thresholds are rule parameters (min_leases_per_client, window_seconds); changing them "
                                 "is an audited rule-parameter change.",
                    },
                    magnitude=magnitude(len(ips), int(p["min_leases_per_client"])),
                    breadth=0.3,
                    exposure=0.5,
                    quality=0.6,
                    temporal=0.5,
                )
            )
        return out

    # -- NAK burst ---------------------------------------------------------------------------------
    def _nak_burst(self, naks: list[DhcpEvent], p: dict[str, Any], nw: float) -> list[Finding]:
        by_target: dict[tuple[str, int], list[DhcpEvent]] = defaultdict(list)
        for e in naks:
            by_target[(e.dst, int(e.ts // nw))].append(e)
        out: list[Finding] = []
        for (target, _w), evs in by_target.items():
            if len(evs) < int(p["min_naks"]):
                continue
            servers = sorted({str(e.server_id) for e in evs if e.server_id})
            span = max(e.ts for e in evs) - min(e.ts for e in evs)
            out.append(
                Finding(
                    rule_id=self.id,
                    title=f"DHCPNAK burst to {target}",
                    entity=f"dhcp-client:{target}",
                    src_ip=None if target in ("0.0.0.0", "255.255.255.255") else target,
                    dst_ips=sorted({e.src for e in evs})[:10],
                    first_seen=min(e.ts for e in evs),
                    last_seen=max(e.ts for e in evs),
                    summary=(
                        f"{len(evs)} DHCPNAKs to {target} in {span:.0f}s from {', '.join(servers) or 'unknown servers'}: "
                        f"a working lease is being torn down repeatedly."
                    ),
                    evidence={
                        "shape": "nak_burst",
                        "target": target,
                        "naks": len(evs),
                        "servers": servers,
                        "window_seconds": nw,
                        "indicators": [
                            indicator("DHCPNAKs to one client", len(evs), f">= {int(p['min_naks'])}",
                                      len(evs) >= int(p["min_naks"]), "Refusals in the window"),
                        ],
                        "not_checked": NOT_CHECKED_COMMON + [
                            "Why the server refused: a client on the wrong subnet or a stale lease produces NAKs too.",
                        ],
                        "audit": "thresholds are rule parameters (min_naks, nak_window_seconds); changing them is an "
                                 "audited rule-parameter change.",
                    },
                    magnitude=magnitude(len(evs), int(p["min_naks"])),
                    breadth=0.2,
                    exposure=0.5,
                    quality=0.6,
                    temporal=0.5,
                )
            )
        return out
