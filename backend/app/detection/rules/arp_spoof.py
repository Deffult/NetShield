"""NS-R005 ARP spoofing indicators (conflicting IP->MAC bindings)."""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter, defaultdict
from typing import Any

from ..context import AnalysisContext
from ..scoring import magnitude, temporal_consistency
from .base import Finding, Rule, indicator

VRRP_PREFIXES = ("00:00:5e:00:01", "00:00:5e:00:02")  # VRRP virtual MACs move legitimately


class ArpSpoof(Rule):
    id = "NS-R005"
    needs = ("arp",)  # ARP ownership comes from ARP events; a log-only source has none

    name = "ARP spoofing indicators"
    description = "An IP address is announced with a MAC address other than the one that evidence shows really owns it, optionally repeated, unsolicited, or aimed at several hosts."
    category = "Man-in-the-middle indicators"
    severity = "high"
    default_params = {"min_events": 3, "unsolicited_window_seconds": 10.0, "min_victims": 2, "ignore_vrrp": True, "min_traffic_packets": 5}
    limitations = ("The legitimate MAC of an IP is decided from evidence, in this order: the MAC that answers genuine requests (solicited replies; an attacker's poisoning replies are unsolicited), then the MAC that sources IP traffic as that address, and only then the first MAC seen. "
                   "With no genuine request/reply or traffic for the address in the capture (e.g. the real owner never speaks), the first-seen fallback can be inverted if the attacker started first; the finding then says so and names both MACs. "
                   "Legitimate causes - NIC replacement, DHCP churn, failover/VRRP, proxy ARP, virtualisation live migration - produce the same conflict, so a single conflict is low confidence. Layer-2 only: the attacker's IP is resolved from other traffic when available.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        requests: dict[tuple[str, str], list[float]] = defaultdict(list)  # (requester, wanted) -> request times
        for e in ctx.arp:
            if e.op == 1 and e.sender_ip != "0.0.0.0":
                requests[(e.sender_ip, e.target_ip)].append(e.ts)

        def is_solicited(e: Any) -> bool:
            if e.op != 2:
                return False
            lst = requests.get((e.target_ip, e.sender_ip), [])
            j = bisect_left(lst, e.ts - p["unsolicited_window_seconds"])
            return j < len(lst) and lst[j] <= e.ts

        usable = [e for e in ctx.arp if e.sender_ip != "0.0.0.0" and e.sender_mac != "00:00:00:00:00:00" and not (p["ignore_vrrp"] and e.sender_mac.startswith(VRRP_PREFIXES))]
        first_seen: dict[str, str] = {}
        answered: dict[str, Counter[str]] = defaultdict(Counter)  # ip -> mac -> solicited replies
        for e in usable:
            first_seen.setdefault(e.sender_ip, e.sender_mac)
            if is_solicited(e):
                answered[e.sender_ip][e.sender_mac] += 1

        def owner_of(ip: str) -> tuple[str, str]:
            top = answered[ip].most_common(2)
            if top and (len(top) == 1 or top[0][1] > top[1][1]):
                return top[0][0], "answers to genuine ARP requests"
            dev = ctx.devices.get(ip)
            if dev and dev.macs:
                mac, n = dev.macs.most_common(1)[0]
                if n >= p["min_traffic_packets"]:
                    return mac, "IP traffic sourced by that MAC"
            return first_seen[ip], "first MAC seen (no solicited replies or traffic to decide)"

        owner: dict[str, tuple[str, str]] = {ip: owner_of(ip) for ip in first_seen}
        conflicts: dict[tuple[str, str], list[tuple[Any, bool]]] = defaultdict(list)
        history: dict[str, list[str]] = defaultdict(list)
        for e in usable:
            ip, mac = e.sender_ip, e.sender_mac
            if not history[ip] or history[ip][-1] != mac:
                history[ip].append(mac)
            if mac == owner[ip][0]:
                continue
            conflicts[(ip, mac)].append((e, e.op == 2 and not is_solicited(e)))
        out: list[Finding] = []
        for (ip, new_mac), evs in conflicts.items():
            events = [e for e, _ in evs]
            unsol = sum(1 for _, u in evs if u)
            victims = sorted({e.target_ip for e in events if e.target_ip != ip})
            flaps = max(0, len(history[ip]) - 2)
            src_ip = ctx.ip_for_mac(new_mac)
            entity = src_ip or f"mac:{new_mac}"
            n = len(events)
            real_mac, basis = owner[ip]
            dev = ctx.devices.get(ip)
            corroborated = answered[ip][new_mac] > 0 or bool(dev and dev.macs.get(new_mac, 0) > 0)
            inds = [
                indicator("conflicting_ip_mac_mapping", n, 1, True, f"{ip} announced with {new_mac}, but evidence says it belongs to {real_mac} ({basis})"),
                indicator("claim_not_corroborated", int(not corroborated), 1, not corroborated, "the claiming MAC never answered a genuine request for this IP and never sent IP traffic as it"),
                indicator("repeated_announcements", n, p["min_events"], n >= p["min_events"], "conflicting announcements repeated"),
                indicator("unsolicited_replies", unsol, p["min_events"], unsol >= p["min_events"], "ARP replies with no matching request in the preceding window"),
                indicator("multiple_victims", len(victims), p["min_victims"], len(victims) >= p["min_victims"], "distinct hosts the announcements were directed at"),
                indicator("mapping_flapping", flaps, 1, flaps >= 1, "binding alternated between MAC addresses"),
            ]
            ts = [e.ts for e in events]
            weak = basis.startswith("first MAC")
            note = " Ownership could only be decided from the first MAC seen, so the roles could be inverted if the attacker was already active at the start; compare both MACs." if weak else ""
            fnd = Finding(
                self.id, f"ARP spoofing indicators: {ip} claimed by {new_mac}", entity, src_ip, victims[:20], min(ts), max(ts),
                f"{ip} belongs to {real_mac} ({basis}) but was announced at {new_mac} {n} time(s) ({unsol} unsolicited), directed at {len(victims)} host(s). Conflicting mappings are an indicator of ARP spoofing, not confirmation; legitimate failover or NIC changes look similar.{note}",
                {"indicators": inds, "metrics": {"claimed_ip": ip, "established_mac": real_mac, "ownership_basis": basis, "conflicting_mac": new_mac, "events": n, "unsolicited": unsol, "victims": victims[:20], "resolved_attacker_ip": src_ip, "first_event_ts": min(ts), "mac_history": history[ip][:10]}},
                [], magnitude(n, p["min_events"]), min(1.0, len(victims) / 5), 1.0, (1.0 if src_ip else 0.7) * (0.8 if weak else 1.0), temporal_consistency(ts),
            )
            fnd.rule_severity = self.severity
            out.append(fnd)
        return out
