"""NS-R024: UDP reflection and amplification, read from flow asymmetry in two directions.

A reflection attack needs three parties: a spoofing attacker, a service that answers small requests with large replies,
and a victim that receives the replies. From one vantage point inside a network you can see two of the three shapes, and
the rule reports them separately because they mean different things:

* **reflector abused** - a host inside is the amplifier. It sends many large replies on a service port (NTP 123, DNS 53,
  memcached 11211, SSDP 1900, CLDAP 389, SNMP 161, chargen 19, RIP 520) to many distinct destinations, and the bytes it
  sends far exceed the bytes it receives. That is your host attacking somebody else, and it is the shape an operator can
  act on immediately.
* **victim targeted** - a host inside is the victim. It receives many large replies on an ephemeral port from many
  distinct external sources whose source port is a service port, and what it sent in return was tiny. That is your host
  being flooded.

Only flow metadata is used: packet and byte counts per flow, ports, endpoints and timestamps. What the rule therefore
cannot see, and says on every finding: whether a reply was really amplified (one large legitimate DNS answer looks like a
huge amplification from a single peer, which is why distinct peers are required), whether the requests were spoofed (the
flow model cannot tell a spoofed source from a real one), and the contents of any packet.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import clamp, magnitude
from .base import Finding, Rule, indicator

# services that answer a small request with a large reply, and are therefore worth abusing
AMPLIFIERS = {123: "NTP", 53: "DNS", 11211: "memcached", 1900: "SSDP", 389: "CLDAP", 161: "SNMP", 19: "chargen", 520: "RIP"}


class Amplification(Rule):
    id = "NS-R024"
    name = "UDP reflection and amplification"
    description = ("A host sending many large replies on an amplification-prone UDP service port to many peers, or a host "
                   "receiving many such replies on an ephemeral port: a reflector being abused, or a victim being flooded.")
    category = "Denial of service indicators"
    severity = "high"
    default_params = {
        "service_ports": sorted(AMPLIFIERS),
        "min_replies": 20,            # flows, not packets: many separate peers, not one long conversation
        "min_distinct_peers": 15,     # a single peer with a big answer is not an attack
        "min_amplification": 3.0,     # reply bytes per request byte
        "min_total_bytes": 100_000,   # a burst worth calling an incident
        "window_seconds": 300.0,      # all of it inside one burst window
        "allow_reflectors": [],       # a known resolver or NTP pool, by address
    }
    limitations = ("Flow metadata only: it cannot tell a spoofed request from a real one, and it does not read payloads. "
                   "One large legitimate answer from a single server is not reported because distinct peers are required, "
                   "but a busy public resolver or NTP pool answering many clients looks the same as an abused reflector - "
                   "list it in allow_reflectors. TCP-based reflection and DNS-over-TCP are not covered.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        ports = {int(x) for x in p["service_ports"]}
        allowed = set(p.get("allow_reflectors") or [])
        min_replies, min_peers = int(p["min_replies"]), int(p["min_distinct_peers"])
        min_amp, min_total = float(p["min_amplification"]), float(p["min_total_bytes"])
        window = float(p["window_seconds"])

        out: list[Finding] = []
        out.extend(self._reflector_abused(ctx, ports, allowed, min_replies, min_peers, min_amp, min_total, window))
        out.extend(self._victim_targeted(ctx, ports, min_replies, min_peers, min_amp, min_total, window))
        return out

    # -- your host is the amplifier ---------------------------------------------------------------------------------
    def _reflector_abused(self, ctx: AnalysisContext, ports: set[int], allowed: set[str], min_replies: int,
                          min_peers: int, min_amp: float, min_total: float, window: float) -> list[Finding]:
        groups: dict[tuple[str, int], list[Any]] = defaultdict(list)
        for f in ctx.flows:
            if f.proto == "UDP" and f.src_port in ports and f.src_ip not in allowed:
                groups[(f.src_ip, int(f.src_port or 0))].append(f)
        out: list[Finding] = []
        for (src, port), flows in groups.items():
            flows.sort(key=lambda f: f.first_seen)
            span = flows[-1].last_seen - flows[0].first_seen
            if span > window or len(flows) < min_replies:
                continue
            peers = {f.dst_ip for f in flows}
            sent = sum(f.bytes_fwd for f in flows)
            received = sum(f.bytes_rev for f in flows)
            amp = sent / max(received, 1)
            if len(peers) < min_peers or sent < min_total or amp < min_amp:
                continue
            out.append(self._finding(
                direction="reflector_abused", entity=src, src=src, peer_label="destinations", peers=sorted(peers),
                port=port, flows=len(flows), sent=sent, received=received, amp=amp, span=span, params=(min_replies, min_peers, min_amp, min_total),
                title=f"{AMPLIFIERS.get(port, 'UDP')} reflector abuse: {src}:{port} answering {len(peers)} peers",
                summary=(f"{src} sent {len(flows)} replies on UDP port {port} ({AMPLIFIERS.get(port, 'unknown service')}) to "
                         f"{len(peers)} distinct destinations inside {span:.0f} s, {sent:,} bytes out against {received:,} in "
                         f"({amp:.1f}x). That is the amplifier half of a reflection attack: this host is being used to flood "
                         f"someone else."),
                entity_is_internal=ip_scope(src) == "internal"))
        return out

    # -- your host is the victim ------------------------------------------------------------------------------------
    def _victim_targeted(self, ctx: AnalysisContext, ports: set[int], min_replies: int, min_peers: int,
                         min_amp: float, min_total: float, window: float) -> list[Finding]:
        groups: dict[tuple[str, int], list[Any]] = defaultdict(list)
        for f in ctx.flows:
            # a reply arrives on the victim's ephemeral port; the source port is the service
            if f.proto == "UDP" and f.src_port in ports and f.dst_port not in ports:
                groups[(f.dst_ip, int(f.src_port or 0))].append(f)
        out: list[Finding] = []
        for (victim, port), flows in groups.items():
            if ip_scope(victim) != "internal":
                continue
            flows.sort(key=lambda f: f.first_seen)
            span = flows[-1].last_seen - flows[0].first_seen
            if span > window or len(flows) < min_replies:
                continue
            sources = {f.src_ip for f in flows}
            received = sum(f.bytes_rev for f in flows)
            sent = sum(f.bytes_fwd for f in flows)
            amp = received / max(sent, 1)
            if len(sources) < min_peers or received < min_total or amp < min_amp:
                continue
            out.append(self._finding(
                direction="victim_targeted", entity=victim, src=victim, peer_label="sources", peers=sorted(sources),
                port=port, flows=len(flows), sent=sent, received=received, amp=amp, span=span, params=(min_replies, min_peers, min_amp, min_total),
                title=f"Amplification flood against {victim} via {AMPLIFIERS.get(port, 'UDP')}",
                summary=(f"{victim} received {len(flows)} replies on UDP port {port} ({AMPLIFIERS.get(port, 'unknown service')}) "
                         f"from {len(sources)} distinct external sources inside {span:.0f} s, {received:,} bytes in against "
                         f"{sent:,} out ({amp:.1f}x). That is the victim half of a reflection attack."),
                entity_is_internal=True))
        return out

    def _finding(self, *, direction: str, entity: str, src: str, peer_label: str, peers: list[str], port: int, flows: int,
                 sent: int, received: int, amp: float, span: float, params: tuple[int, int, float, float], title: str,
                 summary: str, entity_is_internal: bool) -> Finding:
        min_replies, min_peers, min_amp, min_total = params
        bigger = max(sent, received)
        return Finding(
            rule_id=self.id,
            title=title,
            entity=entity,
            src_ip=src,
            dst_ips=peers[:20],
            first_seen=0.0,
            last_seen=span,
            summary=summary,
            evidence={
                "direction": direction,
                "indicators": [
                    indicator("Replies", flows, f">= {min_replies}", flows >= min_replies,
                              "Separate flows: many peers, not one long conversation."),
                    indicator(f"Distinct {peer_label}", len(peers), f">= {min_peers}", len(peers) >= min_peers,
                              "A single peer with a large answer is a legitimate service, not an attack."),
                    indicator("Amplification (bytes out / in)", round(amp, 2), f">= {min_amp}", amp >= min_amp,
                              "Small requests answered with large replies."),
                    indicator("Total bytes", bigger, f">= {min_total}", bigger >= min_total,
                              "A burst worth calling an incident."),
                ],
                "service_port": port,
                "service": AMPLIFIERS.get(port, "unknown"),
                "flows": flows,
                "bytes": {"request_direction": min(sent, received), "reply_direction": bigger},
                "peers": peers[:50],
                "peer_count": len(peers),
                "span_seconds": round(span, 1),
                "internal_host": entity_is_internal,
                "not_checked": [
                    "whether the requests were spoofed: the flow model cannot tell a forged source from a real one",
                    "packet contents: only sizes and directions are read",
                    "one large legitimate reply from a single server, which is why distinct peers are required",
                    "TCP-based reflection",
                ],
            },
            magnitude=magnitude(bigger, min_total),
            breadth=clamp(len(peers) / 100.0),
            quality=clamp(amp / 50.0),
            temporal=clamp(span / 300.0),
        )
