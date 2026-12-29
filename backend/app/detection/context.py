"""AnalysisContext: compact, bounded feature store filled while packets stream through the pipeline."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from ..processing.flow_extractor import Flow
from ..processing.normalizer import Packet, ip_scope

MAX_DNS_EVENTS = 500_000
MAX_ARP_EVENTS = 200_000
MAX_TLS_EVENTS = 300_000
MAX_ICMP_EVENTS = 200_000
MAX_DHCP_EVENTS = 200_000


@dataclass(slots=True)
class DnsEvent:
    ts: float
    src: str
    dst: str
    qname: str
    qtype: int
    qr: bool
    rcode: int


@dataclass(slots=True)
class TlsHello:
    ts: float
    src: str
    dst: str
    dport: int
    ja3: str
    sni: str
    version: int


@dataclass(slots=True)
class ArpEvent:
    ts: float
    op: int
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str
    eth_src: str | None
    eth_dst: str | None


@dataclass(slots=True)
class IcmpEvent:
    """One ICMP/ICMPv6 packet, as much as the capture can tell us without keeping the payload.

    ``payload_len`` is DERIVED from the frame length: Ethernet (14) plus IPv4 (20) or IPv6 (40) plus ICMP (8) are
    subtracted. A capture with VLAN tags, options or a different link type shifts it by a few bytes, so it is a size
    estimate for spotting a channel that carries far more than a ping - not a measurement of the payload itself.
    """

    ts: float
    src: str
    dst: str
    icmp_type: int
    payload_len: int


@dataclass(slots=True)
class DhcpEvent:
    """One DHCP message, as much as the capture can tell us without keeping the payload.

    ``chaddr`` is the client hardware address the message claims, not a verified identity: a spoofed request can carry
    any MAC, which is exactly what a starvation attempt does. ``server_id`` is DHCP option 54, present on OFFER and ACK
    from a server and often on a REQUEST from a client saying which offer it accepted.
    """

    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    op: int  # 1 BOOTREQUEST, 2 BOOTREPLY
    xid: int
    msg_type: int
    msg_type_name: str
    server_id: str | None
    chaddr: str
    requested_ip: str | None
    yiaddr: str
    eth_src: str | None = None  # the frame's source MAC when the capture carried one; harder to spoof than chaddr


@dataclass
class DeviceInfo:
    ip: str
    first_seen: float
    last_seen: float
    macs: Counter = field(default_factory=Counter)
    packets_out: int = 0
    packets_in: int = 0
    bytes_out: int = 0
    bytes_in: int = 0


# What a source can carry. A packet capture carries all of it; a log-only source (Suricata EVE flows, Zeek conn.log)
# carries flows and nothing else. A rule declares what it reads in ``Rule.needs`` and is not evaluated - with the reason
# recorded - when the source does not carry it, rather than evaluating on empty data and emitting a finding that looks
# complete. This is the same idea as the dry run's ``context_limit``.
CAPABILITIES: tuple[str, ...] = ("flows", "packets", "payload", "dns", "tls_hello", "arp", "dhcp")


class AnalysisContext:
    # Project history the analysis service fills in before detection runs: the device profiles and the TLS inventory.
    # Declared here so the attribute belongs to the class; a context built without them is handled by the rules that read
    # them, which fall back to an empty history.
    profiles: dict[str, dict[str, Any]]
    tls_history: dict[tuple[str, str], dict[str, Any]]

    def __init__(self, window_seconds: int = 10, bucket_seconds: int = 5, max_retained_flows: int = 200_000):
        self.window = window_seconds
        self.bucket = bucket_seconds
        self.flows: list[Flow] = []
        # Retention bound. Every finished flow used to be kept until the analysis ended, so memory grew with the number
        # of connections in the capture; a long capture is unbounded work. Past this many, the oldest flows are folded
        # into the aggregate below instead of being held. Nothing is discarded silently: the counts and the time range
        # are reported on the capture, and detection marks the rules it ran as partially checked.
        self.max_retained_flows = max(1, int(max_retained_flows))
        self.flows_dropped_by_retention = 0
        self.dropped_packets = 0
        self.dropped_bytes = 0
        self.dropped_first_ts: float | None = None
        self.dropped_last_ts: float | None = None
        self.dropped_by_src: dict[str, list[int]] = {}  # src_ip -> [flows, packets, bytes]
        self.dns: list[DnsEvent] = []
        self.arp: list[ArpEvent] = []
        self.devices: dict[str, DeviceInfo] = {}
        # (ip, window_index) -> [pkts_out, bytes_out, pkts_in, bytes_in]
        self.dev_windows: dict[tuple[str, int], list[int]] = defaultdict(lambda: [0, 0, 0, 0])
        self.buckets: dict[int, list[int]] = defaultdict(lambda: [0, 0])
        self.proto_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        self.mac_ip: dict[str, Counter] = defaultdict(Counter)
        self.first_ts: float | None = None
        self.last_ts: float | None = None
        self.packets = 0
        self.bytes = 0
        self.persisted: dict[tuple[str, str], list[float]] = {}  # stored baseline samples, filled by the pipeline
        # analyst-supplied indicators of compromise, filled by the analysis service from the iocs table: value -> note
        self.ioc_ips: dict[str, str] = {}
        self.ioc_cidrs: list[tuple[object, str, str]] = []  # (ip_network, original text, note)
        self.ioc_domains: dict[str, str] = {}
        # alerts imported from other detectors (Suricata, Zeek) for this capture; filled by the analysis service
        self.external_alerts: list[dict[str, object]] = []
        self.icmp: list[IcmpEvent] = []  # ICMP/ICMPv6 packets, payload size derived (capped)
        self.icmp_dropped = 0
        self.tls_hellos: list[TlsHello] = []  # parsed TLS ClientHellos (capped)
        self.tls_dropped = 0
        self.dns_dropped = 0
        self.dhcp: list[DhcpEvent] = []
        self.dhcp_dropped = 0
        self.arp_dropped = 0
        # what this source actually carries: everything by default (a packet capture), narrowed by a log-only import
        self.capabilities: set[str] = set(CAPABILITIES)
        # where the flows came from: 'pcap'/'live' means we observed them, 'suricata'/'zeek' means a sensor recorded them
        self.flow_origin: str = "pcap"

    # ------------------------------------------------------------------
    def add_packet(self, p: Packet) -> None:
        self.packets += 1
        self.bytes += p.length
        ts = p.ts
        if self.first_ts is None or ts < self.first_ts:
            self.first_ts = ts
        if self.last_ts is None or ts > self.last_ts:
            self.last_ts = ts
        b = self.buckets[int(ts // self.bucket)]
        b[0] += 1
        b[1] += p.length
        ps = self.proto_stats[p.proto]
        ps[0] += 1
        ps[1] += p.length
        w = int(ts // self.window)
        if p.src_ip and p.proto != "ARP":
            self._dev(p.src_ip, ts, p.src_mac).packets_out += 1
            d = self.devices[p.src_ip]
            d.bytes_out += p.length
            self.dev_windows[(p.src_ip, w)][0] += 1
            self.dev_windows[(p.src_ip, w)][1] += p.length
            if p.src_mac and ip_scope(p.src_ip) == "internal":
                self.mac_ip[p.src_mac][p.src_ip] += 1
        if p.dst_ip and p.proto != "ARP" and ip_scope(p.dst_ip) not in ("multicast", "broadcast"):
            d = self._dev(p.dst_ip, ts, None)
            d.packets_in += 1
            d.bytes_in += p.length
            self.dev_windows[(p.dst_ip, w)][2] += 1
            self.dev_windows[(p.dst_ip, w)][3] += p.length
        if p.dns is not None and p.src_ip and p.dst_ip:
            if len(self.dns) < MAX_DNS_EVENTS:
                dd = p.dns
                self.dns.append(DnsEvent(ts, p.src_ip, p.dst_ip, dd["qname"], dd["qtype"], dd["qr"], dd["rcode"]))
            else:
                self.dns_dropped += 1
        if p.dhcp is not None and p.src_ip and p.dst_ip:
            if len(self.dhcp) < MAX_DHCP_EVENTS:
                dh = p.dhcp
                self.dhcp.append(DhcpEvent(ts, p.src_ip, p.dst_ip, p.src_port or 0, p.dst_port or 0, dh["op"], dh["xid"],
                                           int(dh["msg_type"]), dh["msg_type_name"], dh["server_id"], dh["chaddr"],
                                           dh["requested_ip"], dh["yiaddr"], p.src_mac))
            else:
                self.dhcp_dropped += 1
        if p.tls is not None and p.src_ip and p.dst_ip:
            if len(self.tls_hellos) < MAX_TLS_EVENTS:
                self.tls_hellos.append(TlsHello(ts, p.src_ip, p.dst_ip, p.dst_port or 0, p.tls["ja3"], p.tls["sni"], p.tls["version"]))
            else:
                self.tls_dropped += 1
        if p.proto in ("ICMP", "ICMPv6") and p.src_ip and p.dst_ip and p.icmp_type is not None:
            overhead = 14 + (40 if p.ip_version == 6 else 20) + 8
            if len(self.icmp) < MAX_ICMP_EVENTS:
                self.icmp.append(IcmpEvent(ts, p.src_ip, p.dst_ip, int(p.icmp_type), max(0, p.length - overhead)))
            else:
                self.icmp_dropped += 1
        if p.arp is not None:
            if len(self.arp) < MAX_ARP_EVENTS:
                a = p.arp
                self.arp.append(ArpEvent(ts, a["op"], a["sender_mac"], a["sender_ip"], a["target_mac"], a["target_ip"], p.src_mac, p.dst_mac))
            else:
                self.arp_dropped += 1

    def _dev(self, ip: str, ts: float, mac: str | None) -> DeviceInfo:
        d = self.devices.get(ip)
        if d is None:
            d = self.devices[ip] = DeviceInfo(ip, ts, ts)
        if ts < d.first_seen:
            d.first_seen = ts
        if ts > d.last_seen:
            d.last_seen = ts
        if mac and ip_scope(ip) == "internal":
            d.macs[mac] += 1
        return d

    def add_flow(self, f: Flow) -> None:
        """Retain a finished flow, keeping memory bounded.

        Past ``max_retained_flows`` the oldest tenth (by last_seen) is folded into ``dropped_*``: the aggregate keeps the
        packet and byte totals and a per-source count, which is what most rules ask of a flow ("how much did this host
        send"), while the individual flow rows are released. The policy is deliberately "oldest first": a long capture
        keeps its recent activity in full detail, and what is lost is per-flow detail at the start, which the capture's
        retention report states plainly rather than leaving the result looking complete.
        """
        if len(self.flows) >= self.max_retained_flows:
            self.flows.sort(key=lambda x: x.last_seen)
            for old in self.flows[: max(1, self.max_retained_flows // 10)]:
                self._fold_away(old)
            del self.flows[: max(1, self.max_retained_flows // 10)]
        self.flows.append(f)

    def _fold_away(self, f: Flow) -> None:
        pkts, nbytes = f.packets_fwd + f.packets_rev, f.bytes_fwd + f.bytes_rev
        self.flows_dropped_by_retention += 1
        self.dropped_packets += pkts
        self.dropped_bytes += nbytes
        self.dropped_first_ts = f.first_seen if self.dropped_first_ts is None else min(self.dropped_first_ts, f.first_seen)
        self.dropped_last_ts = f.last_seen if self.dropped_last_ts is None else max(self.dropped_last_ts, f.last_seen)
        e = self.dropped_by_src.setdefault(f.src_ip or "?", [0, 0, 0])
        e[0] += 1
        e[1] += pkts
        e[2] += nbytes
        if len(self.dropped_by_src) > 2000:  # the aggregate is bounded too, or it becomes the leak it was meant to fix
            for ip in sorted(self.dropped_by_src, key=lambda k: -self.dropped_by_src[k][1])[1000:]:
                del self.dropped_by_src[ip]

    def retention(self) -> dict[str, object]:
        """What this analysis kept and what it folded away. Empty when nothing was dropped."""
        if not self.flows_dropped_by_retention:
            return {}
        top = sorted(self.dropped_by_src.items(), key=lambda kv: -kv[1][1])[:10]
        return {
            "limit": self.max_retained_flows,
            "retained_flows": len(self.flows),
            "dropped_flows": self.flows_dropped_by_retention,
            "dropped_packets": self.dropped_packets,
            "dropped_bytes": self.dropped_bytes,
            "dropped_from_ts": self.dropped_first_ts,
            "dropped_to_ts": self.dropped_last_ts,
            "top_dropped_sources": [{"src_ip": ip, "flows": v[0], "packets": v[1], "bytes": v[2]} for ip, v in top],
            "policy": "oldest tenth by last_seen, folded into per-source totals; per-flow detail before dropped_to_ts is not available",
        }

    def finalize(self) -> None:
        self.flows.sort(key=lambda f: f.first_seen)
        self.dns.sort(key=lambda e: e.ts)
        self.arp.sort(key=lambda e: e.ts)

    def set_iocs(self, rows: list[dict[str, str]]) -> None:
        """rows: [{"kind": "ip"|"domain", "value": str, "note": str}]. IPs may be single addresses or CIDR networks."""
        import ipaddress

        self.ioc_ips, self.ioc_cidrs, self.ioc_domains = {}, [], {}
        for r in rows:
            v, note = r["value"].strip().lower(), r.get("note") or ""
            if r["kind"] == "domain":
                self.ioc_domains[v.rstrip(".")] = note
            elif "/" in v:
                try:
                    self.ioc_cidrs.append((ipaddress.ip_network(v, strict=False), v, note))
                except ValueError:
                    continue
            else:
                self.ioc_ips[v] = note

    def ioc_ip_match(self, ip: str) -> tuple[str, str] | None:
        if ip in self.ioc_ips:
            return ip, self.ioc_ips[ip]
        if self.ioc_cidrs:
            import ipaddress

            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                return None
            for net, text, note in self.ioc_cidrs:
                if a in net:  # type: ignore[operator]
                    return text, note
        return None

    def ip_for_mac(self, mac: str) -> str | None:
        c = self.mac_ip.get(mac)
        return c.most_common(1)[0][0] if c else None

    def device_macs(self, ip: str) -> list[str]:
        d = self.devices.get(ip)
        return [m for m, _ in d.macs.most_common()] if d else []
