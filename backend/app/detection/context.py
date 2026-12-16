"""AnalysisContext: compact, bounded feature store filled while packets stream through the pipeline."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from ..processing.flow_extractor import Flow
from ..processing.normalizer import Packet, ip_scope

MAX_DNS_EVENTS = 500_000
MAX_ARP_EVENTS = 200_000
MAX_TLS_EVENTS = 300_000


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


class AnalysisContext:
    def __init__(self, window_seconds: int = 10, bucket_seconds: int = 5):
        self.window = window_seconds
        self.bucket = bucket_seconds
        self.flows: list[Flow] = []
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
        self.tls_hellos: list[TlsHello] = []  # parsed TLS ClientHellos (capped)
        self.tls_dropped = 0
        self.dns_dropped = 0
        self.arp_dropped = 0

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
        if p.tls is not None and p.src_ip and p.dst_ip:
            if len(self.tls_hellos) < MAX_TLS_EVENTS:
                self.tls_hellos.append(TlsHello(ts, p.src_ip, p.dst_ip, p.dst_port or 0, p.tls["ja3"], p.tls["sni"], p.tls["version"]))
            else:
                self.tls_dropped += 1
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
        self.flows.append(f)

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
