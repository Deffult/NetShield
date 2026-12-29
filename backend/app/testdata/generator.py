"""Deterministic synthetic PCAP scenario generator (pure Python, no Scapy needed).

All traffic is synthetic: documentation address ranges (RFC 5737) for "external" hosts,
RFC1918 for the LAN, zero-filled payloads, locally-administered MAC addresses. Nothing here
is derived from real captures. Each scenario returns packets plus a ground-truth label set
used by the evaluation harness (``app/evaluation``).

Every attacker in a scenario first behaves normally (browsing) for a while, so that the
behavioural baseline has something to compare against; this models a compromised-but-
previously-benign host and is documented in docs/EVALUATION.md.
"""
from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field
from typing import Callable

from ..processing.pcapio import PcapWriter

T0 = 1_700_000_000.0
GATEWAY_IP, GATEWAY_MAC = "192.168.1.1", "02:00:00:00:00:01"
RESOLVER_IP, RESOLVER_MAC = "192.168.1.53", "02:00:00:00:00:35"
DOMAINS = [
    "news.example.test", "mail.example.test", "cdn.example.test", "video.example.test", "shop.example.test", "docs.example.test",
    "maps.example.test", "search.example.test", "social.example.test", "wiki.example.test", "music.example.test", "files.example.test",
    "weather.example.test", "bank.example.test", "forum.example.test", "images.example.test", "api.example.test", "static.example.test",
    "blog.example.test", "chat.example.test", "learn.example.test", "tickets.example.test", "jobs.example.test", "photos.example.test",
]
Pkt = tuple[float, bytes] | tuple[float, bytes, int]  # (ts, captured bytes[, original length when the record is snaplen-truncated])


def host_ip(n: int) -> str:
    return f"192.168.1.{n}"


def host_mac(n: int) -> str:
    return f"02:00:00:00:01:{n:02x}"


def ext_ip(domain: str) -> str:
    h = sum(ord(c) * (i + 1) for i, c in enumerate(domain))
    return f"198.51.100.{h % 200 + 10}" if h % 2 else f"203.0.113.{h % 200 + 10}"


def _mac(s: str) -> bytes:
    return bytes(int(x, 16) for x in s.split(":"))


def _ip(s: str) -> bytes:
    return bytes(int(x) for x in s.split("."))


def _csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 0, ttl: int = 64, total_len: int | None = None) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len if total_len is not None else 20 + len(payload), ident & 0xFFFF, 0x4000, ttl, proto, 0, _ip(src), _ip(dst))
    return hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:] + payload


def eth(smac: str, dmac: str, etype: int, payload: bytes) -> bytes:
    return _mac(dmac) + _mac(smac) + struct.pack("!H", etype) + payload


def tcp(sport: int, dport: int, flags: int, seq: int = 0, ack: int = 0, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 65535, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def dns_msg(tid: int, qname: str, qtype: int = 1, response: bool = False, rcode: int = 0, answer_ip: str | None = None) -> bytes:
    flags = 0x0100 | (0x8000 if response else 0) | rcode
    an = 1 if (response and answer_ip and rcode == 0) else 0
    q = b"".join(bytes([len(label)]) + label.encode() for label in qname.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)
    msg = struct.pack("!HHHHHH", tid, flags, 1, an, 0, 0) + q
    if an:
        msg += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + _ip(answer_ip)  # type: ignore[arg-type]
    return msg


def arp(op: int, smac: str, sip: str, tmac: str, tip: str) -> bytes:
    return struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + _mac(smac) + _ip(sip) + _mac(tmac) + _ip(tip)


SYN, ACK, PSH, FIN, RST = 0x02, 0x10, 0x08, 0x01, 0x04

# --- TLS ClientHello profiles (synthetic; each mimics the *shape* of a client family, not a real product's exact bytes) -----------------
TLS_PROFILES: dict[str, dict] = {
    "browser_a": {"version": 0x0303, "ciphers": [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8], "exts": [0, 23, 65281, 10, 11, 35, 16, 5, 13, 18, 51, 45, 43], "curves": [29, 23, 24], "pfmt": [0], "grease": True},
    "browser_b": {"version": 0x0303, "ciphers": [0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030], "exts": [0, 23, 65281, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28], "curves": [29, 23, 24, 25], "pfmt": [0], "grease": False},
    "odd_tool": {"version": 0x0303, "ciphers": [0xC014, 0xC013, 0x009D, 0x009C, 0x0035, 0x002F, 0x000A], "exts": [0, 10, 11, 13, 15], "curves": [23, 24], "pfmt": [0, 1], "grease": False},
}


def client_hello(profile: str, sni: str, rng: random.Random) -> bytes:
    """A syntactically valid TLS 1.2/1.3-style ClientHello record for the given profile (random bytes and session id from ``rng``)."""
    pr = TLS_PROFILES[profile]
    g = 0x2A2A if pr["grease"] else None
    ciphers = ([g] if g else []) + pr["ciphers"]
    ext_blobs: list[bytes] = []
    for et in ([g] if g else []) + pr["exts"] + ([g] if g else []):
        if et == 0:
            nm = sni.encode()
            data = struct.pack("!HBH", len(nm) + 3, 0, len(nm)) + nm
        elif et == 10:
            data = struct.pack("!H", 2 * len(pr["curves"])) + b"".join(struct.pack("!H", x) for x in pr["curves"])
        elif et == 11:
            data = bytes([len(pr["pfmt"])]) + bytes(pr["pfmt"])
        elif et == 16:
            data = struct.pack("!H", 12) + b"\x02h2" + b"\x08http/1.1"
        else:
            data = bytes([0]) if et == g else bytes(rng.randint(1, 8))
        ext_blobs.append(struct.pack("!HH", et, len(data)) + data)
    exts = b"".join(ext_blobs)
    sid = bytes(rng.randint(0, 255) for _ in range(32))
    body = struct.pack("!H", pr["version"]) + bytes(rng.randint(0, 255) for _ in range(32)) + bytes([len(sid)]) + sid
    body += struct.pack("!H", 2 * len(ciphers)) + b"".join(struct.pack("!H", c) for c in ciphers) + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


class Builder:
    """Accumulates timestamped Ethernet frames."""

    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.pkts: list[Pkt] = []
        self._id = 1

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def add(self, ts: float, frame: bytes) -> None:
        self.pkts.append((ts, frame))

    def ip_pkt(self, ts: float, smac: str, dmac: str, sip: str, dip: str, proto: int, l4: bytes) -> None:
        self.add(ts, eth(smac, dmac, 0x0800, ipv4(sip, dip, proto, l4, self._next_id())))

    def trunc_tcp(self, ts: float, smac: str, dmac: str, sip: str, dip: str, sport: int, dport: int, flags: int, seq: int, ack: int, payload_len: int) -> None:
        """A TCP segment as a snaplen-limited capture records it: headers only, original length preserved."""
        total = 20 + 20 + payload_len
        frame = eth(smac, dmac, 0x0800, ipv4(sip, dip, 6, tcp(sport, dport, flags, seq, ack), self._next_id(), total_len=total))
        self.pkts.append((ts, frame, 14 + total))

    def bulk_transfer(self, ts: float, cn: int, server_ip: str, dport: int, out_bytes: int, in_bytes: int, duration: float, server_mac: str = GATEWAY_MAC, mss: int = 1448) -> float:
        """One long TCP connection moving ``out_bytes`` client->server and ``in_bytes`` server->client at a steady rate."""
        cip, cmac = host_ip(cn), host_mac(cn)
        sp = self.rng.randint(32768, 60999)
        self.trunc_tcp(ts, cmac, server_mac, cip, server_ip, sp, dport, SYN, 1000, 0, 0)
        self.trunc_tcp(ts + 0.02, server_mac, cmac, server_ip, cip, dport, sp, SYN | ACK, 5000, 1001, 0)
        self.trunc_tcp(ts + 0.03, cmac, server_mac, cip, server_ip, sp, dport, ACK, 1001, 5001, 0)
        n_out, n_in = max(1, out_bytes // mss), max(0, in_bytes // mss)
        n = max(n_out, n_in, 1)
        step = duration / n
        t = ts + 0.1
        for i in range(n):
            if i < n_out:
                self.trunc_tcp(t, cmac, server_mac, cip, server_ip, sp, dport, PSH | ACK, 1001 + i * mss, 5001, mss)
            if i < n_in:
                self.trunc_tcp(t + 0.0004, server_mac, cmac, server_ip, cip, dport, sp, PSH | ACK, 5001 + i * mss, 1001, mss)
            if i % 2:
                self.trunc_tcp(t + 0.0008, server_mac if i >= n_out else cmac, cmac if i >= n_out else server_mac, server_ip if i >= n_out else cip, cip if i >= n_out else server_ip,
                               dport if i >= n_out else sp, sp if i >= n_out else dport, ACK, 1, 1, 0)
            t += step
        self.trunc_tcp(t, cmac, server_mac, cip, server_ip, sp, dport, FIN | ACK, 1, 1, 0)
        self.trunc_tcp(t + 0.02, server_mac, cmac, server_ip, cip, dport, sp, FIN | ACK, 1, 1, 0)
        return t + 0.03

    # -- building blocks -------------------------------------------------
    def tcp_session(self, ts: float, cn: int, server_ip: str, dport: int, exchanges: int = 3, req: int = 300, resp: int = 900, rtt: float = 0.02, server_mac: str = GATEWAY_MAC, first_payload: bytes | None = None) -> float:
        cip, cmac = host_ip(cn), host_mac(cn)
        sp = self.rng.randint(32768, 60999)
        seq, sseq = self.rng.randint(1000, 10**6), self.rng.randint(1000, 10**6)
        t = ts

        def c(flags: int, payload: int | bytes = 0) -> None:
            self.ip_pkt(t, cmac, server_mac, cip, server_ip, 6, tcp(sp, dport, flags, seq, sseq + 1, payload if isinstance(payload, bytes) else bytes(payload)))

        def s(flags: int, payload: int = 0) -> None:
            self.ip_pkt(t, server_mac, cmac, server_ip, cip, 6, tcp(dport, sp, flags, sseq, seq + 1, bytes(payload)))

        c(SYN)
        t += rtt
        s(SYN | ACK)
        t += rtt / 2
        c(ACK)
        for k in range(exchanges):
            t += self.rng.uniform(0.005, 0.05)
            c(PSH | ACK, first_payload if (k == 0 and first_payload) else req)
            t += rtt
            s(PSH | ACK, resp)
            t += rtt / 2
            c(ACK)
        t += 0.01
        c(FIN | ACK)
        t += rtt
        s(FIN | ACK)
        t += rtt / 2
        c(ACK)
        return t

    def dns_lookup(self, ts: float, cn: int, qname: str, rcode: int = 0, resolver: str = RESOLVER_IP, rmac: str = RESOLVER_MAC, qtype: int = 1) -> float:
        cip, cmac = host_ip(cn), host_mac(cn)
        sp, tid = self.rng.randint(32768, 60999), self.rng.randint(1, 65535)
        self.ip_pkt(ts, cmac, rmac, cip, resolver, 17, udp(sp, 53, dns_msg(tid, qname, qtype=qtype)))
        ans = ext_ip(qname) if rcode == 0 else None
        self.ip_pkt(ts + 0.012, rmac, cmac, resolver, cip, 17, udp(53, sp, dns_msg(tid, qname, qtype=qtype, response=True, rcode=rcode, answer_ip=ans)))
        return ts + 0.012

    def arp_exchange(self, ts: float, cn: int, who_ip: str, who_mac: str) -> None:
        mac = RESOLVER_MAC if cn == 53 else host_mac(cn)  # the resolver announces itself with the MAC its DNS traffic really comes from
        self.add(ts, eth(mac, "ff:ff:ff:ff:ff:ff", 0x0806, arp(1, mac, host_ip(cn), "00:00:00:00:00:00", who_ip)))
        self.add(ts + 0.002, eth(who_mac, mac, 0x0806, arp(2, who_mac, who_ip, mac, host_ip(cn))))

    def normal(self, hosts: list[int], t_start: float, t_end: float, mean_gap: float = 6.0) -> None:
        for n in hosts:
            t = t_start + self.rng.uniform(0, mean_gap)
            while t < t_end:
                d = self.rng.choice(DOMAINS)
                t1 = self.dns_lookup(t, n, d)
                port = 443 if self.rng.random() < 0.85 else 80
                self.tcp_session(t1 + 0.005, n, ext_ip(d), port, exchanges=self.rng.randint(1, 5), req=self.rng.randint(200, 500), resp=self.rng.randint(400, 1300))
                t += self.rng.expovariate(1.0 / mean_gap)

    def arp_baseline(self, hosts: list[int], t_start: float) -> None:
        for i, n in enumerate(hosts):
            self.arp_exchange(t_start + 0.1 * i, n, GATEWAY_IP, GATEWAY_MAC)

    def sorted(self) -> list[Pkt]:
        return sorted(self.pkts, key=lambda p: p[0])


@dataclass
class Scenario:
    name: str
    description: str
    packets: list[Pkt]
    malicious: dict[str, list[str]]  # src ip -> expected rule ids (any of)
    benign_devices: list[str] = field(default_factory=list)
    attack_start: float = 0.0  # epoch seconds when the first malicious activity begins (for latency)
    duration: float = 0.0
    iocs: dict[str, dict[str, str]] = field(default_factory=dict)  # analyst-supplied indicator list for scenarios that test IOC matching: {"ip": {value: note}, "domain": {...}}


LAN = [10, 11, 12, 13, 14, 15]


def _base(seed: int, hosts: list[int] = LAN, duration: float = 300.0) -> Builder:
    b = Builder(seed)
    b.arp_baseline(hosts + [53], T0)
    b.normal(hosts, T0 + 1, T0 + duration)
    return b


def _fin(name: str, desc: str, b: Builder, mal: dict[str, list[str]], hosts: list[int], attack_start: float, duration: float = 300.0) -> Scenario:
    pk = b.sorted()
    return Scenario(name, desc, pk, mal, [host_ip(h) for h in hosts if host_ip(h) not in mal], attack_start, duration)


def s_normal(seed: int) -> Scenario:
    b = _base(seed)
    return _fin("01_normal_browsing", "Six LAN hosts doing DNS + HTTPS browsing only.", b, {}, LAN, 0)


def s_port_scan(seed: int) -> Scenario:
    b = _base(seed)
    atk, vic = 14, host_ip(20)
    t = T0 + 200
    for port in range(1, 1001):
        sp = 40000 + (port % 2000)
        b.ip_pkt(t, host_mac(atk), host_mac(20), host_ip(atk), vic, 6, tcp(sp, port, SYN, 1000 + port))
        if port in (22, 80, 443):
            b.ip_pkt(t + 0.001, host_mac(20), host_mac(atk), vic, host_ip(atk), 6, tcp(port, sp, SYN | ACK, 5000, 1001 + port))
            b.ip_pkt(t + 0.002, host_mac(atk), host_mac(20), host_ip(atk), vic, 6, tcp(sp, port, RST, 1001 + port))
        else:
            b.ip_pkt(t + 0.001, host_mac(20), host_mac(atk), vic, host_ip(atk), 6, tcp(port, sp, RST | ACK, 0, 1001 + port))
        t += 0.02
    return _fin("02_port_scan", "Host .14 browses normally, then SYN-scans ports 1-1000 on .20.", b, {host_ip(atk): ["NS-R001"]}, LAN + [20], T0 + 200)


def s_host_scan(seed: int) -> Scenario:
    b = _base(seed)
    atk = 13
    t = T0 + 200
    for h in range(2, 255):
        if h in LAN or h == 53:
            pass
        b.ip_pkt(t, host_mac(atk), GATEWAY_MAC, host_ip(atk), host_ip(h), 6, tcp(41000 + h, 445, SYN, 7000 + h))
        if h in (30, 31):
            b.ip_pkt(t + 0.001, host_mac(h), host_mac(atk), host_ip(h), host_ip(atk), 6, tcp(445, 41000 + h, SYN | ACK, 9, 7001 + h))
        t += 0.05
    return _fin("03_host_scan", "Host .13 browses normally, then probes tcp/445 across 192.168.1.2-254.", b, {host_ip(atk): ["NS-R002"]}, LAN, T0 + 200)


def s_dns_anomaly(seed: int) -> Scenario:
    b = _base(seed)
    h = 12
    rng = b.rng
    t = T0 + 180
    for i in range(240):
        label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(rng.randint(28, 45)))
        b.dns_lookup(t, h, f"{label}.t1.example-c2.test", rcode=3 if rng.random() < 0.9 else 0)
        t += rng.uniform(0.15, 0.35)
    return _fin("04_dns_anomaly", "Host .12 emits 240 random long subdomain queries (90% NXDOMAIN) to one zone.", b, {host_ip(h): ["NS-R003"]}, LAN, T0 + 180)


def s_beacon(seed: int) -> Scenario:
    b = _base(seed, duration=600)
    h = 11
    c2 = "203.0.113.250"
    t = T0 + 60
    while t < T0 + 590:
        b.tcp_session(t, h, c2, 8443, exchanges=1, req=120, resp=80)
        t += 30 + b.rng.uniform(-1.0, 1.0)
    return _fin("05_beacon", "Host .11 connects to 203.0.113.250:8443 every 30s +/-1s (~18 times) while browsing.", b, {host_ip(h): ["NS-R004"]}, LAN, T0 + 60, 600)


def s_arp_spoof(seed: int) -> Scenario:
    b = _base(seed)
    atk = 15
    rogue = host_mac(atk)
    t = T0 + 150
    for _ in range(12):
        for victim in (10, 11, 12):  # unsolicited replies claiming the gateway IP
            b.add(t, eth(rogue, host_mac(victim), 0x0806, arp(2, rogue, GATEWAY_IP, host_mac(victim), host_ip(victim))))
        t += 2.0
    return _fin("06_arp_spoof", "Host .15 sends unsolicited ARP replies binding the gateway IP to its own MAC.", b, {host_ip(atk): ["NS-R005"]}, LAN, T0 + 150)


def s_traffic_volume(seed: int) -> Scenario:
    b = _base(seed)
    h = 10
    t = T0 + 200
    # burst: many new destinations + heavy outbound bytes in 30s (multi-dimension anomaly)
    for i in range(60):
        dst = f"198.51.100.{100 + i}"
        b.tcp_session(t, h, dst, 443, exchanges=6, req=1400, resp=100)
        t += 0.5
    return _fin("07_traffic_volume", "Host .10 suddenly opens 60 connections to 60 new destinations with heavy outbound data over 30s.", b, {host_ip(h): ["NS-R006"]}, LAN, T0 + 200)


def s_benign_periodic(seed: int) -> Scenario:
    b = _base(seed)
    h = 13
    t = T0 + 5
    while t < T0 + 295:  # NTP every 64s exactly (a classic benign periodic service)
        b.ip_pkt(t, host_mac(h), GATEWAY_MAC, host_ip(h), "203.0.113.123", 17, udp(123, 123, bytes(48)))
        b.ip_pkt(t + 0.03, GATEWAY_MAC, host_mac(h), "203.0.113.123", host_ip(h), 17, udp(123, 123, bytes(48)))
        t += 64
    t = T0 + 10
    while t < T0 + 290:  # app poll roughly every 45s with large (50%) jitter
        b.tcp_session(t, 14, "198.51.100.77", 443, exchanges=1)
        t += 45 * b.rng.uniform(0.5, 1.5)
    return _fin("08_benign_periodic", "NTP every 64s (.13) and a jittery 45s HTTPS poll (.14): benign periodic traffic.", b, {}, LAN, 0)


def s_benign_high_volume(seed: int) -> Scenario:
    b = _base(seed)
    h = 12
    t = T0 + 200
    cip, cmac = host_ip(h), host_mac(h)
    sip = "198.51.100.200"
    sp = 50000
    b.ip_pkt(t, cmac, GATEWAY_MAC, cip, sip, 6, tcp(sp, 443, SYN))
    b.ip_pkt(t + 0.02, GATEWAY_MAC, cmac, sip, cip, 6, tcp(443, sp, SYN | ACK))
    b.ip_pkt(t + 0.03, cmac, GATEWAY_MAC, cip, sip, 6, tcp(sp, 443, ACK))
    t += 0.1
    for i in range(4800):  # single large download: ~80 pkt/s for 60s from one server
        b.ip_pkt(t, GATEWAY_MAC, cmac, sip, cip, 6, tcp(443, sp, PSH | ACK, 100 + i * 1400, 1, bytes(1400)))
        if i % 2:
            b.ip_pkt(t + 0.0005, cmac, GATEWAY_MAC, cip, sip, 6, tcp(sp, 443, ACK, 1, 100 + i * 1400))
        t += 0.0125
    return _fin("09_benign_high_volume", "Host .12 downloads one large file from one server (single flow, ~1.5MB/s for 60s).", b, {}, LAN, 0)


def s_mixed(seed: int) -> Scenario:
    b = _base(seed, duration=600)
    # port scan by .14 at t+400
    t = T0 + 400
    for port in range(1, 801):
        sp = 40000 + port
        b.ip_pkt(t, host_mac(14), host_mac(20), host_ip(14), host_ip(20), 6, tcp(sp, port, SYN))
        b.ip_pkt(t + 0.001, host_mac(20), host_mac(14), host_ip(20), host_ip(14), 6, tcp(port, sp, RST | ACK))
        t += 0.02
    # dns anomaly by .12
    t = T0 + 300
    rng = b.rng
    for _ in range(200):
        lab = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(rng.randint(28, 45)))
        b.dns_lookup(t, 12, f"{lab}.t2.example-c2.test", rcode=3)
        t += rng.uniform(0.15, 0.35)
    # beacon by .11
    t = T0 + 60
    while t < T0 + 590:
        b.tcp_session(t, 11, "203.0.113.251", 8443, exchanges=1, req=120, resp=80)
        t += 30 + rng.uniform(-1, 1)
    # arp spoof by .15
    t = T0 + 450
    for _ in range(10):
        for v in (10, 13):
            b.add(t, eth(host_mac(15), host_mac(v), 0x0806, arp(2, host_mac(15), GATEWAY_IP, host_mac(v), host_ip(v))))
        t += 2
    mal = {host_ip(14): ["NS-R001"], host_ip(12): ["NS-R003"], host_ip(11): ["NS-R004"], host_ip(15): ["NS-R005"]}
    return _fin("10_mixed", "Normal browsing + port scan (.14), DNS anomaly (.12), beacon (.11), ARP spoof (.15).", b, mal, LAN + [20], T0 + 60, 600)


# ---------------------------------------------------------------- scenarios added in the second development round
# Each new attacker again browses normally first. Large transfers are written as snaplen-truncated records (headers only,
# original length preserved), the way a real header-only capture looks, so the files stay small.
EXFIL_BYTES = 30_000_000


def s_exfiltration(seed: int) -> Scenario:
    b = _base(seed)
    b.bulk_transfer(T0 + 120, 12, "203.0.113.99", 443, out_bytes=EXFIL_BYTES, in_bytes=40_000, duration=110)
    return _fin("11_exfiltration", "Host .12 browses, then uploads ~30 MB to one external server in a single 110 s connection (replies are tiny).", b, {host_ip(12): ["NS-R007"]}, LAN, T0 + 120)


def s_brute_force(seed: int) -> Scenario:
    b = _base(seed)
    t = T0 + 150
    for _ in range(40):  # 40 short SSH sessions in ~100 s: connect, a few exchanges, close - the shape of repeated login attempts
        b.tcp_session(t, 14, host_ip(20), 22, exchanges=2, req=90, resp=120, server_mac=host_mac(20))
        t += b.rng.uniform(2.0, 3.0)
    return _fin("12_brute_force", "Host .14 opens 40 short SSH sessions to .20 within ~100 s (repeated login attempts).", b, {host_ip(14): ["NS-R008"]}, LAN + [20], T0 + 150)


def s_lateral_movement(seed: int) -> Scenario:
    b = _base(seed)
    t = T0 + 160
    targets = list(range(30, 38))
    for i, h in enumerate(targets):  # completed admin sessions (SMB, then RDP on some) to 8 different internal hosts
        b.tcp_session(t, 15, host_ip(h), 445, exchanges=3, req=400, resp=600, server_mac=host_mac(h))
        if i % 2:
            b.tcp_session(t + 5, 15, host_ip(h), 3389, exchanges=4, req=300, resp=700, server_mac=host_mac(h))
        t += b.rng.uniform(15, 25)
    return _fin("13_lateral_movement", "Host .15 opens completed SMB (and some RDP) sessions to 8 different internal hosts in ~3 minutes.", b, {host_ip(15): ["NS-R009"]}, LAN + targets, T0 + 160)


def s_slow_scan(seed: int) -> Scenario:
    b = _base(seed, duration=1500)
    t = T0 + 120
    for i, port in enumerate(range(1, 61)):  # one probe every ~20 s: 60 ports in ~20 minutes, all refused
        sp = 42000 + i
        b.ip_pkt(t, host_mac(13), host_mac(20), host_ip(13), host_ip(20), 6, tcp(sp, port * 7, SYN, 500 + i))
        b.ip_pkt(t + 0.001, host_mac(20), host_mac(13), host_ip(20), host_ip(13), 6, tcp(port * 7, sp, RST | ACK, 0, 501 + i))
        t += b.rng.uniform(17, 23)
    return _fin("14_slow_scan", "Host .13 probes 60 ports on .20, one every ~20 s for ~20 minutes (evades a 60 s window).", b, {host_ip(13): ["NS-R001"]}, LAN + [20], T0 + 120, 1500)


def s_arp_attacker_first(seed: int) -> Scenario:
    b = Builder(seed)
    rogue = host_mac(15)
    for k in range(6):  # the attacker is already poisoning when the capture starts: its claims are the FIRST bindings seen
        for victim in (10, 11, 12):
            b.add(T0 + 0.01 * k + 0.001 * victim, eth(rogue, host_mac(victim), 0x0806, arp(2, rogue, GATEWAY_IP, host_mac(victim), host_ip(victim))))
    b.arp_baseline(LAN + [53], T0 + 20)  # later the real gateway answers genuine requests
    b.normal(LAN, T0 + 21, T0 + 300)
    t = T0 + 40
    for _ in range(12):
        for victim in (10, 11, 12):
            b.add(t, eth(rogue, host_mac(victim), 0x0806, arp(2, rogue, GATEWAY_IP, host_mac(victim), host_ip(victim))))
        t += 2.0
    return _fin("15_arp_attacker_first", "Host .15 is already spoofing the gateway IP when the capture starts; the real gateway only answers genuine requests later.", b, {host_ip(15): ["NS-R005"]}, LAN, T0)


def s_ioc_contact(seed: int) -> Scenario:
    b = _base(seed)
    bad_ip, bad_dom = "203.0.113.66", "update-check.badcdn.test"
    t = b.dns_lookup(T0 + 140, 10, bad_dom, rcode=0)
    for k in range(3):
        b.tcp_session(t + 2 + 40 * k, 10, bad_ip, 443, exchanges=2, req=200, resp=300)
    sc = _fin("16_ioc_contact", "Host .10 resolves a domain and connects to an IP that are both on the analyst's indicator list.", b, {host_ip(10): ["NS-R010"]}, LAN, T0 + 140)
    sc.iocs = {"ip": {bad_ip: "test indicator (documentation range)"}, "domain": {bad_dom: "test indicator"}}
    return sc


def s_benign_symmetric_transfer(seed: int) -> Scenario:
    b = _base(seed)
    b.bulk_transfer(T0 + 100, 11, "198.51.100.150", 443, out_bytes=22_000_000, in_bytes=22_000_000, duration=140)  # video call / large sync: both directions
    return _fin("17_benign_symmetric_transfer", "Host .11 exchanges ~22 MB in each direction with one server over 140 s (video call or two-way sync).", b, {}, LAN, 0)


def _tls_scene(seed: int, assignments: dict[int, str], sessions: int, sni_for: dict[int, list[str]]) -> Builder:
    b = _base(seed)
    for h, prof in assignments.items():
        for k in range(sessions):
            sni = sni_for[h][k % len(sni_for[h])]
            b.tcp_session(T0 + 20 + 25 * k + h, h, ext_ip(sni), 443, exchanges=2, req=400, resp=1200, first_payload=client_hello(prof, sni, b.rng))
    return b


SNIS = ["www.example.test", "cdn.example.test", "mail.example.test", "api.example.test", "docs.example.test", "static.example.test"]


def s_tls_fingerprints(seed: int) -> Scenario:
    prof = {10: "browser_a", 11: "browser_a", 12: "browser_a", 13: "browser_b", 14: "browser_b", 15: "odd_tool"}
    b = _tls_scene(seed, prof, 8, {h: SNIS for h in prof})
    return _fin("19_tls_fingerprints", "Five hosts share two browser-like TLS fingerprints; host .15 uses a fingerprint nobody else uses (a script or tool).", b, {host_ip(15): ["NS-R011"]}, LAN, T0 + 20)


def s_tls_benign_shared(seed: int) -> Scenario:
    prof = {10: "browser_a", 11: "browser_a", 12: "browser_a", 13: "browser_b", 14: "browser_b", 15: "browser_b"}
    b = _tls_scene(seed, prof, 8, {h: SNIS for h in prof})
    return _fin("20_benign_tls_shared", "Six hosts, two fingerprints, each used by three hosts: nothing stands out.", b, {}, LAN, 0)


def s_tls_sni_ioc(seed: int) -> Scenario:
    bad = "update-check.badcdn.test"
    prof = {10: "browser_a", 11: "browser_a", 12: "browser_b", 13: "browser_b"}
    b = _tls_scene(seed, prof, 6, {h: SNIS for h in prof})
    t = T0 + 150
    for k in range(3):  # host .12 reaches the listed domain with no DNS lookup in the capture (cached or other resolver): only the SNI shows the name
        t = b.tcp_session(t + 5, 12, "198.51.100.231", 443, exchanges=2, req=400, resp=900, first_payload=client_hello("browser_b", bad, b.rng))
    sc = _fin("21_tls_sni_ioc", "Host .12 connects over TLS to a listed domain with no DNS query in the capture; only the TLS server name reveals it.", b, {host_ip(12): ["NS-R010"]}, LAN, T0 + 150)
    sc.iocs = {"domain": {bad: "test indicator (reserved .test domain)"}}
    return sc


def s_benign_admin_work(seed: int) -> Scenario:
    b = _base(seed)
    for k in range(5):  # a few long interactive SSH sessions to one host
        b.tcp_session(T0 + 60 + 50 * k, 10, host_ip(20), 22, exchanges=40, req=80, resp=400, rtt=0.5, server_mac=host_mac(20))
    t = T0 + 100
    for h in (30, 31):  # file-server access: SMB to two hosts only
        b.tcp_session(t, 12, host_ip(h), 445, exchanges=6, req=800, resp=1200, server_mac=host_mac(h))
        t += 40
    return _fin("18_benign_admin_work", "Host .10 holds 5 long SSH sessions to one server; .12 uses SMB on two file servers.", b, {}, LAN + [20, 30, 31], 0)


def s_cloud_metadata(seed: int) -> Scenario:
    b = _base(seed)
    t = T0 + 160
    # a host asking the instance metadata service for the instance role's temporary credentials
    for k in range(3):
        b.tcp_session(t + 5 * k, 14, "169.254.169.254", 80, exchanges=2, req=140, resp=900,
                      first_payload=b"GET /latest/meta-data/iam/security-credentials/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n")
    return _fin("22_cloud_metadata", "Host .14 requests the cloud instance metadata credentials endpoint three times.",
                b, {host_ip(14): ["NS-R022"]}, LAN, T0 + 160)


SCENARIOS: dict[str, Callable[[int], Scenario]] = {
    "01_normal_browsing": s_normal, "02_port_scan": s_port_scan, "03_host_scan": s_host_scan, "04_dns_anomaly": s_dns_anomaly,
    "05_beacon": s_beacon, "06_arp_spoof": s_arp_spoof, "07_traffic_volume": s_traffic_volume, "08_benign_periodic": s_benign_periodic,
    "09_benign_high_volume": s_benign_high_volume, "10_mixed": s_mixed,
    "11_exfiltration": s_exfiltration, "12_brute_force": s_brute_force, "13_lateral_movement": s_lateral_movement, "14_slow_scan": s_slow_scan,
    "15_arp_attacker_first": s_arp_attacker_first, "16_ioc_contact": s_ioc_contact, "17_benign_symmetric_transfer": s_benign_symmetric_transfer,
    "18_benign_admin_work": s_benign_admin_work,
    "19_tls_fingerprints": s_tls_fingerprints, "20_benign_tls_shared": s_tls_benign_shared, "21_tls_sni_ioc": s_tls_sni_ioc, "22_cloud_metadata": s_cloud_metadata,
}


def write_scenario(sc: Scenario, path: str) -> None:
    with PcapWriter(path) as w:
        for rec in sc.packets:
            w.write(rec[0], rec[1], rec[2] if len(rec) > 2 else None)


def generate_all(out_dir: str, seed: int = 1, names: list[str] | None = None) -> dict[str, Scenario]:
    import json
    import os

    os.makedirs(out_dir, exist_ok=True)
    out: dict[str, Scenario] = {}
    manifest = {}
    for name, fn in SCENARIOS.items():
        if names and name not in names:
            continue
        sc = fn(seed)
        write_scenario(sc, os.path.join(out_dir, f"{name}.pcap"))
        out[name] = sc
        manifest[name] = {"description": sc.description, "malicious": sc.malicious, "benign_devices": sc.benign_devices, "attack_start": sc.attack_start, "packets": len(sc.packets), "seed": seed, **({"iocs": sc.iocs} if sc.iocs else {})}
    with open(os.path.join(out_dir, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    return out


if __name__ == "__main__":
    import sys

    out = sys.argv[1] if len(sys.argv) > 1 else "data/samples"
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    for n, s in generate_all(out, seed).items():
        print(f"{n}: {len(s.packets)} packets")
