"""Packet parser: raw link-layer frames -> normalised ``Packet`` objects.

Design rules:
* Never raise on bad input. Anything malformed becomes a warning on the packet or a
  ``None`` return with a reason counted by the caller.
* Payload bytes are never retained (only DNS question metadata is extracted).
"""
from __future__ import annotations

import struct
from collections import Counter, deque
from typing import Any, Iterable, Iterator

from .normalizer import Packet, ip_to_str, mac_str
from .pcapio import RawPacket
from .protocol_metadata import parse_dhcp, parse_dns
from .tls import parse_client_hello

LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
SUPPORTED_LINKTYPES = {LINKTYPE_NULL, LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_LINUX_SLL, LINKTYPE_IPV4, LINKTYPE_IPV6}

ETH_IPV4, ETH_ARP, ETH_IPV6, ETH_VLAN, ETH_QINQ = 0x0800, 0x0806, 0x86DD, 0x8100, 0x88A8


class ParseStats:
    """Counters of what happened during parsing (surfaced to the user as parse diagnostics)."""

    def __init__(self) -> None:
        self.total = 0
        self.parsed = 0
        self.malformed = 0
        self.duplicates = 0
        self.unsupported_linktype = 0
        # mostly a per-reason count; a source that carries no packets also records one explanatory note under "source"
        self.warnings: dict[str, Any] = Counter()

    def as_dict(self) -> dict:
        return {
            "total": self.total, "parsed": self.parsed, "malformed": self.malformed, "duplicates": self.duplicates,
            "unsupported_linktype": self.unsupported_linktype, "warnings": dict(self.warnings),
        }


def parse_frame(raw: RawPacket, source: str = "", iface: str = "") -> tuple[Packet | None, str | None]:
    """Parse one frame. Returns (packet, None) or (None, reason)."""
    lt = raw.linktype
    d = raw.data
    ts = raw.ts
    length = raw.orig_len or len(d)
    smac = dmac = None
    try:
        if lt == LINKTYPE_ETHERNET:
            if len(d) < 14:
                return None, "short_ethernet"
            dmac, smac = mac_str(d[0:6]), mac_str(d[6:12])
            et = struct.unpack("!H", d[12:14])[0]
            off = 14
            vlan_depth = 0
            while et in (ETH_VLAN, ETH_QINQ) and vlan_depth < 3:
                if len(d) < off + 4:
                    return None, "short_vlan"
                et = struct.unpack("!H", d[off + 2 : off + 4])[0]
                off += 4
                vlan_depth += 1
            payload = d[off:]
        elif lt == LINKTYPE_LINUX_SLL:
            if len(d) < 16:
                return None, "short_sll"
            alen = struct.unpack("!H", d[4:6])[0]
            if alen == 6:
                smac = mac_str(d[6:12])
            et = struct.unpack("!H", d[14:16])[0]
            payload = d[16:]
        elif lt == LINKTYPE_NULL:
            if len(d) < 4:
                return None, "short_null"
            fam = struct.unpack("<I", d[:4])[0]
            et = ETH_IPV4 if fam == 2 else ETH_IPV6 if fam in (10, 24, 28, 30) else 0
            if fam > 255:  # big-endian capture host
                fam = struct.unpack(">I", d[:4])[0]
                et = ETH_IPV4 if fam == 2 else ETH_IPV6 if fam in (10, 24, 28, 30) else 0
            payload = d[4:]
        elif lt in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
            if not d:
                return None, "empty_raw"
            v = d[0] >> 4
            et = ETH_IPV4 if v == 4 else ETH_IPV6 if v == 6 else 0
            payload = d
        else:
            return None, "unsupported_linktype"

        pkt = Packet(ts=ts, length=length, proto="OTHER", src_mac=smac, dst_mac=dmac, iface=iface, source=source)
        if et == ETH_ARP:
            res = _parse_arp(pkt, payload)
        elif et == ETH_IPV4:
            res = _parse_ipv4(pkt, payload)
        elif et == ETH_IPV6:
            res = _parse_ipv6(pkt, payload)
        else:
            pkt.proto = "OTHER"
            return pkt, None
        if res[0] is not None and raw.orig_len > len(d):  # snaplen-truncated capture: truncation is expected, not a defect
            res[0].warnings = [w for w in res[0].warnings if w not in ("ipv4_truncated", "ipv6_truncated", "truncated_tcp", "truncated_udp")]
        return res
    except Exception as exc:  # defensive: a parser bug must never take the job down
        return None, f"parser_exception:{type(exc).__name__}"


def _parse_arp(pkt: Packet, p: bytes) -> tuple[Packet | None, str | None]:
    if len(p) < 28:
        return None, "short_arp"
    htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", p[:8])
    if htype != 1 or ptype != ETH_IPV4 or hlen != 6 or plen != 4:
        pkt.proto = "OTHER"
        pkt.warnings.append("arp_non_ethernet_ipv4")
        return pkt, None
    sha, spa, tha, tpa = p[8:14], p[14:18], p[18:24], p[24:28]
    pkt.proto = "ARP"
    pkt.arp = {"op": op, "sender_mac": mac_str(sha), "sender_ip": ip_to_str(spa), "target_mac": mac_str(tha), "target_ip": ip_to_str(tpa)}
    pkt.src_ip, pkt.dst_ip = ip_to_str(spa), ip_to_str(tpa)
    if pkt.src_mac and pkt.src_mac != mac_str(sha):
        pkt.warnings.append("arp_eth_sender_mismatch")
    return pkt, None


def _parse_ipv4(pkt: Packet, p: bytes) -> tuple[Packet | None, str | None]:
    if len(p) < 20:
        return None, "short_ipv4"
    vihl = p[0]
    if vihl >> 4 != 4:
        return None, "bad_ipv4_version"
    ihl = (vihl & 0xF) * 4
    if ihl < 20 or len(p) < ihl:
        return None, "bad_ipv4_ihl"
    total = struct.unpack("!H", p[2:4])[0]
    frag = struct.unpack("!H", p[6:8])[0]
    proto = p[9]
    pkt.ip_version = 4
    pkt.src_ip, pkt.dst_ip = ip_to_str(p[12:16]), ip_to_str(p[16:20])
    if total < ihl:
        pkt.warnings.append("ipv4_bad_total_length")
        total = len(p)
    end = min(total, len(p))
    if total > len(p):
        pkt.warnings.append("ipv4_truncated")
    if frag & 0x1FFF:  # non-first fragment: no L4 header available
        pkt.proto = "OTHER"
        pkt.warnings.append("ipv4_fragment")
        return pkt, None
    return _parse_l4(pkt, proto, p[ihl:end])


def _parse_ipv6(pkt: Packet, p: bytes) -> tuple[Packet | None, str | None]:
    if len(p) < 40:
        return None, "short_ipv6"
    if p[0] >> 4 != 6:
        return None, "bad_ipv6_version"
    plen = struct.unpack("!H", p[4:6])[0]
    nh = p[6]
    pkt.ip_version = 6
    pkt.src_ip, pkt.dst_ip = ip_to_str(p[8:24]), ip_to_str(p[24:40])
    off = 40
    for _ in range(8):  # walk a bounded number of extension headers
        if nh in (0, 43, 60):
            if len(p) < off + 8:
                return None, "short_ipv6_ext"
            nh, ln = p[off], p[off + 1]
            off += 8 + ln * 8
        elif nh == 44:
            if len(p) < off + 8:
                return None, "short_ipv6_ext"
            if struct.unpack("!H", p[off + 2 : off + 4])[0] >> 3:
                pkt.proto = "OTHER"
                pkt.warnings.append("ipv6_fragment")
                return pkt, None
            nh = p[off]
            off += 8
        elif nh == 51:
            if len(p) < off + 2:
                return None, "short_ipv6_ext"
            nh, ln = p[off], p[off + 1]
            off += (ln + 2) * 4
        else:
            break
    end = min(40 + plen, len(p)) if plen else len(p)
    if plen and 40 + plen > len(p):
        pkt.warnings.append("ipv6_truncated")
    return _parse_l4(pkt, nh, p[off:end])


def _parse_l4(pkt: Packet, proto: int, p: bytes) -> tuple[Packet | None, str | None]:
    if proto == 6:
        pkt.proto = "TCP"
        if len(p) < 20:
            pkt.warnings.append("truncated_tcp")
            if len(p) >= 4:
                pkt.src_port, pkt.dst_port = struct.unpack("!HH", p[:4])
            return pkt, None
        pkt.src_port, pkt.dst_port = struct.unpack("!HH", p[:4])
        pkt.tcp_flags = p[13]
        doff = (p[12] >> 4) * 4
        if 20 <= doff < len(p) and p[doff] == 0x16:  # a TLS handshake record: look for a ClientHello
            pkt.tls = parse_client_hello(p[doff:])
    elif proto == 17:
        pkt.proto = "UDP"
        if len(p) < 8:
            pkt.warnings.append("truncated_udp")
            if len(p) >= 4:
                pkt.src_port, pkt.dst_port = struct.unpack("!HH", p[:4])
            return pkt, None
        pkt.src_port, pkt.dst_port = struct.unpack("!HH", p[:4])
        if pkt.src_port == 53 or pkt.dst_port == 53:
            pkt.dns = parse_dns(p[8:])
            if pkt.dns is None:
                pkt.warnings.append("dns_unparseable")
        elif 67 in (pkt.src_port, pkt.dst_port) or 68 in (pkt.src_port, pkt.dst_port):
            pkt.dhcp = parse_dhcp(p[8:])
            if pkt.dhcp is None:
                pkt.warnings.append("dhcp_unparseable")
    elif proto == 1:
        pkt.proto = "ICMP"
        if len(p) >= 2:
            pkt.icmp_type = p[0]
        else:
            pkt.warnings.append("truncated_icmp")
    elif proto == 58:
        pkt.proto = "ICMPv6"
        if len(p) >= 2:
            pkt.icmp_type = p[0]
        else:
            pkt.warnings.append("truncated_icmp")
    else:
        pkt.proto = "OTHER"
    return pkt, None


def parse_stream(raws: Iterable[RawPacket], stats: ParseStats, source: str = "", iface: str = "", dedup_window: float = 0.001) -> Iterator[Packet]:
    """Parse a stream of raw packets, counting malformed/duplicate packets in ``stats``.

    Duplicate suppression drops byte-identical frames that arrive within ``dedup_window``
    seconds (typical for SPAN/mirror duplication); legitimate retransmissions are far
    apart in time and are kept.
    """
    recent: deque[tuple[int, float]] = deque(maxlen=64)
    for raw in raws:
        stats.total += 1
        key = hash(raw.data)
        if any(k == key and abs(raw.ts - t) <= dedup_window for k, t in recent):
            stats.duplicates += 1
            continue
        recent.append((key, raw.ts))
        pkt, reason = parse_frame(raw, source=source, iface=iface)
        if pkt is None:
            stats.malformed += 1
            if reason == "unsupported_linktype":
                stats.unsupported_linktype += 1
            stats.warnings[reason or "unknown"] += 1
            continue
        stats.parsed += 1
        for w in pkt.warnings:
            stats.warnings[w] += 1
        yield pkt
