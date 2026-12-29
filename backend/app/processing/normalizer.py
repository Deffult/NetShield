"""Normalised packet model shared by PCAP and live capture paths."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

TCP_FLAG_BITS = [(0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"), (0x10, "A"), (0x20, "U"), (0x40, "E"), (0x80, "C")]


@dataclass(slots=True)
class Packet:
    ts: float
    length: int
    proto: str  # TCP, UDP, ICMP, ICMPv6, ARP, OTHER
    ip_version: int = 0
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: int = 0
    src_mac: str | None = None
    dst_mac: str | None = None
    icmp_type: int | None = None
    dns: dict[str, Any] | None = None
    dhcp: dict[str, Any] | None = None  # parsed BOOTP/DHCP header and options (ports 67/68 only)
    arp: dict[str, Any] | None = None
    tls: dict[str, Any] | None = None  # parsed ClientHello (ja3, sni) when this TCP segment carries one
    iface: str = ""
    source: str = ""
    warnings: list[str] = field(default_factory=list)


def flags_to_str(flags: int) -> str:
    return "".join(ch for bit, ch in TCP_FLAG_BITS if flags & bit)


def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


@lru_cache(maxsize=65536)
def _ip_norm(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


def ip_to_str(raw: bytes) -> str:
    """Canonical (compressed, lowercase) IP string. ``raw`` must be 4 or 16 bytes."""
    return _ip_norm(bytes(raw))


_INTERNAL_V4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8")]
_INTERNAL_V6 = [ipaddress.ip_network(n) for n in ("fc00::/7", "fe80::/10", "::1/128")]


@lru_cache(maxsize=65536)
def ip_scope(ip: str) -> str:
    """'internal' (RFC1918/loopback/link-local/ULA), 'multicast', 'broadcast', or 'external'."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if a.is_multicast:
        return "multicast"
    if a.version == 4 and ip in ("255.255.255.255",):
        return "broadcast"
    nets = _INTERNAL_V4 if a.version == 4 else _INTERNAL_V6
    if any(a in n for n in nets):
        return "internal"
    if a.version == 4 and ip.endswith(".255"):
        return "broadcast"
    if a.is_unspecified:
        return "unknown"
    return "external"
