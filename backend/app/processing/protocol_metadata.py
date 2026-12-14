"""Protocol metadata helpers: DNS header/question parsing and well-known port labels."""
from __future__ import annotations

import struct
from typing import Any

WELL_KNOWN = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 137: "NETBIOS", 138: "NETBIOS", 139: "NETBIOS", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 514: "SYSLOG", 587: "SMTP", 636: "LDAPS", 853: "DNS-over-TLS", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1900: "SSDP", 3306: "MYSQL", 3389: "RDP", 5353: "MDNS", 5432: "POSTGRES", 5900: "VNC", 8080: "HTTP-ALT", 8443: "HTTPS-ALT",
}


def app_proto(proto: str, sport: int | None, dport: int | None) -> str:
    if proto not in ("TCP", "UDP"):
        return ""
    for p in (dport, sport):
        if p is not None and p in WELL_KNOWN:
            return WELL_KNOWN[p]
    return ""


def parse_dns(data: bytes) -> dict[str, Any] | None:
    """Parse the DNS header and first question. Returns None if not plausibly DNS.

    Defensive: bounded label count, compression-pointer loop protection, no exceptions.
    """
    if len(data) < 12:
        return None
    tid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    opcode = (flags >> 11) & 0xF
    if opcode > 5 or qd > 16 or qd == 0:
        return None
    qr = bool(flags & 0x8000)
    rcode = flags & 0xF
    name, off = _read_name(data, 12)
    if name is None or off + 4 > len(data):
        return None
    qtype, _qclass = struct.unpack("!HH", data[off : off + 4])
    return {"id": tid, "qr": qr, "rcode": rcode, "qname": name.lower(), "qtype": qtype, "qd": qd, "an": an}


def _read_name(data: bytes, off: int) -> tuple[str | None, int]:
    labels: list[str] = []
    jumped = False
    end = off
    hops = 0
    total = 0
    while True:
        if off >= len(data) or hops > 16 or len(labels) > 127:
            return None, off
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(data):
                return None, off
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            hops += 1
            if ptr >= len(data):
                return None, off
            off = ptr
            continue
        if ln & 0xC0:
            return None, off
        off += 1
        if off + ln > len(data):
            return None, off
        total += ln + 1
        if total > 255:
            return None, off
        labels.append(data[off : off + ln].decode("ascii", errors="replace"))
        off += ln
    if not jumped:
        end = off
    return ".".join(labels), end
