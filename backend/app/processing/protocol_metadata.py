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


DHCP_MAGIC = b"\x63\x82\x53\x63"
DHCP_MESSAGE_TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}


def parse_dhcp(data: bytes) -> dict[str, Any] | None:
    """Parse the BOOTP/DHCP fixed header and the options NetShield's rules need.

    Returns None when the payload is not plausibly DHCP: too short for the fixed header, no magic cookie, an op that is
    neither BOOTREQUEST (1) nor BOOTREPLY (2), or no message-type option. Everything here is defensive - every read is
    bounds-checked, a truncated option ends the parse instead of raising, and the option walk is bounded by the payload
    length, so a malformed or hostile packet produces None or a partial result and never an exception.

    ``chaddr`` is the client hardware address as written in the fixed header (the first 6 bytes, an Ethernet MAC for
    htype 1). It is what the client claims, not a verified identity: a spoofed request can carry any MAC.
    """
    if len(data) < 240 or data[236:240] != DHCP_MAGIC:
        return None
    op = data[0]
    if op not in (1, 2):
        return None
    out: dict[str, Any] = {
        "op": op,
        "htype": data[1],
        "xid": struct.unpack("!I", data[4:8])[0],
        "ciaddr": ".".join(str(b) for b in data[12:16]),
        "yiaddr": ".".join(str(b) for b in data[16:20]),
        "chaddr": ":".join(f"{b:02x}" for b in data[28:34]),
        "msg_type": None,
        "msg_type_name": None,
        "server_id": None,
        "requested_ip": None,
        "lease_time": None,
    }
    i = 240
    while i < len(data):
        code = data[i]
        if code == 255:  # end
            break
        if code == 0:  # pad
            i += 1
            continue
        if i + 1 >= len(data):
            break
        ln = data[i + 1]
        val = data[i + 2 : i + 2 + ln]
        if len(val) != ln:  # truncated option: stop, keep what was parsed
            break
        if code == 53 and ln == 1:
            out["msg_type"] = val[0]
        elif code == 54 and ln == 4:
            out["server_id"] = ".".join(str(b) for b in val)
        elif code == 50 and ln == 4:
            out["requested_ip"] = ".".join(str(b) for b in val)
        elif code == 51 and ln == 4:
            out["lease_time"] = struct.unpack("!I", val)[0]
        i += 2 + ln
    if out["msg_type"] is None:
        return None
    out["msg_type_name"] = DHCP_MESSAGE_TYPES.get(out["msg_type"], f"type-{out['msg_type']}")
    return out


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
