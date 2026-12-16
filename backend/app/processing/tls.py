"""TLS ClientHello parsing and JA3 fingerprints.

JA3 (Salesforce, 2017): MD5 of ``SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats`` where each list is dash-joined decimals in the
order sent, GREASE values removed. Only a ClientHello that fits completely in one TCP segment is parsed (no stream reassembly): a hello split over
several segments, or sent over QUIC, is not fingerprinted. Parsing is defensive: any malformed input returns None, never raises.
The fingerprint identifies client *software/library behaviour*, not a person or a malicious intent; many different programs can share one JA3,
and one program changes JA3 across versions.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Any


def _grease(v: int) -> bool:
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def ja3_hash(s: str) -> str:
    return hashlib.md5(s.encode("ascii")).hexdigest()  # noqa: S324 - JA3 is defined as MD5; not used for security


def parse_client_hello(data: bytes) -> dict[str, Any] | None:
    """``data`` is the TCP payload. Returns {ja3, ja3_string, sni, version, alpn} or None."""
    try:
        if len(data) < 11 or data[0] != 0x16 or data[1] != 3 or data[5] != 1:
            return None
        rec_len = struct.unpack("!H", data[3:5])[0]
        body = data[5 : 5 + rec_len]
        if len(body) < 4 or body[0] != 1:
            return None
        hs_len = int.from_bytes(body[1:4], "big")
        hello = body[4 : 4 + hs_len]
        if len(hello) < hs_len or hs_len < 38:
            return None  # incomplete (split over segments) or too short
        version = struct.unpack("!H", hello[0:2])[0]
        off = 34
        sid = hello[off]
        off += 1 + sid
        cs_len = struct.unpack("!H", hello[off : off + 2])[0]
        off += 2
        if cs_len % 2 or off + cs_len > len(hello):
            return None
        ciphers = [c for c in struct.unpack(f"!{cs_len // 2}H", hello[off : off + cs_len]) if not _grease(c)]
        off += cs_len
        off += 1 + hello[off]  # compression methods
        exts: list[int] = []
        curves: list[int] = []
        pfmt: list[int] = []
        sni = ""
        alpn: list[str] = []
        if off + 2 <= len(hello):
            ext_total = struct.unpack("!H", hello[off : off + 2])[0]
            off += 2
            end = min(len(hello), off + ext_total)
            while off + 4 <= end:
                et, el = struct.unpack("!HH", hello[off : off + 4])
                ed = hello[off + 4 : off + 4 + el]
                off += 4 + el
                if len(ed) < el:
                    return None
                if _grease(et):
                    continue
                exts.append(et)
                if et == 0 and len(ed) >= 5 and ed[2] == 0:  # server_name: list length(2), type(1)=host_name, name length(2)
                    nl = struct.unpack("!H", ed[3:5])[0]
                    sni = ed[5 : 5 + nl].decode("ascii", "replace").lower()
                    sni = "".join(ch for ch in sni if ch.isprintable())[:253]
                elif et == 10 and len(ed) >= 2:
                    n = struct.unpack("!H", ed[:2])[0]
                    curves = [c for c in struct.unpack(f"!{n // 2}H", ed[2 : 2 + n - n % 2]) if not _grease(c)]
                elif et == 11 and len(ed) >= 1:
                    pfmt = list(ed[1 : 1 + ed[0]])
                elif et == 16 and len(ed) >= 2:
                    p, n = 2, struct.unpack("!H", ed[:2])[0]
                    while p < 2 + n and p < len(ed):
                        ln = ed[p]
                        alpn.append(ed[p + 1 : p + 1 + ln].decode("ascii", "replace")[:20])
                        p += 1 + ln
        j = ",".join([str(version), "-".join(map(str, ciphers)), "-".join(map(str, exts)), "-".join(map(str, curves)), "-".join(map(str, pfmt))])
        return {"ja3": ja3_hash(j), "ja3_string": j, "sni": sni, "version": version, "alpn": alpn[:4]}
    except (struct.error, IndexError, ValueError):
        return None
