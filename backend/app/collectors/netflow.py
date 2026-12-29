"""NetFlow v5 datagrams, mapped onto the same flow model as a capture.

A flow exporter does not send packets, it sends **records**: byte counts, packet counts, ports, flags and two uptime
timestamps. This turns those into the same normalised flow records the Suricata and Zeek paths produce, so the analysis,
the capability rules and the provenance all behave the same way.

Three things are deliberate:

* **The timestamps are relative to the exporter's own uptime.** ``First`` and ``Last`` are milliseconds since the exporter
  booted, so the absolute time is ``unix_secs - (sys_uptime - First)/1000``. Reading them as epoch seconds would put every
  flow in 1970 and produce a capture that looks fine and means nothing.
* **A record that cannot be mapped is counted, never invented.** A datagram that is not v5, a header whose count does not
  match the bytes, a record with a zero or unparseable address: each is returned with a reason. NetFlow v9 and IPFIX are
  read in the second half of this module, where a data set with no template is refused rather than guessed at.
* **Provenance is the exporter's.** ``origin`` is ``netflow`` and the record says so, because nobody observed these packets;
  a router counted them.
"""
from __future__ import annotations

import ipaddress
import struct
import threading
import time
from typing import Any

from .eve_flows import FlowParseResult

V5_HEADER = struct.Struct("!HHIIIIBBH")  # 24 bytes
V5_RECORD = struct.Struct("!IIIHHIIIIHHBBBBHHBBH")  # 48 bytes
TCP_FLAG_BITS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08, "A": 0x10, "U": 0x20}


def _addr(raw: int) -> str | None:
    try:
        ip = str(ipaddress.IPv4Address(raw))
    except (ipaddress.AddressValueError, ValueError):
        return None
    return None if ip == "0.0.0.0" else ip


def _flags(byte: int) -> int:
    """NetFlow's tcp_flags byte into the bit layout the flow model uses (FIN, SYN, RST, PSH, ACK)."""
    out = 0
    if byte & 0x01:
        out |= TCP_FLAG_BITS["F"]
    if byte & 0x02:
        out |= TCP_FLAG_BITS["S"]
    if byte & 0x04:
        out |= TCP_FLAG_BITS["R"]
    if byte & 0x08:
        out |= TCP_FLAG_BITS["P"]
    if byte & 0x10:
        out |= TCP_FLAG_BITS["A"]
    return out


def parse_v5(datagram: bytes, exporter: str = "") -> FlowParseResult:
    """Parse one NetFlow v5 datagram. Another version is refused with a reason, not misread as v5."""
    res = FlowParseResult()
    res.lines = 0
    if len(datagram) < V5_HEADER.size:
        res.unmapped.append({"line": 0, "event_type": "netflow", "reason": "short_datagram",
                             "raw": f"{len(datagram)} bytes from {exporter or 'unknown exporter'}"})
        return res
    version, count, sys_uptime, unix_secs, _nsecs, _seq, _engine_type, _engine_id, _sampling = V5_HEADER.unpack_from(datagram, 0)
    if version != 5:
        res.unmapped.append({"line": 0, "event_type": f"netflow_v{version}",
                             "reason": f"unsupported_version:{version}",
                             "raw": (f"version {version} is not v5; parse_any routes v9 and IPFIX to their own parsers, "
                                     f"so datagram from {exporter or 'unknown exporter'} was not read")})
        return res
    need = V5_HEADER.size + count * V5_RECORD.size
    if len(datagram) < need:
        res.unmapped.append({"line": 0, "event_type": "netflow_v5", "reason": "truncated_datagram",
                             "raw": f"header says {count} records ({need} bytes), datagram has {len(datagram)}"})
        count = max(0, (len(datagram) - V5_HEADER.size) // V5_RECORD.size)
    for i in range(count):
        res.lines += 1
        off = V5_HEADER.size + i * V5_RECORD.size
        (src, dst, _nexthop, _in, _out, pkts, octets, first, last, sport, dport, _pad1, tcp_flags, proto, _tos,
         _src_as, _dst_as, _src_mask, _dst_mask, _pad2) = V5_RECORD.unpack_from(datagram, off)
        src_ip, dst_ip = _addr(src), _addr(dst)
        if not src_ip or not dst_ip:
            res.unmapped.append({"line": i + 1, "event_type": "netflow_v5", "reason": "no_source_or_destination_ip",
                                 "raw": f"record {i + 1}: src {src}, dst {dst}"})
            continue
        # uptime-relative milliseconds -> absolute seconds on the exporter's clock
        first_ts = float(unix_secs) - max(0, sys_uptime - first) / 1000.0
        last_ts = float(unix_secs) - max(0, sys_uptime - last) / 1000.0
        if last_ts < first_ts:
            first_ts, last_ts = last_ts, first_ts
        name = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp6"}.get(int(proto), str(proto))
        res.flows.append({
            "src_ip": src_ip, "dst_ip": dst_ip, "src_port": int(sport) or None, "dst_port": int(dport) or None,
            "proto": name, "app_proto": None, "first_seen": first_ts, "last_seen": last_ts,
            "packets_fwd": int(pkts), "packets_rev": 0, "bytes_fwd": int(octets), "bytes_rev": 0,
            "tcp_flags": f"{_flags(int(tcp_flags)):02x}",
            "state": _tcp_state(_flags(int(tcp_flags)), int(pkts)) if int(proto) == 6 else "",
            "origin": "netflow",
        })
    return res


def _tcp_state(flags: int, packets: int) -> str:
    """A v5 record has no connection state, so the flags decide what can honestly be said about it."""
    if flags & TCP_FLAG_BITS["R"]:
        return "reset"
    if flags & TCP_FLAG_BITS["S"] and not flags & TCP_FLAG_BITS["A"]:
        return "attempt"  # a SYN with no SYN-ACK seen in this record
    if packets:
        return "established" if flags & TCP_FLAG_BITS["A"] else "unidirectional"
    return ""


# ---------------------------------------------------------------- templates: v9 and IPFIX
# v9 and IPFIX do not describe their records in the header. They send a *template* - the field list for a template id -
# in its own flowset, and then data flowsets that refer to it. So the parser has to remember templates per exporter,
# which is the whole difference between reading these protocols and guessing at them.
V9_HEADER = struct.Struct("!HHIIII")      # version, count, sysUpTime, unix_secs, sequence, source_id
IPFIX_HEADER = struct.Struct("!HHIII")    # version, length, export_time, sequence, observation_domain_id
SET_HEADER = struct.Struct("!HH")         # set/flowset id, length

# field types this build reads; anything else is skipped by its declared length rather than misread
BYTES_FIELDS = {1: "bytes"}            # IN_BYTES / octetDeltaCount
PACKETS_FIELDS = {2: "packets"}        # IN_PKTS / packetDeltaCount
PROTO_FIELDS = {4: "proto"}            # PROTOCOL
FLAGS_FIELDS = {6: "tcp_flags"}        # TCP_FLAGS
SPORT_FIELDS = {7: "src_port"}         # L4_SRC_PORT
DPORT_FIELDS = {11: "dst_port"}        # L4_DST_PORT
SRC4_FIELDS = {8: "src4"}              # IPV4_SRC_ADDR
DST4_FIELDS = {12: "dst4"}             # IPV4_DST_ADDR
SRC6_FIELDS = {27: "src6"}             # IPV6_SRC_ADDR
DST6_FIELDS = {28: "dst6"}             # IPV6_DST_ADDR
SAMPLING_FIELDS = {34: "sampling"}     # SAMPLING_INTERVAL
V9_FIRST, V9_LAST = 22, 21             # FIRST_SWITCHED / LAST_SWITCHED: milliseconds since the exporter booted
IPFIX_FIRST_S, IPFIX_LAST_S = 150, 151  # flowStartSeconds / flowEndSeconds
IPFIX_FIRST_MS, IPFIX_LAST_MS = 152, 153  # flowStartMilliseconds / flowEndMilliseconds
MAX_FIELDS = 128                       # a template that claims more fields than this is refused, not allocated
MAX_TEMPLATES = 4096
TEMPLATE_TTL = 1800.0


class Template:
    """One template: an ordered field list. ``scope`` is the number of leading scope fields in an IPFIX option set."""

    __slots__ = ("fields", "options", "scope")

    def __init__(self, fields: list[tuple[int, int, int]], options: bool = False, scope: int = 0):
        self.fields = fields
        self.options = options
        self.scope = scope

    @property
    def record_length(self) -> int:
        return sum(length for _t, length, _e in self.fields)


class TemplateCache:
    """Per-exporter template state, bounded and expiring.

    An unauthenticated UDP port that can grow a dictionary without limit is the bug this class exists to avoid: the
    cache holds at most ``max_templates`` entries, drops the oldest when it is full, and forgets a template after
    ``ttl_seconds``. Templates are keyed by (exporter address, source id) as well as template id, so one exporter's
    template 256 is never used to read another's data.
    """

    def __init__(self, max_templates: int = MAX_TEMPLATES, ttl_seconds: float = TEMPLATE_TTL):
        self.max_templates = max(1, int(max_templates))
        self.ttl = float(ttl_seconds)
        self._lock = threading.Lock()
        self._templates: dict[tuple[str, int, int], tuple[Template, float]] = {}
        self._sampling: dict[tuple[str, int], int] = {}
        self.stats = {"stored": 0, "evicted": 0, "expired": 0, "redefined": 0, "refused": 0}

    def put(self, exporter: str, source_id: int, template_id: int, template: Template, now: float | None = None) -> None:
        now = time.time() if now is None else now
        if template_id < 256 or not template.fields:
            # ids below 256 are reserved for the sets themselves (v9 flowset ids 0/1, IPFIX set ids 2/3)
            self.stats["refused"] += 1
            return
        with self._lock:
            key = (exporter, int(source_id), int(template_id))
            if key in self._templates:
                self.stats["redefined"] += 1
            while len(self._templates) >= self.max_templates:
                oldest = min(self._templates, key=lambda k: self._templates[k][1])
                self._templates.pop(oldest, None)
                self.stats["evicted"] += 1
            self._templates[key] = (template, now)
            self.stats["stored"] += 1

    def get(self, exporter: str, source_id: int, template_id: int, now: float | None = None) -> Template | None:
        now = time.time() if now is None else now
        key = (exporter, int(source_id), int(template_id))
        with self._lock:
            entry = self._templates.get(key)
            if entry is None:
                return None
            template, stored_at = entry
            if now - stored_at > self.ttl:
                self._templates.pop(key, None)
                self.stats["expired"] += 1
                return None
            return template

    def set_sampling(self, exporter: str, source_id: int, interval: int) -> None:
        with self._lock:
            self._sampling[(exporter, int(source_id))] = int(interval)

    def sampling(self, exporter: str, source_id: int) -> int | None:
        with self._lock:
            return self._sampling.get((exporter, int(source_id)))

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {"templates": len(self._templates), "max_templates": self.max_templates, "ttl_seconds": self.ttl,
                    **self.stats}


def _uint(raw: bytes) -> int:
    return int.from_bytes(raw, "big", signed=False)


def _read_field_values(record: bytes, template: Template) -> tuple[dict[str, Any], list[int], list[int]]:
    """Walk the record by the template's declared lengths. Unknown fields are skipped by length, never guessed at."""
    values: dict[str, Any] = {}
    first: list[int] = []
    last: list[int] = []
    off = 0
    for field_type, length, _enterprise in template.fields:
        chunk = record[off:off + length]
        off += length
        if len(chunk) < length:
            break
        if field_type in BYTES_FIELDS:
            values["bytes"] = _uint(chunk)
        elif field_type in PACKETS_FIELDS:
            values["packets"] = _uint(chunk)
        elif field_type in PROTO_FIELDS:
            values["proto"] = _uint(chunk)
        elif field_type in FLAGS_FIELDS:
            values["tcp_flags"] = _uint(chunk)
        elif field_type in SPORT_FIELDS:
            values["src_port"] = _uint(chunk)
        elif field_type in DPORT_FIELDS:
            values["dst_port"] = _uint(chunk)
        elif field_type in SRC4_FIELDS and length == 4:
            values["src4"] = str(ipaddress.IPv4Address(chunk))
        elif field_type in DST4_FIELDS and length == 4:
            values["dst4"] = str(ipaddress.IPv4Address(chunk))
        elif field_type in SRC6_FIELDS and length == 16:
            values["src6"] = str(ipaddress.IPv6Address(chunk))
        elif field_type in DST6_FIELDS and length == 16:
            values["dst6"] = str(ipaddress.IPv6Address(chunk))
        elif field_type in SAMPLING_FIELDS:
            values["sampling"] = _uint(chunk)
        elif field_type in (V9_FIRST, IPFIX_FIRST_S, IPFIX_FIRST_MS):
            first.append(_uint(chunk))
            values.setdefault("first_kind", "uptime" if field_type == V9_FIRST else ("s" if field_type == IPFIX_FIRST_S else "ms"))
        elif field_type in (V9_LAST, IPFIX_LAST_S, IPFIX_LAST_MS):
            last.append(_uint(chunk))
    values["_first"] = first
    values["_last"] = last
    return values, first, last


def _parse_template_fields(data: bytes, enterprise_bit: bool, offset: int = 0) -> tuple[list[tuple[int, int, int]], int]:
    """(field_type, length, enterprise_id) triples. IPFIX sets the top bit of a field type and appends the enterprise."""
    fields: list[tuple[int, int, int]] = []
    off = offset
    while off + 4 <= len(data) and len(fields) < MAX_FIELDS:
        raw_type, length = struct.unpack_from("!HH", data, off)
        off += 4
        enterprise = 0
        if enterprise_bit and raw_type & 0x8000:
            raw_type &= 0x7FFF
            if off + 4 > len(data):
                break
            enterprise = struct.unpack_from("!I", data, off)[0]
            off += 4
        fields.append((raw_type, length, enterprise))
    return fields, off


def _flow_from_values(values: dict[str, Any], first_ts: float, last_ts: float, sampling: int | None) -> dict[str, Any] | None:
    src = values.get("src4") or values.get("src6")
    dst = values.get("dst4") or values.get("dst6")
    if not src or not dst or src == "0.0.0.0" or dst == "0.0.0.0":
        return None
    if last_ts < first_ts:
        first_ts, last_ts = last_ts, first_ts
    proto = int(values.get("proto") or 0)
    name = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp6"}.get(proto, str(proto))
    flags = int(values.get("tcp_flags") or 0)
    flow = {
        "src_ip": src, "dst_ip": dst, "src_port": int(values.get("src_port") or 0) or None,
        "dst_port": int(values.get("dst_port") or 0) or None, "proto": name, "app_proto": None,
        "first_seen": first_ts, "last_seen": last_ts, "packets_fwd": int(values.get("packets") or 0), "packets_rev": 0,
        "bytes_fwd": int(values.get("bytes") or 0), "bytes_rev": 0, "tcp_flags": f"{_flags(flags):02x}",
        "state": _tcp_state(_flags(flags), int(values.get("packets") or 0)) if proto == 6 else "",
        "origin": values.get("_origin", "netflow"),
    }
    if sampling and sampling > 1:
        # recorded, not applied: multiplying a sampled count invents traffic that was never counted
        flow["sampling_interval"] = int(sampling)
    return flow


def parse_v9(datagram: bytes, cache: TemplateCache, exporter: str = "") -> FlowParseResult:
    """One NetFlow v9 datagram: template flowsets are stored, data flowsets are decoded against the stored templates."""
    res = FlowParseResult()
    res.lines = 0
    if len(datagram) < V9_HEADER.size:
        res.unmapped.append({"line": 0, "event_type": "netflow", "reason": "short_datagram",
                             "raw": f"{len(datagram)} bytes from {exporter or 'unknown exporter'}"})
        return res
    _version, count, sys_uptime, unix_secs, _seq, source_id = V9_HEADER.unpack_from(datagram, 0)
    off = V9_HEADER.size
    sets = 0
    while off + SET_HEADER.size <= len(datagram) and sets < max(1, count):
        set_id, length = SET_HEADER.unpack_from(datagram, off)
        if length < SET_HEADER.size or off + length > len(datagram):
            res.unmapped.append({"line": 0, "event_type": "netflow_v9", "reason": "truncated_set",
                                 "raw": f"set {set_id} claims {length} bytes, {len(datagram) - off} remain"})
            break
        body = datagram[off + SET_HEADER.size:off + length]
        off += length
        sets += 1
        if set_id == 0:  # template flowset
            p = 0
            while p + 4 <= len(body):
                template_id, field_count = struct.unpack_from("!HH", body, p)
                p += 4
                if field_count > MAX_FIELDS or p + field_count * 4 > len(body):
                    res.unmapped.append({"line": 0, "event_type": "netflow_v9", "reason": "bad_template",
                                         "raw": f"template {template_id} claims {field_count} fields"})
                    break
                fields, _ = _parse_template_fields(body[p:p + field_count * 4], enterprise_bit=False)
                p += field_count * 4
                cache.put(exporter, source_id, template_id, Template(fields))
        elif set_id == 1:  # options template flowset
            p = 0
            while p + 6 <= len(body):
                template_id, scope_len, option_len = struct.unpack_from("!HHH", body, p)
                p += 6
                total = scope_len + option_len
                if total <= 0 or p + total > len(body):
                    res.unmapped.append({"line": 0, "event_type": "netflow_v9", "reason": "bad_template",
                                         "raw": f"options template {template_id} claims {total} bytes"})
                    break
                fields, _ = _parse_template_fields(body[p:p + total], enterprise_bit=False)
                p += total
                cache.put(exporter, source_id, template_id, Template(fields, options=True, scope=scope_len // 4))
        elif set_id >= 256:  # data flowset
            template = cache.get(exporter, source_id, set_id)
            if template is None:
                res.unmapped.append({"line": 0, "event_type": "netflow_v9", "reason": "unknown_template",
                                     "raw": f"data for template {set_id} from {exporter or 'unknown exporter'} arrived "
                                            "before its template; the datagram was not read rather than guessed at"})
                continue
            if template.options:
                _apply_options(res, body, template, cache, exporter, source_id)
                continue
            size = template.record_length
            if size <= 0:
                continue
            for i in range(0, len(body) - size + 1, size):
                res.lines += 1
                values, first, last = _read_field_values(body[i:i + size], template)
                if not first or not last:
                    res.unmapped.append({"line": res.lines, "event_type": "netflow_v9", "reason": "no_timestamp",
                                         "raw": f"template {set_id} carries no first/last switched field"})
                    continue
                first_ts = float(unix_secs) - max(0, sys_uptime - first[-1]) / 1000.0
                last_ts = float(unix_secs) - max(0, sys_uptime - last[-1]) / 1000.0
                values["_origin"] = "netflow"
                flow = _flow_from_values(values, first_ts, last_ts, cache.sampling(exporter, source_id))
                if flow is None:
                    res.unmapped.append({"line": res.lines, "event_type": "netflow_v9",
                                         "reason": "no_source_or_destination_ip",
                                         "raw": f"record {res.lines} of template {set_id}"})
                    continue
                res.flows.append(flow)
        else:
            res.unmapped.append({"line": 0, "event_type": "netflow_v9", "reason": f"unsupported_flowset:{set_id}",
                                 "raw": "flowset ids 2-255 are reserved and carry nothing this build reads"})
    return res


def _apply_options(res: FlowParseResult, body: bytes, template: Template, cache: TemplateCache, exporter: str,
                   source_id: int) -> None:
    """An options data record: this build reads the sampling interval from it and ignores the rest."""
    size = template.record_length
    if size <= 0:
        return
    for i in range(0, len(body) - size + 1, size):
        values, _first, _last = _read_field_values(body[i:i + size], template)
        if "sampling" in values and int(values["sampling"]) > 0:
            cache.set_sampling(exporter, source_id, int(values["sampling"]))
        res.lines += 1


def parse_ipfix(datagram: bytes, cache: TemplateCache, exporter: str = "") -> FlowParseResult:
    """One IPFIX datagram (RFC 7011). Templates carry an enterprise bit; timestamps are absolute, not uptime-relative."""
    res = FlowParseResult()
    res.lines = 0
    if len(datagram) < IPFIX_HEADER.size:
        res.unmapped.append({"line": 0, "event_type": "ipfix", "reason": "short_datagram",
                             "raw": f"{len(datagram)} bytes from {exporter or 'unknown exporter'}"})
        return res
    _version, length, export_time, _seq, domain = IPFIX_HEADER.unpack_from(datagram, 0)
    end = min(len(datagram), length) if length >= IPFIX_HEADER.size else len(datagram)
    if length and length != len(datagram):
        res.unmapped.append({"line": 0, "event_type": "ipfix", "reason": "length_mismatch",
                             "raw": f"header says {length} bytes, datagram has {len(datagram)}; read {end - IPFIX_HEADER.size} of the body"})
    off = IPFIX_HEADER.size
    while off + SET_HEADER.size <= end:
        set_id, set_len = SET_HEADER.unpack_from(datagram, off)
        if set_len < SET_HEADER.size or off + set_len > end:
            res.unmapped.append({"line": 0, "event_type": "ipfix", "reason": "truncated_set",
                                 "raw": f"set {set_id} claims {set_len} bytes, {end - off} remain"})
            break
        body = datagram[off + SET_HEADER.size:off + set_len]
        off += set_len
        if set_id == 2:  # template set
            p = 0
            while p + 4 <= len(body):
                template_id, field_count = struct.unpack_from("!HH", body, p)
                p += 4
                if field_count > MAX_FIELDS:
                    res.unmapped.append({"line": 0, "event_type": "ipfix", "reason": "bad_template",
                                         "raw": f"template {template_id} claims {field_count} fields"})
                    break
                fields, used = _parse_template_fields(body[p:], enterprise_bit=True, offset=0)
                fields = fields[:field_count]
                p += sum(4 + (4 if ent else 0) for _t, _l, ent in fields)
                del used
                cache.put(exporter, domain, template_id, Template(fields))
        elif set_id == 3:  # options template set
            p = 0
            while p + 6 <= len(body):
                template_id, field_count, scope_count = struct.unpack_from("!HHH", body, p)
                p += 6
                fields, used = _parse_template_fields(body[p:], enterprise_bit=True)
                fields = fields[:field_count]
                p += sum(4 + (4 if ent else 0) for _t, _l, ent in fields)
                del used
                cache.put(exporter, domain, template_id, Template(fields, options=True, scope=scope_count))
        elif set_id >= 256:  # data set
            template = cache.get(exporter, domain, set_id)
            if template is None:
                res.unmapped.append({"line": 0, "event_type": "ipfix", "reason": "unknown_template",
                                     "raw": f"data for template {set_id} from {exporter or 'unknown exporter'} arrived "
                                            "before its template; the datagram was not read rather than guessed at"})
                continue
            if template.options:
                _apply_options(res, body, template, cache, exporter, domain)
                continue
            size = template.record_length
            if size <= 0:
                continue
            for i in range(0, len(body) - size + 1, size):
                res.lines += 1
                values, first, last = _read_field_values(body[i:i + size], template)
                kind = values.get("first_kind")
                if not first or not last or kind is None:
                    res.unmapped.append({"line": res.lines, "event_type": "ipfix", "reason": "no_timestamp",
                                         "raw": f"template {set_id} carries no absolute start/end time field"})
                    continue
                scale = 1.0 if kind == "s" else 1000.0
                first_ts, last_ts = first[-1] / scale, last[-1] / scale
                values["_origin"] = "ipfix"
                flow = _flow_from_values(values, first_ts, last_ts, cache.sampling(exporter, domain))
                if flow is None:
                    res.unmapped.append({"line": res.lines, "event_type": "ipfix", "reason": "no_source_or_destination_ip",
                                         "raw": f"record {res.lines} of template {set_id}"})
                    continue
                res.flows.append(flow)
        elif set_id == 1:
            res.unmapped.append({"line": 0, "event_type": "ipfix", "reason": "options_template_missing",
                                 "raw": "set 1 is not used by IPFIX (templates are set 2 and 3)"})
        else:
            res.unmapped.append({"line": 0, "event_type": "ipfix", "reason": f"unsupported_set:{set_id}",
                                 "raw": "set ids 0 and 4-255 carry nothing this build reads"})
    return res


def parse_any(datagram: bytes, cache: TemplateCache, exporter: str = "") -> FlowParseResult:
    """Read whatever version arrived. v5 needs no state; v9 and IPFIX are read against the cache."""
    if len(datagram) < 2:
        res = FlowParseResult()
        res.lines = 0
        res.unmapped.append({"line": 0, "event_type": "netflow", "reason": "short_datagram",
                             "raw": f"{len(datagram)} bytes from {exporter or 'unknown exporter'}"})
        return res
    version = struct.unpack_from("!H", datagram, 0)[0]
    if version == 5:
        return parse_v5(datagram, exporter)
    if version == 9:
        return parse_v9(datagram, cache, exporter)
    if version == 10:
        return parse_ipfix(datagram, cache, exporter)
    res = FlowParseResult()
    res.lines = 0
    res.unmapped.append({"line": 0, "event_type": f"netflow_v{version}", "reason": f"unsupported_version:{version}",
                         "raw": f"datagram from {exporter or 'unknown exporter'} was not read"})
    return res
