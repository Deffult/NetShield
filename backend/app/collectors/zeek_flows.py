"""Zeek ``conn.log`` records, mapped onto the same flow model as our own captures and as Suricata's flows.

The column order is **declared by the log's own header** (``#fields``), and the separator by ``#separator``. Zeek writes
both by default; some tools strip the header lines, and then the columns cannot be identified. This module refuses such a
file instead of guessing: a wrong guess would silently mislabel every column - every byte count read as a port, every
timestamp read as an address - and a capture that looks fine and means nothing is worse than a refusal.

Events that cannot be mapped are kept, the same way ``eve_flows`` keeps them: a non-flow line, a row with the wrong number
of columns, a row with no address or no timestamp, and a value the model has no place for. The result reports the counts by
reason so an ingest's own quality is visible.

Everything here is text a remote network produced: values are reduced to printable text with a length limit, addresses are
validated, ports and counters are range-checked, and unknown columns are dropped.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from .eve_flows import MAX_EVENTS, MAX_RAW, FlowParseResult, _txt

# Zeek's conn_state values, mapped to the states the flow model knows. 'S0' is a connection attempt that got no reply,
# which is what makes a scan visible; 'REJ' is a rejection (RST). Anything else is left 'unknown' rather than invented.
CONN_STATE = {"S0": "new", "S1": "established", "SF": "established", "REJ": "rejected", "RSTO": "reset",
              "RSTR": "reset", "RSTOS0": "reset", "RSTRH": "reset", "SH": "unknown", "SHR": "unknown", "OTH": "unknown"}


def _ip(v: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _num(v: Any) -> float | None:
    t = str(v).strip()
    if t in ("", "-", "(empty)"):
        return None
    try:
        return float(t)
    except ValueError:
        return None


def _int(v: Any) -> int | None:
    f = _num(v)
    return None if f is None or f < 0 else int(f)


def _port(v: Any) -> int | None:
    n = _int(v)
    return n if n is not None and 0 <= n <= 65535 else None


def _separator(raw: str) -> str:
    """``#separator \\x09`` means a tab; Zeek writes the escape, not the character."""
    t = raw.strip()
    if t in ("\\x09", "\\t", "\t"):
        return "\t"
    return t or "\t"


def parse_conn_log(text: str, *, max_events: int = MAX_EVENTS) -> FlowParseResult:
    """Parse Zeek ``conn.log`` text. ``header_missing`` is set (and no flows are produced) when ``#fields`` is absent."""
    res = FlowParseResult()
    sep, fields = "\t", []
    for raw_line in text.splitlines():
        line = raw_line.rstrip("\r")
        if not line.strip():
            continue
        if line.startswith("#"):
            if line.startswith("#separator"):
                sep = _separator(line.split(None, 1)[1] if len(line.split(None, 1)) > 1 else "")
            elif line.startswith("#fields"):
                parts = line.split(None, 1)
                fields = parts[1].split(sep) if len(parts) > 1 else []
                fields = [f.strip() for f in fields if f.strip()]
            continue
        if not fields:
            # data before any header: the columns cannot be identified, so this is a refusal, not a guess
            res.header_missing = True
            res.header_note = ("no #fields header: the column order is unknown, and guessing it would mislabel every "
                               "field. Send the header lines Zeek writes (#separator, #fields) or the file as Zeek wrote it.")
            return res
        if res.lines >= max_events:
            res.truncated = True
            break
        res.lines += 1
        parts = line.split(sep)
        if len(parts) != len(fields):
            res.unmapped.append({"line": res.lines, "event_type": "conn", "reason": "field_count_mismatch",
                                 "raw": line[:MAX_RAW]})
            continue
        row = dict(zip(fields, parts))
        src, dst = _ip(row.get("id.orig_h")), _ip(row.get("id.resp_h"))
        if not src or not dst:
            res.unmapped.append({"line": res.lines, "event_type": "conn", "reason": "no_source_or_destination_ip",
                                 "raw": line[:MAX_RAW]})
            continue
        start = _num(row.get("ts"))
        if start is None:
            res.unmapped.append({"line": res.lines, "event_type": "conn", "reason": "no_timestamp", "raw": line[:MAX_RAW]})
            continue
        duration = _num(row.get("duration")) or 0.0
        pkts_fwd, pkts_rev = _int(row.get("orig_pkts")), _int(row.get("resp_pkts"))
        bytes_fwd, bytes_rev = _int(row.get("orig_bytes")), _int(row.get("resp_bytes"))
        missing = any(v is None for v in (pkts_fwd, pkts_rev, bytes_fwd, bytes_rev))
        if missing:
            res.missing_counters += 1
        service = _txt(row.get("service"), 40).strip()
        res.flows.append({
            "src_ip": src, "dst_ip": dst,
            "src_port": _port(row.get("id.orig_p")), "dst_port": _port(row.get("id.resp_p")),
            "proto": _txt(row.get("proto"), 12).strip().lower() or "unknown",
            "app_proto": None if service in ("", "-") else service,
            "first_seen": start, "last_seen": start + max(0.0, duration),
            "packets_fwd": pkts_fwd or 0, "packets_rev": pkts_rev or 0,
            "bytes_fwd": bytes_fwd or 0, "bytes_rev": bytes_rev or 0,
            "tcp_flags": "", "state": CONN_STATE.get(_txt(row.get("conn_state"), 12).strip(), ""),
            "origin": "zeek",
        })
    return res
