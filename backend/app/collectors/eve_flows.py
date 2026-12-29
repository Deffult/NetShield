"""Suricata ``eve.json`` flow records, mapped onto the same flow model as our own captures.

This is the *flow* half of EVE. Alerts are handled by ``external_alerts.parse``; this module turns ``event_type: flow``
records (and the flow fields of an ``alert`` record, which carries the same ``flow`` block) into rows that fit the
``flows`` table, so a Suricata sensor's view of a network can be analysed as a capture source rather than only attached
as alerts.

**What happens to an event that does not fit the flow model.** Three choices existed: drop it silently, refuse the whole
batch, or keep it. This keeps it. Every event that cannot be mapped is returned in ``unmapped`` with its line number, its
``event_type`` and a reason, and the caller is expected to store those and report the counts. The reasons:

* the event is not a flow at all (``dns``, ``http``, ``tls``, ``stats``, ...) - those are not flows and inventing one
  would be a lie about the sensor;
* it is a flow but a field the flow model requires is missing or invalid (no source or destination IP, no timestamp);
* the line is not JSON.

Dropping them silently would hide a feed that is half DNS events; refusing the batch would make one odd line block a
whole feed. Keeping them costs a row and makes the ingest's own quality visible.

Everything here is attacker-influenced text: values are reduced to printable text with a length limit, IPs are validated,
ports are range-checked, and unknown fields are dropped.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
from dataclasses import dataclass, field
from typing import Any

MAX_EVENTS = 200_000
MAX_RAW = 4_000  # what we keep of an event we could not map, for the operator to look at


@dataclass
class FlowParseResult:
    flows: list[dict[str, Any]] = field(default_factory=list)
    unmapped: list[dict[str, Any]] = field(default_factory=list)  # {line, event_type, reason, raw}
    lines: int = 0
    truncated: bool = False
    missing_counters: int = 0  # flows that carried no packet/byte counters (mapped to 0, and counted here)
    # set by a parser whose input declares its own column order (Zeek conn.log) when that declaration is absent
    header_missing: bool = False
    header_note: str = ""

    @property
    def counts(self) -> dict[str, Any]:
        by_reason: dict[str, int] = {}
        for u in self.unmapped:
            by_reason[u["reason"]] = by_reason.get(u["reason"], 0) + 1
        return {"lines": self.lines, "flows": len(self.flows), "unmapped": len(self.unmapped),
                "unmapped_by_reason": by_reason, "flows_missing_counters": self.missing_counters}


def _txt(v: Any, limit: int = 200) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in ("" if v is None else str(v)))[:limit]


def _ip(v: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _int(v: Any) -> int | None:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if n >= 0 else None


def _port(v: Any) -> int | None:
    n = _int(v)
    return n if n is not None and 0 <= n <= 65535 else None


def _ts(v: Any) -> float | None:
    """Suricata writes ISO-8601 with a 'Z' or an offset, sometimes with more precision than fromisoformat likes."""
    if not isinstance(v, str):
        return None
    t = v.strip()
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    if len(t) >= 5 and t[-5] in "+-" and t[-4:].isdigit():
        t = t[:-2] + ":" + t[-2:]
    try:
        d = dt.datetime.fromisoformat(t)
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
    return d.timestamp()


def _proto(v: Any) -> str:
    p = _txt(v, 12).strip().lower()
    return p or "unknown"


def _flow_from_event(ev: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """Map one EVE record to a flow row, or say why it cannot be mapped."""
    src, dst = _ip(ev.get("src_ip")), _ip(ev.get("dest_ip"))
    if not src or not dst:
        return None, "no_source_or_destination_ip"
    start = _ts(ev.get("timestamp"))
    flow_raw = ev.get("flow")
    flow: dict[str, Any] = flow_raw if isinstance(flow_raw, dict) else {}
    end = _ts(flow.get("end")) or start
    if start is None:
        return None, "no_timestamp"
    if end is None or end < start:
        end = start
    pkts_fwd, pkts_rev = _int(flow.get("pkts_toserver")), _int(flow.get("pkts_toclient"))
    bytes_fwd, bytes_rev = _int(flow.get("bytes_toserver")), _int(flow.get("bytes_toclient"))
    missing = any(v is None for v in (pkts_fwd, pkts_rev, bytes_fwd, bytes_rev))
    tcp_raw = ev.get("tcp")
    tcp: dict[str, Any] = tcp_raw if isinstance(tcp_raw, dict) else {}
    row = {
        "src_ip": src, "dst_ip": dst,
        "src_port": _port(ev.get("src_port")), "dst_port": _port(ev.get("dest_port")),
        "proto": _proto(ev.get("proto")),
        "app_proto": _txt(ev.get("app_proto"), 40).strip() or None,
        "first_seen": start, "last_seen": end,
        "packets_fwd": pkts_fwd or 0, "packets_rev": pkts_rev or 0,
        "bytes_fwd": bytes_fwd or 0, "bytes_rev": bytes_rev or 0,
        "tcp_flags": _txt(tcp.get("tcp_flags"), 20), "state": _txt(flow.get("state"), 40),
        "origin": "suricata",
    }
    return row, ("missing_counters" if missing else "")


def parse_eve_flows(text: str, *, max_events: int = MAX_EVENTS) -> FlowParseResult:
    """Parse eve.json text. Alerts are mapped too (they carry a flow block), so an alert-only feed still gives flows."""
    res = FlowParseResult()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if res.lines >= max_events:
            res.truncated = True
            break
        res.lines += 1
        try:
            ev = json.loads(line)
        except ValueError:
            res.unmapped.append({"line": res.lines, "event_type": "", "reason": "not_json", "raw": line[:MAX_RAW]})
            continue
        if not isinstance(ev, dict):
            res.unmapped.append({"line": res.lines, "event_type": "", "reason": "not_an_object", "raw": line[:MAX_RAW]})
            continue
        etype = _txt(ev.get("event_type"), 30)
        if etype not in ("flow", "alert"):
            # a real event, just not a flow: kept so the feed's composition is visible rather than swallowed
            res.unmapped.append({"line": res.lines, "event_type": etype, "reason": f"event_type:{etype or 'missing'}",
                                 "raw": line[:MAX_RAW]})
            continue
        row, why = _flow_from_event(ev)
        if row is None:
            res.unmapped.append({"line": res.lines, "event_type": etype, "reason": why, "raw": line[:MAX_RAW]})
            continue
        if why == "missing_counters":
            res.missing_counters += 1
        res.flows.append(row)
    return res
