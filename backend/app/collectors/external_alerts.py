
"""Parsers for alerts exported by other detectors: Suricata ``eve.json`` and Zeek ``notice.log`` / ``intel.log``.

NetShield does not re-run those tools. It reads their *output* (text, JSON lines or Zeek TSV), keeps the fields it needs and
treats each alert as evidence from an independent detector. Everything in these files is attacker-influenced text
(signature names can embed captured strings), so values are reduced to printable text with a length limit, IPs are validated,
and unknown fields are dropped.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any

MAX_ALERTS = 100_000
_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")


@dataclass
class ParseResult:
    source: str = ""
    alerts: list[dict[str, Any]] = field(default_factory=list)
    invalid_lines: int = 0
    ignored_events: int = 0  # valid lines that are not alerts (flow, dns, stats ... records in eve.json)
    truncated: bool = False
    examples: list[str] = field(default_factory=list)  # first few problems, for the analyst


def _txt(v: Any, limit: int = 200) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in ("" if v is None else str(v)))[:limit]


def _ip(v: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(v).strip()))
    except ValueError:
        return None


def _port(v: Any) -> int | None:
    try:
        n = int(v)
    except (TypeError, ValueError):
        return None
    return n if 0 <= n <= 65535 else None


def _suri_ts(s: Any) -> float | None:
    if not isinstance(s, str):
        return None

    t = s.strip()

    if t.endswith("Z"):
        t = t[:-1] + "+00:00"

    # Python 3.10 requires a colon in UTC offsets (e.g. +00:00).
    if len(t) >= 5 and t[-5] in "+-" and t[-4:].isdigit():
        t = t[:-2] + ":" + t[-2:]

    try:
        d = dt.datetime.fromisoformat(t)
    except ValueError:
        return None

    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)

    return d.timestamp()


def _techniques(meta: Any) -> list[str]:
    out: list[str] = []
    if isinstance(meta, dict):
        v = meta.get("mitre_technique_id")
        for x in (v if isinstance(v, list) else [v]):
            if isinstance(x, str) and _TECH.match(x) and x not in out:
                out.append(x)
    return out[:5]


def _suricata(o: dict[str, Any]) -> dict[str, Any] | None:
    a = o.get("alert")
    if o.get("event_type") != "alert" or not isinstance(a, dict):
        return None
    ts, src, dst = _suri_ts(o.get("timestamp")), _ip(o.get("src_ip")), _ip(o.get("dest_ip"))
    sig = _txt(a.get("signature"))
    if ts is None or src is None or dst is None or not sig:
        raise ValueError("alert without a valid timestamp, src_ip, dest_ip or signature")
    sev = a.get("severity")
    return {"source": "suricata", "ts": ts, "src_ip": src, "dst_ip": dst, "dst_port": _port(o.get("dest_port")), "proto": _txt(o.get("proto"), 16).lower(),
            "signature": sig, "sid": _txt(a.get("signature_id"), 20), "severity": sev if sev in (1, 2, 3) else 2, "category": _txt(a.get("category"), 100),
            "mitre": _techniques(a.get("metadata"))}


def _zeek(r: dict[str, Any]) -> dict[str, Any] | None:
    if "note" in r:  # notice.log
        ts, src, dst = r.get("ts"), _ip(r.get("src") or r.get("id.orig_h")), _ip(r.get("dst") or r.get("id.resp_h"))
        sig, cat = _txt(r.get("note")), "notice"
        port = r.get("p") if r.get("p") is not None else r.get("id.resp_p")
        detail = _txt(r.get("msg"), 160)
    elif "seen.indicator" in r:  # intel.log
        ts, src, dst = r.get("ts"), _ip(r.get("id.orig_h")), _ip(r.get("id.resp_h"))
        sig, cat = "Intel::Match " + _txt(r.get("seen.indicator_type"), 40), "intel"
        port = r.get("id.resp_p")
        detail = _txt(r.get("seen.indicator"), 160)
    else:
        return None
    try:
        tsf = float(ts)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise ValueError("zeek record without a numeric ts") from None
    if not sig.strip() or (src is None and dst is None):
        raise ValueError("zeek record without a note or any valid address")
    return {"source": "zeek", "ts": tsf, "src_ip": src or dst, "dst_ip": dst or src, "dst_port": _port(port), "proto": _txt(r.get("proto"), 16).lower(),
            "signature": sig + (f": {detail}" if detail else ""), "sid": "", "severity": 2, "category": cat, "mitre": []}


def _zeek_tsv(lines: list[str]) -> tuple[list[dict[str, Any]], int]:
    fields: list[str] | None = None
    recs: list[dict[str, Any]] = []
    bad = 0
    for ln in lines:
        if ln.startswith("#fields"):
            fields = ln.rstrip("\r\n").split("\t")[1:]
        elif ln.startswith("#") or not ln.strip():
            continue
        elif fields is None:
            bad += 1
        else:
            vals = ln.rstrip("\r\n").split("\t")
            if len(vals) != len(fields):
                bad += 1
                continue
            recs.append({k: v for k, v in zip(fields, vals) if v not in ("-", "(empty)")})
    return recs, bad


def parse(text: str, source: str = "auto") -> ParseResult:
    """``source``: ``suricata``, ``zeek`` or ``auto`` (decided from the first parsable line)."""
    res = ParseResult()
    lines = text.splitlines()
    first = next((ln for ln in lines if ln.strip()), "")
    kind = source
    if kind == "auto":
        kind = "zeek" if first.startswith("#") else "suricata" if '"event_type"' in first else "zeek" if first.lstrip().startswith("{") else ""
    if kind not in ("suricata", "zeek"):
        res.invalid_lines = len([ln for ln in lines if ln.strip()])
        res.examples.append("could not tell whether this is Suricata eve.json or Zeek notice/intel log")
        return res
    res.source = kind
    records: list[Any]
    if kind == "zeek" and first.startswith("#"):
        records, bad = _zeek_tsv(lines)
        res.invalid_lines += bad
    else:
        records = []
        for n, ln in enumerate(lines, 1):
            if not ln.strip():
                continue
            try:
                o = json.loads(ln)
            except ValueError:
                res.invalid_lines += 1
                if len(res.examples) < 3:
                    res.examples.append(f"line {n}: not valid JSON")
                continue
            if isinstance(o, dict):
                records.append(o)
            else:
                res.invalid_lines += 1
    for r in records:
        try:
            a = _suricata(r) if kind == "suricata" else _zeek(r)
        except ValueError as exc:
            res.invalid_lines += 1
            if len(res.examples) < 3:
                res.examples.append(str(exc))
            continue
        if a is None:
            res.ignored_events += 1
            continue
        if len(res.alerts) >= MAX_ALERTS:
            res.truncated = True
            break
        res.alerts.append(a)
    return res
