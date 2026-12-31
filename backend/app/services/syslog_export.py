"""Syslog/CEF export: RFC 5424 framing around CEF payloads, downloadable or forwarded to a collector.

The existing SIEM export produces CEF and JSON lines as a file. This adds what a collector actually expects on
the wire: RFC 5424 syslog framing (priority, version, timestamp, hostname, app-name, procid, msgid) around a CEF
payload, one message per event, with the header's SD-ID carrying the event kind. Values are escaped exactly as
CEF requires, control characters are removed, and no message can contain a newline, so a captured DNS name can
never forge a second log line.

Forwarding is UDP (the usual syslog transport) and is bounded: a target, a port, and a message cap. Failures are
reported, not swallowed.
"""
from __future__ import annotations

import datetime as dt
import socket
from typing import Any

from ..database.db import loads
from ..detection.engine import RULES_BY_ID
from ..detection.mitre import techniques_for
from .siem_export import MAX_EVENTS, _clean, _events as siem_events, cef_line

FACILITY = 13  # log audit
SEVERITY_SYSLOG = {"info": 6, "low": 5, "medium": 4, "high": 3, "critical": 2}
MAX_SEND = 5000


def _pri(severity: str) -> int:
    return FACILITY * 8 + SEVERITY_SYSLOG.get(severity, 5)


def _rfc5424(severity: str, host: str, app: str, msgid: str, payload: str, ts: float) -> str:
    stamp = dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return f"<{_pri(severity)}>1 {stamp} {_clean(host, 60) or 'netshield'} {_clean(app, 32) or 'netshield'} - {_clean(msgid, 32) or 'event'} - {payload}\n"


def _load(db: Any, capture_id: int | None, project_id: int | None, limit: int = MAX_EVENTS,
          project_ids: list[int] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    conds, params = [], []
    if capture_id is not None:
        conds.append("capture_id=?")
        params.append(capture_id)
    if project_id is not None:
        conds.append("project_id=?")
        params.append(project_id)
    elif project_ids is not None:
        conds.append(f"project_id IN ({','.join('?' * len(project_ids))})" if project_ids else "1=0")
        params.extend(project_ids)
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    findings = []
    for r in db.query(f"SELECT * FROM findings {where} ORDER BY first_seen LIMIT ?", params + [limit]):
        d = dict(r)
        d["dst_ips"] = loads(d["dst_ips"], [])
        rule = RULES_BY_ID.get(d["rule_id"])
        d["category"] = rule.category if rule else ""
        d["mitre"] = techniques_for(d["rule_id"], loads(d["evidence"], {}))
        findings.append(d)
    incidents = []
    for r in db.query(f"SELECT * FROM incidents {where} ORDER BY first_seen LIMIT ?", params + [limit]):
        d = dict(r)
        d["src_ips"] = loads(d["src_ips"], [])
        d["dst_ips"] = loads(d["dst_ips"], [])
        d["mitre"] = []
        incidents.append(d)
    return findings, incidents


def build_syslog(db: Any, *, capture_id: int | None = None, project_id: int | None = None, host: str = "netshield",
                 limit: int = MAX_EVENTS, project_ids: list[int] | None = None) -> tuple[list[str], int]:
    """One RFC 5424 message per event, built from the same event list the CEF payload comes from, so the
    syslog header (severity, MSGID) always belongs to the CEF body it frames."""
    findings, incidents = _load(db, capture_id, project_id, limit, project_ids=project_ids)
    events = siem_events(findings, incidents)
    lines = [_rfc5424(e["severity"], host, "netshield", e["sig"], cef_line(e), e["start"]) for e in events]
    return lines, len(lines)


def send_syslog(target: str, lines: list[str]) -> int:
    """Send the messages over UDP. Raises ValueError for a malformed target or an oversized batch."""
    host, _, port_text = target.rpartition(":")
    if not host or not port_text.isdigit():
        raise ValueError("target must be host:port")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    if len(lines) > MAX_SEND:
        raise ValueError(f"refusing to send more than {MAX_SEND} messages in one go")
    sent = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2.0)
        for line in lines:
            payload = line.encode("utf-8", "replace")[:8000]
            s.sendto(payload, (host, port))
            sent += 1
    return sent
