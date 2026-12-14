"""Export of findings and incidents for a SIEM / log pipeline (CEF or JSON lines)."""
from __future__ import annotations

from typing import Any

from starlette.requests import Request
from starlette.responses import PlainTextResponse

from ....database.db import loads
from ....detection.engine import RULES_BY_ID
from ....services.siem_export import MAX_EVENTS, to_cef, to_jsonl
from ..common import qfloat, qint, qstr, route, services


def _f(row: Any) -> dict[str, Any]:
    d = dict(row)
    d["dst_ips"] = loads(d["dst_ips"], [])
    rule = RULES_BY_ID.get(d["rule_id"])
    d["category"] = rule.category if rule else ""
    return d


def _i(row: Any) -> dict[str, Any]:
    d = dict(row)
    d["src_ips"] = loads(d["src_ips"], [])
    d["dst_ips"] = loads(d["dst_ips"], [])
    return d


@route("GET", "/export/events", "Download findings and/or incidents as CEF or JSON lines for a SIEM (filters: capture_id, project_id, min_risk, kind, format)", "Export")
def export_events(request: Request) -> PlainTextResponse:
    fmt = qstr(request, "format", {"cef", "jsonl"}) or "jsonl"
    kind = qstr(request, "kind", {"findings", "incidents", "both"}) or "both"
    cap, proj = qint(request, "capture_id", None, 1), qint(request, "project_id", None, 1)
    min_risk = qfloat(request, "min_risk")
    db = services(request).db
    conds: list[str] = []
    params: list[Any] = []
    if cap:
        conds.append("capture_id = ?")
        params.append(cap)
    if proj:
        conds.append("project_id = ?")
        params.append(proj)
    if min_risk is not None:
        conds.append("risk_score >= ?")
        params.append(min_risk)
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    findings = [_f(r) for r in db.query(f"SELECT * FROM findings {where} ORDER BY first_seen, id LIMIT ?", [*params, MAX_EVENTS])] if kind in ("findings", "both") else []
    incidents = [_i(r) for r in db.query(f"SELECT * FROM incidents {where} ORDER BY first_seen, id LIMIT ?", [*params, MAX_EVENTS])] if kind in ("incidents", "both") else []
    truncated = len(findings) + len(incidents) > MAX_EVENTS
    if truncated:  # keep the cap exact; the header tells the client to narrow the filter
        incidents = incidents[: max(0, MAX_EVENTS - len(findings))]
        findings = findings[:MAX_EVENTS]
    body = to_cef(findings, incidents) if fmt == "cef" else to_jsonl(findings, incidents)
    n = len(findings) + len(incidents)
    db.audit("user", "export.events", "", {"format": fmt, "kind": kind, "capture_id": cap, "project_id": proj, "min_risk": min_risk, "events": n})
    headers = {"Content-Disposition": f'attachment; filename="netshield-events.{fmt}"', "X-NetShield-Events": str(n), "Cache-Control": "no-store"}
    if truncated:
        headers["X-NetShield-Truncated"] = "true"
    return PlainTextResponse(body, media_type="text/plain; charset=utf-8", headers=headers)
