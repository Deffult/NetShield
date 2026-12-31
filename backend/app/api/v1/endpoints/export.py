"""Export of findings and incidents for a SIEM / log pipeline (CEF or JSON lines)."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import PlainTextResponse

from ....database.db import loads
from ....detection.engine import RULES_BY_ID
from ....detection.mitre import merge, techniques_for
from ....services import opensearch as os_svc
from ....services.siem_export import MAX_EVENTS, to_cef, to_jsonl
from ....services import membership
from ..common import ApiError, qfloat, qint, qstr, require_object_project, route, services


def _f(row: Any) -> dict[str, Any]:
    d = dict(row)
    d["dst_ips"] = loads(d["dst_ips"], [])
    rule = RULES_BY_ID.get(d["rule_id"])
    d["category"] = rule.category if rule else ""
    d["mitre"] = techniques_for(d["rule_id"], loads(d["evidence"], {}))
    return d


def _i(row: Any) -> dict[str, Any]:
    d = dict(row)
    d["src_ips"] = loads(d["src_ips"], [])
    d["dst_ips"] = loads(d["dst_ips"], [])
    return d


class OpenSearchBody(BaseModel):
    project_id: int | None = None
    capture_id: int | None = None
    min_risk: float | None = None
    dry_run: bool = True  # nothing leaves the host unless this is explicitly false
    url: str | None = Field(default=None, max_length=500)
    auth: dict[str, str] | None = None  # passed per request and never stored: {username, password} or {bearer}
    index: str | None = Field(default=None, max_length=100)


@route("POST", "/export/opensearch", "Export findings and incidents to an OpenSearch/Elasticsearch index, with stable document ids and per-item results", "Export", OpenSearchBody, 200, role="analyst")
def export_opensearch(request: Request, body: OpenSearchBody) -> dict[str, Any]:
    """Dry run by default: the mapping and the exact bulk payload, without a network call.

    A document's id is derived from what it is (``finding:<id>``, ``incident:<id>``) and written with the bulk ``index``
    action, so re-running an export over the same range rewrites the same documents instead of duplicating them - a run
    that died halfway is fixed by running it again. A partial export is reported as a failure: written and failed are
    counted separately and the response says ``ok: false``.
    """
    svc = services(request)
    db = svc.db
    conds: list[str] = []
    params: list[Any] = []
    if body.capture_id:
        conds.append("capture_id = ?")
        params.append(body.capture_id)
    if body.project_id:
        conds.append("project_id = ?")
        params.append(body.project_id)
    if body.min_risk is not None:
        conds.append("risk_score >= ?")
        params.append(body.min_risk)
    if body.capture_id or body.project_id:
        target = db.one("SELECT project_id FROM capture_sessions WHERE id=?", (body.capture_id,)) if body.capture_id \
            else db.one("SELECT id AS project_id FROM projects WHERE id=?", (body.project_id,))
        require_object_project(request, target["project_id"] if target else None)
    else:  # no scope named in the body: the caller's own projects
        scope, scope_params = membership.scope_clause(db, request.state.user)
        if scope:
            conds.append(scope)
            params.extend(scope_params)
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    findings = [_f(r) for r in db.query(f"SELECT * FROM findings {where} ORDER BY first_seen, id LIMIT ?", [*params, MAX_EVENTS])]
    incidents = [_i(r) for r in db.query(f"SELECT * FROM incidents {where} ORDER BY first_seen, id LIMIT ?", [*params, MAX_EVENTS])]
    docs = os_svc.documents(findings, incidents, svc.version())
    payload = os_svc.bulk_body(docs, body.index or os_svc.INDEX)
    out: dict[str, Any] = {"dry_run": body.dry_run, "index": body.index or os_svc.INDEX, "documents": len(docs),
                           "ids_are_stable": True,
                           "note": ("Document ids are finding:<id> and incident:<id> and the bulk action is 'index', so a "
                                    "repeated export rewrites the same documents instead of duplicating them."),
                           "mapping": os_svc.mapping(), "bulk_preview": payload[:4000]}
    if body.dry_run:
        db.audit("user", "export.opensearch.preview", "", {"documents": len(docs), "capture_id": body.capture_id,
                                                          "project_id": body.project_id, "min_risk": body.min_risk})
        return out
    if not body.url:
        raise ApiError(422, "validation_error", "url is required when dry_run is false")
    if not docs:
        raise ApiError(409, "nothing_to_export", "no findings or incidents match that filter")
    try:
        result = os_svc.push(body.url, payload, auth=body.auth, index=body.index or os_svc.INDEX)
    except os_svc.ExportError as exc:
        raise ApiError(422, "invalid_target", exc.message) from None
    out.pop("mapping", None)
    out.pop("bulk_preview", None)
    out.update(result)
    db.audit("user", "export.opensearch", "", {"documents": len(docs), "written": result["written"],
                                               "failed": result["failed"], "ok": result["ok"], "url": body.url})
    if not result["ok"]:
        # a partial export is a failure, not a warning: the operator must know what landed and what did not
        raise ApiError(502, "export_failed" if result["written"] == 0 else "export_partial",
                       f"exported {result['written']} of {result['sent']} document(s); "
                       f"{result['failed']} failed. {result.get('error') or ''}".strip())
    return out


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
    if not cap and not proj:  # no scope named: the caller's own projects, never every project on the install
        scope, scope_params = membership.scope_clause(db, request.state.user)
        if scope:
            conds.append(scope)
            params.extend(scope_params)
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    findings = [_f(r) for r in db.query(f"SELECT * FROM findings {where} ORDER BY first_seen, id LIMIT ?", [*params, MAX_EVENTS])] if kind in ("findings", "both") else []
    incidents = [_i(r) for r in db.query(f"SELECT * FROM incidents {where} ORDER BY first_seen, id LIMIT ?", [*params, MAX_EVENTS])] if kind in ("incidents", "both") else []
    if incidents:  # an incident's techniques are those of its findings
        by_inc: dict[int, list[list[dict[str, Any]]]] = {}
        for r in db.query(f"SELECT incident_id, rule_id, evidence FROM findings {where}{' AND' if where else 'WHERE'} incident_id IS NOT NULL", params):
            by_inc.setdefault(r["incident_id"], []).append(techniques_for(r["rule_id"], loads(r["evidence"], {})))
        for i in incidents:
            i["mitre"] = merge(by_inc.get(i["id"], []))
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
