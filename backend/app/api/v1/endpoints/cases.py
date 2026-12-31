"""Case view API: one incident as a single ordered narrative, and its Markdown export."""
from __future__ import annotations

from typing import Any

from starlette.requests import Request
from starlette.responses import PlainTextResponse

from ....database.db import loads
from ....investigation.case_file import CaseError, build_case, case_markdown
from ..common import ApiError, qint, require_object_project, route, services


@route("GET", "/cases", "Incidents that can be opened as a case, newest and riskiest first", "Case")
def list_cases(request: Request) -> dict[str, Any]:
    db = services(request).db
    cap = qint(request, "capture_id")
    conds, params = [], []
    if cap is not None:
        conds.append("capture_id=?")
        params.append(cap)
    from ....services import membership

    scope, scope_params = membership.scope_clause(db, request.state.user)
    if scope:
        conds.append(scope)
        params.extend(scope_params)
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    rows = db.query(f"SELECT id, title, category, severity, status, risk_score, confidence_score, first_seen, last_seen, capture_id, src_ips FROM incidents {where} ORDER BY risk_score DESC, id DESC LIMIT 200", params)
    merged = {int(r["member_id"]): int(r["primary_id"]) for r in db.query(
        "SELECT member_id, primary_id FROM incident_merges WHERE undone_at IS NULL")}
    return {"items": [dict(r) | {"src_ips": loads(r["src_ips"], []), "merged_into": merged.get(int(r["id"]))} for r in rows],
            "count": len(rows)}


@route("GET", "/cases/{id:int}", "One case: incident, findings and every event in time order with its source", "Case")
def get_case(request: Request) -> dict[str, Any]:
    db = services(request).db
    cid = int(request.path_params["id"])
    row = db.one("SELECT project_id FROM incidents WHERE id=?", (cid,))
    require_object_project(request, row["project_id"] if row else None)
    try:
        return build_case(db, cid)
    except CaseError as exc:
        raise ApiError(404, "not_found", str(exc)) from None


@route("GET", "/cases/{id:int}/export", "The case as a Markdown document (timeline, summary, next steps, limits)", "Case")
def export_case(request: Request) -> PlainTextResponse:
    db = services(request).db
    cid = int(request.path_params["id"])
    row = db.one("SELECT project_id FROM incidents WHERE id=?", (cid,))
    require_object_project(request, row["project_id"] if row else None)
    try:
        case = build_case(db, cid)
    except CaseError as exc:
        raise ApiError(404, "not_found", str(exc)) from None
    body = case_markdown(case)
    db.audit("user", "case.export", f"incident:{request.path_params['id']}", {"bytes": len(body)})
    return PlainTextResponse(body, media_type="text/markdown; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="netshield-case-{request.path_params["id"]}.md"', "Cache-Control": "no-store"})
