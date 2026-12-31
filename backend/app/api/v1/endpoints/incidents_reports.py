"""Incidents (investigation workflow) and reports."""
from __future__ import annotations

import time
import uuid
from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import FileResponse

from ....database.db import loads
from ....detection.mitre import merge
from ....investigation.evidence import incident_evidence
from ....reporting.html_report import render_html
from ....reporting.json_report import build_report
from ....services import membership
from ..common import ApiError, Query, not_found, paged, path_id, qstr, require_object_project, route, services

STATUSES = {"new", "investigating", "resolved", "closed"}


def _incident(r: Any) -> dict[str, Any]:
    d = dict(r)
    for k, default in (("score_breakdown", {}), ("src_ips", []), ("dst_ips", []), ("recommendations", []), ("timeline", [])):
        d[k] = loads(d[k], default)
    return d


@route("GET", "/incidents", "List incidents", "Incidents")
def list_incidents(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = Query(request, {"time": "first_seen", "risk": "risk_score", "confidence": "confidence_score", "severity": "risk_score", "status": "status", "updated": "updated_at"}, "risk")
    q.eq("capture_id", "capture_id", cast=int)
    q.eq("project_id", "project_id", cast=int)
    scope, scope_params = membership.scope_clause(db, request.state.user)
    if scope:
        q.add(scope, *scope_params)
    q.eq("status", "status", STATUSES)
    q.eq("severity", "severity", {"info", "low", "medium", "high", "critical"})
    q.eq("category", "category")
    if request.query_params.get("open") in ("1", "true"):
        q.add("status IN ('new','investigating')")
    ip = qstr(request, "ip")
    if ip:
        q.add("(src_ips LIKE ? OR dst_ips LIKE ?)", f'%"{ip}"%', f'%"{ip}"%')
    total = db.scalar(f"SELECT COUNT(*) FROM incidents {q.where}", q.params)
    tail, p = q.page_sql()
    rows = db.query(f"SELECT * FROM incidents {q.where} {tail}", q.params + p)
    items = []
    for r in rows:
        d = _incident(r)
        d.pop("timeline")
        d["finding_count"] = db.scalar("SELECT COUNT(*) FROM findings WHERE incident_id=?", (r["id"],))
        items.append(d)
    return paged(items, total, q)


@route("GET", "/incidents/{id:int}", "Incident detail: findings, evidence, timeline, notes, related devices", "Incidents")
def get_incident(request: Request) -> dict[str, Any]:
    db, iid = services(request).db, path_id(request)
    r = db.one("SELECT * FROM incidents WHERE id=?", (iid,))
    if r is None:
        raise not_found("incident")
    require_object_project(request, r["project_id"])
    d = _incident(r)
    from ....services import sla as sla_svc

    d["sla"] = sla_svc.state(db, iid)  # derived from the stored deadline at the moment of the request
    d["evidence"] = incident_evidence(db, iid)
    d["mitre"] = merge([f["mitre"] for f in d["evidence"]["findings"]])
    d["notes"] = [dict(n) for n in db.query("SELECT * FROM investigation_notes WHERE incident_id=? ORDER BY id", (iid,))]
    history = []
    for a in db.query("SELECT ts, detail FROM audit_logs WHERE action='incident.update' AND target=? ORDER BY id", (f"incident:{iid}",)):
        det = loads(a["detail"], {})
        if "status" in det:
            history.append({"ts": a["ts"], "from": det.get("from"), "to": det["status"]})
    d["status_history"] = history
    # timeline = analysis events + analyst actions (status changes, notes)
    tl = list(d["timeline"])
    tl += [{"ts": h["ts"], "type": "status", "text": f"Status changed: {h['from']} -> {h['to']}"} for h in history]
    tl += [{"ts": n["created_at"], "type": "note", "text": f"Note by {n['author']}: {n['body'][:120]}"} for n in d["notes"]]
    d["timeline"] = sorted(tl, key=lambda e: e["ts"])
    ips = sorted(set(d["src_ips"]) | set(d["dst_ips"][:50]))
    if ips:
        d["devices"] = [dict(x) for x in db.query(f"SELECT * FROM devices WHERE capture_id=? AND ip IN ({','.join('?' * len(ips))})", [r["capture_id"], *ips])]
    else:
        d["devices"] = []
    return d


class IncidentPatch(BaseModel):
    status: str | None = Field(default=None, pattern="^(new|investigating|resolved|closed)$")
    title: str | None = Field(default=None, min_length=1, max_length=200)


@route("PATCH", "/incidents/{id:int}", "Update incident status/title", "Incidents", IncidentPatch)
def patch_incident(request: Request, body: IncidentPatch) -> dict[str, Any]:
    db, iid = services(request).db, path_id(request)
    r = db.one("SELECT * FROM incidents WHERE id=?", (iid,))
    if r is None:
        raise not_found("incident")
    require_object_project(request, r["project_id"])
    if body.status is None and body.title is None:
        raise ApiError(422, "validation_error", "provide 'status' and/or 'title'")
    status = body.status or r["status"]
    title = body.title or r["title"]
    db.execute("UPDATE incidents SET status=?, title=?, updated_at=? WHERE id=?", (status, title, time.time(), iid))
    detail: dict[str, Any] = {}
    if body.status and body.status != r["status"]:
        detail.update(status=body.status, **{"from": r["status"]})
    if body.title:
        detail["title"] = body.title
    db.audit("user", "incident.update", f"incident:{iid}", detail)
    return _incident(db.one("SELECT * FROM incidents WHERE id=?", (iid,)))


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=4000)
    author: str = Field(default="analyst", min_length=1, max_length=60)


@route("POST", "/incidents/{id:int}/notes", "Add an investigation note", "Incidents", NoteIn, 201)
def add_note(request: Request, body: NoteIn) -> dict[str, Any]:
    db, iid = services(request).db, path_id(request)
    inc = db.one("SELECT project_id FROM incidents WHERE id=?", (iid,))
    if inc is None:
        raise not_found("incident")
    require_object_project(request, inc["project_id"])
    now = time.time()
    # With authentication on, the author is the signed-in user; a client-supplied name would let one analyst sign notes as another.
    author = request.state.user.username if services(request).settings.auth_enabled else body.author
    nid = db.execute("INSERT INTO investigation_notes(incident_id,author,body,created_at) VALUES (?,?,?,?)", (iid, author, body.body, now))
    db.execute("UPDATE incidents SET updated_at=? WHERE id=?", (now, iid))
    db.audit("user", "incident.note", f"incident:{iid}", {"note_id": nid})
    return dict(db.one("SELECT * FROM investigation_notes WHERE id=?", (nid,)))


# ---------------------------------------------------------------- reports
class ReportIn(BaseModel):
    capture_id: int | None = None
    incident_id: int | None = None
    format: str = Field(default="html", pattern="^(json|html)$")
    redact: bool = True  # identifying values are replaced unless the caller explicitly opts out


def _report(r: Any) -> dict[str, Any]:
    d = dict(r)
    d.pop("file_path")
    d["download_url"] = f"/api/v1/reports/{d['id']}/download"
    return d


@route("POST", "/reports", "Generate a JSON or HTML report for a capture or an incident", "Reports", ReportIn, 201)
def create_report(request: Request, body: ReportIn) -> dict[str, Any]:
    svc = services(request)
    db = svc.db
    if (body.capture_id is None) == (body.incident_id is None):
        raise ApiError(422, "validation_error", "provide exactly one of capture_id or incident_id")
    target = db.one("SELECT project_id FROM capture_sessions WHERE id=?", (body.capture_id,)) if body.capture_id is not None \
        else db.one("SELECT project_id FROM incidents WHERE id=?", (body.incident_id,))
    require_object_project(request, target["project_id"] if target else None)
    try:
        rep = build_report(db, body.capture_id, body.incident_id)
    except LookupError as exc:
        raise not_found(str(exc).replace(" not found", "")) from None
    import json

    from ....services.project_io import redact_obj

    pseudonyms: dict[str, int] = {}
    if body.redact:
        rep, pseudonyms = redact_obj(rep)
    content = json.dumps(rep, indent=2, default=str) if body.format == "json" else render_html(rep)
    svc.settings.report_dir.mkdir(parents=True, exist_ok=True)
    path = svc.settings.report_dir / f"{uuid.uuid4().hex}.{body.format}"
    path.write_text(content, encoding="utf-8")
    path.chmod(0o600)
    cap = rep["capture"]
    rid = db.execute(
        "INSERT INTO reports(project_id,capture_id,incident_id,format,file_path,size,created_at) VALUES (?,?,?,?,?,?,?)",
        (cap["project_id"], cap["id"], body.incident_id, body.format, str(path), len(content.encode()), time.time()),
    )
    db.audit("user", "report.create", f"report:{rid}", {**body.model_dump(), "pseudonyms": pseudonyms})
    if not body.redact:
        db.audit("user", "report.create.redaction_disabled", f"report:{rid}", {"reason": "redact=false on the report request"})
    return _report(db.one("SELECT * FROM reports WHERE id=?", (rid,)))


@route("GET", "/reports", "List generated reports", "Reports")
def list_reports(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = Query(request, {"created": "created_at"}, "created")
    q.eq("capture_id", "capture_id", cast=int)
    from ....services import membership

    scope, scope_params = membership.scope_clause(db, request.state.user)
    if scope:
        q.add(scope, *scope_params)
    total = db.scalar(f"SELECT COUNT(*) FROM reports {q.where}", q.params)
    tail, p = q.page_sql()
    return paged([_report(r) for r in db.query(f"SELECT * FROM reports {q.where} {tail}", q.params + p)], total, q)


@route("GET", "/reports/{id:int}", "Report metadata", "Reports")
def get_report(request: Request) -> dict[str, Any]:
    r = services(request).db.one("SELECT * FROM reports WHERE id=?", (path_id(request),))
    if r is None:
        raise not_found("report")
    require_object_project(request, r["project_id"])
    return _report(r)


@route("GET", "/reports/{id:int}/download", "Download a report (add ?inline=1 to view/print in the browser)", "Reports")
def download_report(request: Request) -> FileResponse:
    svc = services(request)
    r = svc.db.one("SELECT * FROM reports WHERE id=?", (path_id(request),))
    if r is None:
        raise not_found("report")
    require_object_project(request, r["project_id"])
    path = svc.settings.report_dir / (r["file_path"].rsplit("/", 1)[-1])  # always resolve inside the report dir
    if not path.is_file():
        raise ApiError(410, "gone", "report file no longer exists")
    inline = request.query_params.get("inline") in ("1", "true")
    media = "application/json" if r["format"] == "json" else "text/html; charset=utf-8"
    name = f"netshield-report-{r['id']}.{r['format']}"
    headers = {"Content-Disposition": f"{'inline' if inline else 'attachment'}; filename={name}", "X-Content-Type-Options": "nosniff"}
    if r["format"] == "html":
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"  # report has no scripts; keep it inert
    return FileResponse(path, media_type=media, headers=headers)
