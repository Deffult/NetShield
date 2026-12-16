"""Projects, captures (upload + live), analysis jobs."""
from __future__ import annotations

import os
import time
import uuid
from typing import Any

from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse

from ....collectors.interfaces import capture_permission, list_interfaces
from ....collectors.live import LiveError
from ....collectors.pcap import sanitize_filename, store_upload
from ....database.db import loads
from ....processing.pcapio import CaptureFormatError
from ....services.analysis import ConflictError, NotFound
from ..common import REGISTRY, ApiError, Query, RouteDef, not_found, paged, path_id, qint, route, services


# ---------------------------------------------------------------- projects
class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=500)


class ProjectPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=500)


def _project(db: Any, pid: int) -> dict[str, Any]:
    r = db.one("SELECT * FROM projects WHERE id=?", (pid,))
    if r is None:
        raise not_found("project")
    d = dict(r)
    d["captures"] = db.scalar("SELECT COUNT(*) FROM capture_sessions WHERE project_id=?", (pid,))
    d["incidents"] = db.scalar("SELECT COUNT(*) FROM incidents WHERE project_id=?", (pid,))
    return d


@route("POST", "/projects", "Create project", "Projects", ProjectIn, 201)
def create_project(request: Request, body: ProjectIn) -> dict[str, Any]:
    db = services(request).db
    if db.one("SELECT 1 FROM projects WHERE name=?", (body.name,)):
        raise ApiError(409, "conflict", "a project with this name already exists")
    now = time.time()
    pid = db.execute("INSERT INTO projects(name,description,created_at,updated_at) VALUES (?,?,?,?)", (body.name, body.description, now, now))
    db.audit("user", "project.create", f"project:{pid}", {"name": body.name})
    return _project(db, pid)


@route("GET", "/projects", "List projects", "Projects")
def list_projects(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = Query(request, {"name": "name", "created": "created_at"}, "created", "asc")
    total = db.scalar(f"SELECT COUNT(*) FROM projects {q.where}", q.params)
    tail, p = q.page_sql()
    rows = db.query(f"SELECT id FROM projects {q.where} {tail}", q.params + p)
    return paged([_project(db, r["id"]) for r in rows], total, q)


@route("GET", "/projects/{id:int}", "Get project", "Projects")
def get_project(request: Request) -> dict[str, Any]:
    return _project(services(request).db, path_id(request))


@route("PATCH", "/projects/{id:int}", "Update project", "Projects", ProjectPatch)
def patch_project(request: Request, body: ProjectPatch) -> dict[str, Any]:
    db, pid = services(request).db, path_id(request)
    cur = _project(db, pid)
    name = body.name if body.name is not None else cur["name"]
    if name != cur["name"] and db.one("SELECT 1 FROM projects WHERE name=? AND id<>?", (name, pid)):
        raise ApiError(409, "conflict", "a project with this name already exists")
    db.execute("UPDATE projects SET name=?, description=?, updated_at=? WHERE id=?", (name, body.description if body.description is not None else cur["description"], time.time(), pid))
    db.audit("user", "project.update", f"project:{pid}", body.model_dump(exclude_none=True))
    return _project(db, pid)


def _delete_files(db: Any, where: str, params: tuple) -> None:
    for r in db.query(f"SELECT file_path FROM capture_sessions WHERE {where}", params):
        if r["file_path"]:
            try:
                os.unlink(r["file_path"])
            except FileNotFoundError:
                pass
            except OSError:
                pass  # file removal is best-effort; DB rows are authoritative


@route("DELETE", "/projects/{id:int}", "Delete project and all its data", "Projects", role="admin")
def delete_project(request: Request) -> dict[str, Any]:
    svc, pid = services(request), path_id(request)
    _project(svc.db, pid)
    if svc.db.one("SELECT 1 FROM capture_sessions WHERE project_id=? AND status IN ('capturing','queued','analyzing')", (pid,)):
        raise ApiError(409, "conflict", "project has active captures or analysis jobs")
    _delete_files(svc.db, "project_id=?", (pid,))
    svc.db.execute("DELETE FROM projects WHERE id=?", (pid,))
    svc.db.audit("user", "project.delete", f"project:{pid}")
    return {"deleted": True}


# ---------------------------------------------------------------- captures
def _capture(r: Any) -> dict[str, Any]:
    d = dict(r)
    d["stats"] = loads(d["stats"], {})
    d["parse_warnings"] = loads(d["parse_warnings"], {})
    d.pop("file_path", None)
    return d


def _with_job(db: Any, d: dict[str, Any]) -> dict[str, Any]:
    j = db.one("SELECT * FROM analysis_jobs WHERE capture_id=? ORDER BY id DESC LIMIT 1", (d["id"],))
    d["job"] = dict(j) if j else None
    return d


def default_project_id(db: Any, request: Request) -> int:
    v = qint(request, "project_id")
    if v is not None:
        return v
    return db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")


# multipart upload needs the async request form, so it is registered explicitly below (not via the sync wrapper)
async def upload_endpoint(request: Request) -> JSONResponse:
    svc = services(request)
    limit = svc.settings.max_upload_bytes
    try:
        form = await request.form(max_files=1, max_fields=10)
    except Exception as exc:  # malformed multipart
        raise ApiError(400, "bad_multipart", f"could not parse multipart upload: {type(exc).__name__}") from None
    up = form.get("file")
    if up is None or isinstance(up, str):
        raise ApiError(422, "validation_error", "multipart field 'file' is required")
    pid_raw = form.get("project_id")
    auto = str(form.get("auto_analyze", "true")).lower() not in ("false", "0", "no")
    tmpdir = svc.settings.upload_dir / ".tmp"
    tmpdir.mkdir(parents=True, exist_ok=True)
    tmp = tmpdir / f"{uuid.uuid4().hex}.part"
    written = 0
    try:
        with open(tmp, "wb") as out:
            while True:
                chunk = await up.read(1 << 20)
                if not chunk:
                    break
                written += len(chunk)
                if written > limit:
                    raise ApiError(413, "payload_too_large", f"file exceeds the {limit // (1024 * 1024)} MB limit")
                out.write(chunk)
        display = sanitize_filename(getattr(up, "filename", None))

        def work() -> dict[str, Any]:
            db = svc.db
            if pid_raw in (None, ""):
                pid = db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
            elif isinstance(pid_raw, str) and pid_raw.strip().isascii() and pid_raw.strip().isdigit() and len(pid_raw.strip()) <= 9:
                pid = int(pid_raw.strip())
            else:  # also covers a multipart *file* part sent under this name
                raise ApiError(422, "validation_error", "project_id must be a positive integer")
            if not db.one("SELECT 1 FROM projects WHERE id=?", (pid,)):
                raise not_found("project")
            try:
                stored = store_upload(str(tmp), svc.settings.upload_dir, limit)
            except CaptureFormatError as exc:
                raise ApiError(422, "invalid_capture", str(exc)) from None
            cid = db.execute(
                "INSERT INTO capture_sessions(project_id,source,name,file_path,file_size,sha256,status,created_at) VALUES (?,?,?,?,?,?,?,?)",
                (pid, "pcap", display, stored.path, stored.size, stored.sha256, "uploaded", time.time()),
            )
            db.audit("user", "capture.upload", f"capture:{cid}", {"name": display, "size": stored.size, "format": stored.fmt, "sha256": stored.sha256})
            out_d = _with_job(db, _capture(db.one("SELECT * FROM capture_sessions WHERE id=?", (cid,))))
            out_d["format"] = stored.fmt
            if auto:
                out_d["job_id"] = svc.analysis.submit(cid)
            return out_d

        result = await run_in_threadpool(work)
        return JSONResponse(result, status_code=201)
    finally:
        try:
            os.unlink(tmp)  # no-op after a successful move
        except FileNotFoundError:
            pass
        await form.close()


REGISTRY.append(RouteDef("POST", "/captures/upload", "Upload a PCAP/PCAPNG file (multipart: file, project_id, auto_analyze)", "Captures", None, upload_endpoint, 201))


@route("GET", "/captures", "List capture sessions", "Captures")
def list_captures(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = Query(request, {"created": "created_at", "name": "name", "packets": "packets_total", "status": "status"}, "created")
    q.eq("project_id", "project_id", cast=int)
    q.eq("status", "status")
    q.eq("source", "source", {"pcap", "live"})
    total = db.scalar(f"SELECT COUNT(*) FROM capture_sessions {q.where}", q.params)
    tail, p = q.page_sql()
    rows = db.query(f"SELECT * FROM capture_sessions {q.where} {tail}", q.params + p)
    return paged([_with_job(db, _capture(r)) for r in rows], total, q)


@route("GET", "/captures/interfaces", "List network interfaces and capture permission", "Captures")
def interfaces(request: Request) -> dict[str, Any]:
    return {"interfaces": list_interfaces(), "permission": capture_permission()}


@route("GET", "/captures/{id:int}", "Get capture session", "Captures")
def get_capture(request: Request) -> dict[str, Any]:
    svc = services(request)
    r = svc.db.one("SELECT * FROM capture_sessions WHERE id=?", (path_id(request),))
    if r is None:
        raise not_found("capture")
    d = _with_job(svc.db, _capture(r))
    if r["status"] == "capturing":
        d["live"] = svc.live.status(r["id"])
        d["rolling"] = {"interval_seconds": svc.live.rolling_interval(), **(d["stats"].get("rolling") or {}), "error": svc.live.rolling_error(r["id"])}
    return d


@route("DELETE", "/captures/{id:int}", "Delete a capture session, its file and derived data", "Captures", role="admin")
def delete_capture(request: Request) -> dict[str, Any]:
    svc, cid = services(request), path_id(request)
    r = svc.db.one("SELECT status FROM capture_sessions WHERE id=?", (cid,))
    if r is None:
        raise not_found("capture")
    if r["status"] in ("capturing", "queued", "analyzing"):
        raise ApiError(409, "conflict", "capture is active; stop or cancel it first")
    _delete_files(svc.db, "id=?", (cid,))
    svc.db.execute("DELETE FROM capture_sessions WHERE id=?", (cid,))
    svc.db.audit("user", "capture.delete", f"capture:{cid}")
    return {"deleted": True}


@route("GET", "/captures/{id:int}/statistics", "Capture statistics (protocols, traffic over time, parser diagnostics)", "Captures")
def capture_stats(request: Request) -> dict[str, Any]:
    svc, cid = services(request), path_id(request)
    r = svc.db.one("SELECT * FROM capture_sessions WHERE id=?", (cid,))
    if r is None:
        raise not_found("capture")
    db = svc.db
    return {
        "capture_id": cid, "status": r["status"],
        "packets_total": r["packets_total"], "packets_parsed": r["packets_parsed"], "packets_malformed": r["packets_malformed"], "bytes_total": r["bytes_total"],
        "first_ts": r["first_ts"], "last_ts": r["last_ts"],
        "flows": db.scalar("SELECT COUNT(*) FROM flows WHERE capture_id=?", (cid,)), "devices": db.scalar("SELECT COUNT(*) FROM devices WHERE capture_id=?", (cid,)),
        "findings": db.scalar("SELECT COUNT(*) FROM findings WHERE capture_id=?", (cid,)), "incidents": db.scalar("SELECT COUNT(*) FROM incidents WHERE capture_id=?", (cid,)),
        "protocols": [dict(x) for x in db.query("SELECT proto, packets, bytes FROM protocol_stats WHERE capture_id=? ORDER BY packets DESC", (cid,))],
        "traffic": [dict(x) for x in db.query("SELECT bucket_ts AS ts, packets, bytes FROM traffic_buckets WHERE capture_id=? ORDER BY bucket_ts", (cid,))],
        "parse_warnings": loads(r["parse_warnings"], {}), "analysis": loads(r["stats"], {}), "live": svc.live.status(cid) if r["source"] == "live" else None,
    }


class LiveStart(BaseModel):
    interface: str = Field(min_length=1, max_length=15)
    project_id: int | None = None
    capture_filter: str = Field(default="", max_length=256)
    name: str | None = Field(default=None, max_length=100)
    max_seconds: int | None = Field(default=None, ge=1, le=86400)
    max_packets: int | None = Field(default=None, ge=1, le=5_000_000)
    authorized: bool = Field(description="Must be true: confirms you are authorised to monitor this interface")


class LiveStop(BaseModel):
    capture_id: int


@route("POST", "/captures/live/start", "Start an authorised live capture (separate privileged helper process)", "Captures", LiveStart, 201, role="admin")
def live_start(request: Request, body: LiveStart) -> dict[str, Any]:
    svc = services(request)
    if not body.authorized:
        raise ApiError(422, "authorization_required", "you must confirm you are authorised to monitor this interface (authorized=true)")
    pid = body.project_id or svc.db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
    defaults = svc.get_settings()["live_defaults"]
    try:
        return svc.live.start(pid, body.interface, body.capture_filter, body.name, body.max_seconds or defaults["max_seconds"], body.max_packets or defaults["max_packets"])
    except LiveError as exc:
        raise ApiError(exc.status, "capture_error", str(exc)) from None


@route("POST", "/captures/live/stop", "Stop a live capture (graceful) and analyse it through the standard pipeline", "Captures", LiveStop, role="admin")
def live_stop(request: Request, body: LiveStop) -> dict[str, Any]:
    svc = services(request)
    try:
        svc.live.stop(body.capture_id)
    except LiveError as exc:
        raise ApiError(exc.status, "capture_error", str(exc)) from None
    return _with_job(svc.db, _capture(svc.db.one("SELECT * FROM capture_sessions WHERE id=?", (body.capture_id,))))


# ---------------------------------------------------------------- analysis
@route("POST", "/analysis/{capture_id:int}/start", "Start (or re-run) analysis of a capture", "Analysis", status=202)
def analysis_start(request: Request) -> dict[str, Any]:
    svc = services(request)
    try:
        jid = svc.analysis.submit(path_id(request, "capture_id"))
    except NotFound:
        raise not_found("capture") from None
    except ConflictError as exc:
        raise ApiError(409, "conflict", str(exc)) from None
    return dict(svc.db.one("SELECT * FROM analysis_jobs WHERE id=?", (jid,)))


@route("GET", "/analysis/{job_id:int}", "Get analysis job status", "Analysis")
def analysis_get(request: Request) -> dict[str, Any]:
    r = services(request).db.one("SELECT * FROM analysis_jobs WHERE id=?", (path_id(request, "job_id"),))
    if r is None:
        raise not_found("job")
    return dict(r)


@route("POST", "/analysis/{job_id:int}/cancel", "Cancel a queued or running job", "Analysis")
def analysis_cancel(request: Request) -> dict[str, Any]:
    svc, jid = services(request), path_id(request, "job_id")
    try:
        cancelled = svc.analysis.cancel(jid)
    except NotFound:
        raise not_found("job") from None
    if not cancelled:
        raise ApiError(409, "conflict", "job is not queued or running")
    return {"job_id": jid, "cancel_requested": True}
