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

from ....collectors.eve_flows import parse_eve_flows
from ....collectors.zeek_flows import parse_conn_log
from ....collectors.interfaces import capture_permission, list_interfaces
from ....collectors.live import LiveError
from ....collectors.pcap import sanitize_filename, store_upload
from ....database.db import dumps, loads
from ....processing.pcapio import CaptureFormatError
from ....services import membership
from ....services.queue import QueueFull
from ....services.analysis import ConflictError, NotFound
from ..common import REGISTRY, ApiError, Query, RouteDef, not_found, paged, path_id, qint, require_object_project, route, services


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
    # the creator is the project's first administrator; nobody else gets access until they are added.
    # In single-user local mode (auth off) there is no user row to reference, so there is no membership to record.
    if request.state.user.id:
        db.execute("INSERT OR REPLACE INTO project_members(project_id,user_id,role,added_by,created_at) VALUES (?,?,?,?,?)",
                   (pid, request.state.user.id, "admin", request.state.user.username, now))
    db.audit("user", "project.create", f"project:{pid}", {"name": body.name, "creator_is_admin": request.state.user.username})
    return _project(db, pid)


@route("GET", "/projects", "List projects this account is a member of (administrators see every project)", "Projects")
def list_projects(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = Query(request, {"name": "name", "created": "created_at"}, "created", "asc")
    scope, scope_params = membership.scope_clause(db, request.state.user, "id")
    if scope:
        q.add(scope, *scope_params)
    total = db.scalar(f"SELECT COUNT(*) FROM projects {q.where}", q.params)
    tail, p = q.page_sql()
    rows = db.query(f"SELECT id FROM projects {q.where} {tail}", q.params + p)
    return paged([_project(db, r["id"]) for r in rows], total, q)


@route("GET", "/projects/{id:int}", "Get project (members only)", "Projects")
def get_project(request: Request) -> dict[str, Any]:
    db, pid = services(request).db, path_id(request)
    _require_membership(request, pid)
    return _project(db, pid)


@route("PATCH", "/projects/{id:int}", "Update project", "Projects", ProjectPatch)
def patch_project(request: Request, body: ProjectPatch) -> dict[str, Any]:
    db, pid = services(request).db, path_id(request)
    _require_membership(request, pid, "admin")
    cur = _project(db, pid)
    name = body.name if body.name is not None else cur["name"]
    if name != cur["name"] and db.one("SELECT 1 FROM projects WHERE name=? AND id<>?", (name, pid)):
        raise ApiError(409, "conflict", "a project with this name already exists")
    db.execute("UPDATE projects SET name=?, description=?, updated_at=? WHERE id=?", (name, body.description if body.description is not None else cur["description"], time.time(), pid))
    db.audit("user", "project.update", f"project:{pid}", body.model_dump(exclude_none=True),
             before={"name": cur["name"], "description": cur["description"]})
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


def _require_membership(request: Request, project_id: int, need: str = "viewer") -> str:
    try:
        return membership.require(services(request).db, request.state.user, project_id, need)
    except membership.MembershipError as e:
        raise ApiError(e.status, e.code, e.message) from None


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
            _require_membership(request, pid, "analyst")  # uploading into a project needs the analyst role there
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
                try:
                    out_d["job_id"] = svc.analysis.submit(cid)
                except QueueFull as exc:
                    raise ApiError(429, "queue_full", str(exc)) from None
            return out_d

        result = await run_in_threadpool(work)
        return JSONResponse(result, status_code=201)
    finally:
        try:
            os.unlink(tmp)  # no-op after a successful move
        except FileNotFoundError:
            pass
        await form.close()


class FlowImportBody(BaseModel):
    project_id: int | None = None
    source: str = Field(default="suricata", pattern="^(suricata|zeek)$")
    text: str = Field(min_length=1, max_length=12_000_000)
    name: str | None = Field(default=None, max_length=200)
    auto_analyze: bool = True


@route("POST", "/captures/import-flows", "Import flow records (Suricata eve.json or Zeek conn.log) as a capture source, without a PCAP", "Captures", FlowImportBody, 201)
def import_flows(request: Request, body: FlowImportBody) -> dict[str, Any]:
    """A capture whose flows came from a sensor's log rather than from packets we read.

    The response reports what happened to every line: how many became flows, and how many could not be mapped, by reason.
    Records that do not fit the flow model are kept (see ``collectors/eve_flows``) rather than dropped, so a feed that is
    half DNS events says so instead of looking like a quiet network. The analysis then runs with flows as its only
    capability, which is why the job's summary names the rules that were skipped or only partly checked.
    """
    svc = services(request)
    db = svc.db
    pid = body.project_id if body.project_id is not None else db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
    if not db.one("SELECT 1 FROM projects WHERE id=?", (pid,)):
        raise not_found("project")
    _require_membership(request, int(pid), "analyst")

    parsed = parse_eve_flows(body.text) if body.source == "suricata" else parse_conn_log(body.text)
    if parsed.header_missing:
        # the columns cannot be identified without the header, and a wrong guess would mislabel every field
        raise ApiError(422, "missing_header", parsed.header_note)
    if not parsed.flows and not parsed.unmapped:
        raise ApiError(422, "unrecognized_format", "no eve.json records found in the import")
    if not parsed.flows:
        raise ApiError(422, "no_flows", f"no flow records in the import: {parsed.counts['unmapped']} event(s) could not be mapped")
    counts = parsed.counts
    first_ts = min(f["first_seen"] for f in parsed.flows)
    last_ts = max(f["last_seen"] for f in parsed.flows)
    label = "Suricata EVE" if body.source == "suricata" else "Zeek conn.log"
    name = body.name or f"{label} import {time.strftime('%Y-%m-%d %H:%M', time.localtime())}"
    with db.transaction() as c:
        cid = c.execute(
            "INSERT INTO capture_sessions(project_id,source,name,file_path,file_size,status,packets_total,bytes_total,first_ts,last_ts,created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (int(pid), body.source, name, None, 0, "uploaded", sum(f["packets_fwd"] + f["packets_rev"] for f in parsed.flows),
             sum(f["bytes_fwd"] + f["bytes_rev"] for f in parsed.flows), first_ts, last_ts, time.time()),
        ).lastrowid or 0
        c.executemany("INSERT INTO ingest_flows(capture_id,position,record) VALUES (?,?,?)",
                      [(cid, i, dumps(f)) for i, f in enumerate(parsed.flows)])
        if parsed.unmapped:
            c.executemany("INSERT INTO ingest_unmapped(capture_id,line_no,event_type,reason,raw) VALUES (?,?,?,?,?)",
                          [(cid, u["line"], u["event_type"], u["reason"], u["raw"]) for u in parsed.unmapped])
    db.audit("user", "capture.import_flows", f"capture:{cid}",
             {"source": body.source, "name": name, **counts, "truncated": parsed.truncated})
    out = _with_job(db, _capture(db.one("SELECT * FROM capture_sessions WHERE id=?", (cid,))))
    out["counts"] = counts
    out["truncated"] = parsed.truncated
    out["note"] = ("Every line is accounted for: flows + unmapped = lines. Records that could not be mapped are kept with "
                   "their reason, and the analysis reports which rules this source cannot feed.")
    if body.auto_analyze:
        try:
            out["job_id"] = svc.analysis.submit(cid)
        except QueueFull as exc:
            raise ApiError(429, "queue_full", str(exc)) from None
    return out


REGISTRY.append(RouteDef("POST", "/captures/upload", "Upload a PCAP/PCAPNG file (multipart: file, project_id, auto_analyze)", "Captures", None, upload_endpoint, 201))


@route("GET", "/captures", "List capture sessions in the projects this account may read", "Captures")
def list_captures(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = Query(request, {"created": "created_at", "name": "name", "packets": "packets_total", "status": "status"}, "created")
    scope, scope_params = membership.scope_clause(db, request.state.user)
    if scope:
        q.add(scope, *scope_params)
    q.eq("project_id", "project_id", cast=int)
    q.eq("status", "status")
    q.eq("source", "source", {"pcap", "live", "suricata", "zeek"})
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
    require_object_project(request, r["project_id"])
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
    require_object_project(request, r["project_id"])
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
    cap = svc.db.one("SELECT project_id FROM capture_sessions WHERE id=?", (path_id(request, "capture_id"),))
    if cap is None:
        raise not_found("capture")
    require_object_project(request, cap["project_id"])
    try:
        try:
            jid = svc.analysis.submit(path_id(request, "capture_id"))
        except QueueFull as exc:
            raise ApiError(429, "queue_full", str(exc)) from None
    except NotFound:
        raise not_found("capture") from None
    except ConflictError as exc:
        raise ApiError(409, "conflict", str(exc)) from None
    return dict(svc.db.one("SELECT * FROM analysis_jobs WHERE id=?", (jid,)))


@route("GET", "/analysis/{job_id:int}", "Get analysis job status", "Analysis")
def analysis_get(request: Request) -> dict[str, Any]:
    db = services(request).db
    r = db.one("SELECT * FROM analysis_jobs WHERE id=?", (path_id(request, "job_id"),))
    if r is None:
        raise not_found("job")
    cap = db.one("SELECT project_id FROM capture_sessions WHERE id=?", (r["capture_id"],))
    require_object_project(request, cap["project_id"] if cap else None)
    return dict(r)


@route("POST", "/analysis/{job_id:int}/replay", "Put a failed job back in the queue with a fresh attempt count", "Analysis")
def analysis_replay(request: Request) -> dict[str, Any]:
    from ....services.queue import replay as queue_replay

    svc, jid = services(request), path_id(request, "job_id")
    job = svc.db.one("SELECT capture_id FROM analysis_jobs WHERE id=?", (jid,))
    if job is not None:
        cap = svc.db.one("SELECT project_id FROM capture_sessions WHERE id=?", (job["capture_id"],))
        require_object_project(request, cap["project_id"] if cap else None)
    try:
        out = queue_replay(svc.db, jid)
    except LookupError:
        raise not_found("job") from None
    except ValueError as exc:
        raise ApiError(409, "conflict", str(exc)) from None
    return out


@route("POST", "/analysis/{job_id:int}/cancel", "Cancel a queued or running job", "Analysis")
def analysis_cancel(request: Request) -> dict[str, Any]:
    """Cancel a job and report the outcome, not the request.

    Returns the job's real status after a bounded wait: ``stopped`` is true only when the job row left queued/running,
    so a caller cannot read "cancelled" while packets are still being parsed. The audit entry names the actor and records
    the outcome, because a cancellation that did not take effect is exactly what someone will look up later.
    """
    from ....core.security import CURRENT_ACTOR

    svc, jid = services(request), path_id(request, "job_id")
    job = svc.db.one("SELECT capture_id FROM analysis_jobs WHERE id=?", (jid,))
    if job is not None:
        cap = svc.db.one("SELECT project_id FROM capture_sessions WHERE id=?", (job["capture_id"],))
        require_object_project(request, cap["project_id"] if cap else None)
    try:
        out = svc.analysis.cancel_and_wait(jid)
    except NotFound:
        raise not_found("job") from None
    if not out.get("was_running"):
        raise ApiError(409, "conflict", f"job is not queued or running ({out['status']})")
    svc.db.audit(CURRENT_ACTOR.get() or "user", "analysis.cancel", f"capture:{out['capture_id']}",
                 {"job_id": jid, "status": out["status"], "stopped": out["stopped"], "waited_ms": out["waited_ms"]})
    return out
