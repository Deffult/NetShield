
"""System, dashboard overview, topology, settings, baselines, audit log, OpenAPI."""
from __future__ import annotations

import html
import os
import platform
from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse

from ....core.config import VERSION
from ....database.db import loads
from ....detection.baseline import reset_baselines
from ..common import REGISTRY, ApiError, Query, paged, qint, route, services, qstr


@route("GET", "/health", "Liveness probe", "System", public=True)
def health(request: Request) -> dict[str, Any]:
    return {"status": "ok"}


@route("GET", "/ready", "Readiness probe (database + data directories)", "System", public=True)
def ready(request: Request) -> Any:
    svc = services(request)
    checks = {"database": False, "data_dir_writable": False}
    try:
        checks["database"] = svc.db.ping()
    except Exception:
        pass
    checks["data_dir_writable"] = os.access(svc.settings.data_dir, os.W_OK)
    ok = all(checks.values())
    return JSONResponse({"status": "ready" if ok else "not_ready", "checks": checks}, status_code=200 if ok else 503)


@route("GET", "/version", "Version information", "System", public=True)
def version(request: Request) -> dict[str, Any]:
    return {"name": "NetShield", "version": VERSION, "api": "v1", "python": platform.python_version()}


# ---------------------------------------------------------------- overview
def _scope(request: Request) -> tuple[str, list[Any]]:
    """The project/capture filter for this request, restricted to the projects the caller may read.

    Naming a project or capture is checked centrally (``common.enforce_named_scope``); the unscoped case still needs
    this clause, or "all projects" would mean every project on the install rather than the caller's own.
    """
    from ....services import membership

    db = services(request).db
    cap, proj = qint(request, "capture_id"), qint(request, "project_id")
    if cap is not None:
        return "capture_id=?", [cap]
    if proj is not None:
        return "project_id=?", [proj]
    scope, params = membership.scope_clause(db, request.state.user)
    if scope:
        return scope, params
    return "1=1", []


@route("GET", "/overview", "Dashboard aggregates computed from stored analysis data", "System")
def overview(request: Request) -> dict[str, Any]:
    db = services(request).db
    w, p = _scope(request)
    cap_w = w.replace("capture_id", "id") if w.startswith("capture_id") else w

    caps = db.query(
        f"SELECT id, name, packets_parsed, status FROM capture_sessions WHERE {cap_w} AND status='analyzed' ORDER BY id DESC",
        p,
    )
    totals = db.one(
        f"SELECT COALESCE(SUM(packets_parsed),0) AS packets, COUNT(*) AS captures FROM capture_sessions WHERE {cap_w} AND status='analyzed'",
        p,
    )
    active_f = db.scalar(f"SELECT COUNT(*) FROM findings WHERE {w} AND (incident_id IS NULL OR incident_id IN (SELECT id FROM incidents WHERE status IN ('new','investigating')))", p)
    trend_cap = caps[0]["id"] if caps else None
    traffic, protos = [], []
    if trend_cap is not None:
        rows = db.query("SELECT bucket_ts AS ts, packets, bytes FROM traffic_buckets WHERE capture_id=? ORDER BY bucket_ts", (trend_cap,))
        step = max(1, -(-len(rows) // 200))
        for i in range(0, len(rows), step):
            chunk = rows[i : i + step]
            traffic.append({"ts": chunk[0]["ts"], "packets": sum(c["packets"] for c in chunk), "bytes": sum(c["bytes"] for c in chunk)})
        protos = [dict(r) for r in db.query("SELECT proto, packets, bytes FROM protocol_stats WHERE capture_id=? ORDER BY packets DESC", (trend_cap,))]
    recent = [dict(r) | {"src_ips": loads(r["src_ips"], [])} for r in db.query(f"SELECT id,title,severity,status,risk_score,confidence_score,first_seen,src_ips,category FROM incidents WHERE {w} ORDER BY risk_score DESC, id DESC LIMIT 6", p)]
    return {
        "scope": {"capture_id": qint(request, "capture_id"), "project_id": qint(request, "project_id"), "trend_capture_id": trend_cap, "trend_capture_name": caps[0]["name"] if caps else None},
        "packets_analyzed": totals["packets"], "captures_analyzed": totals["captures"],
        "flows": db.scalar(f"SELECT COUNT(*) FROM flows WHERE {w}", p),
        "devices": db.scalar(f"SELECT COUNT(DISTINCT ip) FROM devices WHERE {w}", p),
        "active_findings": active_f,
        "open_incidents": db.scalar(f"SELECT COUNT(*) FROM incidents WHERE {w} AND status IN ('new','investigating')", p),
        "recent_incidents": recent, "traffic_trend": traffic, "protocol_distribution": protos,
        "detection_by_rule": [dict(r) for r in db.query(f"SELECT rule_id, COUNT(*) AS count FROM findings WHERE {w} GROUP BY rule_id ORDER BY rule_id", p)],
        "detection_by_severity": [dict(r) for r in db.query(f"SELECT severity, COUNT(*) AS count FROM findings WHERE {w} GROUP BY severity", p)],
        # A silent feed makes every count above it a lie, so the dashboard carries it: the aggregates are not "green"
        # while a sensor is stale.
        "sensor_health": _sensor_health_summary(request),
    }


def _sensor_health_summary(request: Request) -> dict[str, Any]:
    from ....services import sensor_health as health_svc

    svc = services(request)
    rep = health_svc.report(svc.db, svc.netflow, svc.sensor_health_config())
    return {"worst": rep["worst"], "stale": rep["stale"],
            "sensors": [{"name": s["name"], "kind": s["kind"], "state": s["state"], "seconds_since": s["seconds_since"],
                         "stale_after_seconds": s["stale_after_seconds"], "detail": s["detail"]} for s in rep["sensors"]]}


# ---------------------------------------------------------------- topology
@route("GET", "/topology", "Observed communication graph (nodes = devices, edges = aggregated flows)", "System")
def topology(request: Request) -> dict[str, Any]:
    db = services(request).db
    w, p = _scope(request)
    limit = qint(request, "max_edges", 400, 10, 2000) or 400
    min_flows = qint(request, "min_flows", 1, 1, 10**6) or 1
    edges = db.query(
        f"SELECT src_ip, dst_ip, COUNT(*) AS flows, SUM(bytes_fwd+bytes_rev) AS bytes, GROUP_CONCAT(DISTINCT proto) AS protos, "
        f"SUM(CASE WHEN state IN ('attempt','rejected') THEN 1 ELSE 0 END) AS failed FROM flows WHERE {w} GROUP BY src_ip, dst_ip HAVING COUNT(*) >= ? ORDER BY bytes DESC LIMIT ?",
        p + [min_flows, limit + 1],
    )
    truncated = len(edges) > limit
    edges = edges[:limit]
    ips = sorted({e["src_ip"] for e in edges} | {e["dst_ip"] for e in edges})
    nodes: dict[str, dict[str, Any]] = {}
    if ips:
        for chunk_start in range(0, len(ips), 500):
            chunk = ips[chunk_start : chunk_start + 500]
            for d in db.query(f"SELECT ip, MAX(mac) AS mac, MIN(scope) AS scope, SUM(packets_out) AS po, SUM(packets_in) AS pi, SUM(bytes_out) AS bo, SUM(bytes_in) AS bi FROM devices WHERE {w} AND ip IN ({','.join('?' * len(chunk))}) GROUP BY ip", p + chunk):
                nodes[d["ip"]] = {"id": d["ip"], "mac": d["mac"], "scope": d["scope"], "packets_out": d["po"], "packets_in": d["pi"], "bytes_out": d["bo"], "bytes_in": d["bi"],
                                  "role": "silent" if d["po"] == 0 else "active", "incident_ids": [], "targeted_by": [], "findings": 0}
    active = db.query(f"SELECT id, severity, src_ips, dst_ips FROM incidents WHERE {w} AND status IN ('new','investigating')", p)
    for inc in active:
        for ip in loads(inc["src_ips"], []):
            if ip in nodes:
                nodes[ip]["incident_ids"].append(inc["id"])
        for ip in loads(inc["dst_ips"], []):
            if ip in nodes:
                nodes[ip]["targeted_by"].append(inc["id"])
    for ip, n in nodes.items():
        n["suspicious"] = bool(n["incident_ids"])
        n["targeted"] = bool(n["targeted_by"])
        n["kind"] = "unknown" if (n["scope"] == "internal" and n["role"] == "silent") or n["scope"] == "unknown" else n["scope"]
    return {
        "nodes": list(nodes.values()),
        "edges": [{"source": e["src_ip"], "target": e["dst_ip"], "flows": e["flows"], "bytes": e["bytes"], "protocols": (e["protos"] or "").split(","), "failed": e["failed"]} for e in edges],
        "truncated": truncated, "max_edges": limit,
    }


# ---------------------------------------------------------------- settings / baselines / audit
class SettingsPatch(BaseModel):
    live_max_seconds: int | None = Field(default=None, ge=1, le=86400)
    live_max_packets: int | None = Field(default=None, ge=1, le=5_000_000)
    retention_days: int | None = Field(default=None, ge=0, le=3650)
    retention: dict | None = None
    retention_interval_hours: float | None = Field(default=None, ge=0, le=8760)
    # how often the escalation sweep runs. 0 turns the timer off; anything else is at least 5 seconds. Admin only, and
    # the change is recorded by the settings.update audit entry below.
    escalation_sweep_seconds: float | None = Field(default=None, ge=0, le=86400)


@route("GET", "/settings", "Application settings and effective runtime limits", "System")
def get_settings(request: Request) -> dict[str, Any]:
    svc = services(request)
    s, c = svc.get_settings(), svc.settings
    return {**s, "limits": {"max_upload_mb": c.max_upload_bytes // (1024 * 1024), "max_packets_per_job": c.max_packets_per_job, "max_active_flows": c.max_active_flows,
                            "flow_idle_timeout_s": c.flow_idle_timeout, "flow_active_timeout_s": c.flow_active_timeout, "live_hard_max_seconds": c.live_max_seconds, "live_hard_max_packets": c.live_max_packets},
            "privacy": {"payload_storage": False, "external_telemetry": False, "cloud_upload": False, "raw_uploads_retained_until_deleted": True}}


@route("PATCH", "/settings", "Update live-capture defaults, data retention and how often the escalation sweep runs", "System", SettingsPatch, role="admin")
def patch_settings(request: Request, body: SettingsPatch) -> dict[str, Any]:
    svc = services(request)
    s = svc.get_settings()
    if body.live_max_seconds is not None:
        s["live_defaults"]["max_seconds"] = min(body.live_max_seconds, svc.settings.live_max_seconds)
    if body.live_max_packets is not None:
        s["live_defaults"]["max_packets"] = min(body.live_max_packets, svc.settings.live_max_packets)
    if body.retention_days is not None:
        s["retention_days"] = body.retention_days
    if body.retention is not None:
        s["retention"] = body.retention  # per-class policy: captures/findings/audit/reports, each {days, keep?}
    if body.retention_interval_hours is not None:
        s["retention_interval_hours"] = body.retention_interval_hours  # 0 turns the scheduled job off
    if body.escalation_sweep_seconds is not None:
        if 0 < body.escalation_sweep_seconds < 5:
            raise ApiError(422, "invalid_setting", "escalation_sweep_seconds must be 0 (off) or at least 5")
        s["escalation_sweep_seconds"] = body.escalation_sweep_seconds  # 0 turns the timer off
    svc.save_settings(s)
    svc.set_escalation_interval(s.get("escalation_sweep_seconds", 60))  # takes effect without a restart
    svc.db.audit("user", "settings.update", "", body.model_dump(exclude_none=True))
    return get_settings(request)


@route("GET", "/maintenance/retention", "What the per-class retention policy would delete (nothing is deleted)", "System", status=200, role="admin")
def retention_plan(request: Request) -> dict[str, Any]:
    return request.app.state.svc.retention_plan()


@route("POST", "/maintenance/retention", "Apply the per-class retention policy, or report what it would do with ?dry_run=1", "System", status=200, role="admin")
def retention_run(request: Request) -> dict[str, Any]:
    svc = request.app.state.svc
    if request.query_params.get("dry_run") in ("1", "true", "yes"):
        return svc.retention_plan()
    out = svc.retention_apply()
    svc.db.audit("user", "retention.apply.requested", "", out["removed"])
    return out


@route("POST", "/maintenance/purge", "Delete captures older than the configured retention period now", "System", status=200, role="admin")
def purge(request: Request) -> dict[str, Any]:
    """Delete captures older than the retention period. With ?dry_run=1 it reports what it would delete, per data class."""
    svc = services(request)
    days = svc.get_settings()["retention_days"]
    if not days:
        raise ApiError(409, "conflict", "retention_days is 0 (keep forever); set a retention period first")
    if qstr(request, "dry_run") in ("1", "true", "yes"):
        return svc.retention_preview(days)
    removed = svc.purge(days)
    return {"captures_removed": removed, "retention_days": days}


@route("GET", "/baselines", "Per-device behavioural baseline summary for a project", "Baselines")
def list_baselines(request: Request) -> dict[str, Any]:
    from ....services import membership

    svc = services(request)
    pid = qint(request, "project_id")
    if pid is None:  # no project named: the oldest one the caller may read, never the oldest one on the install
        ids = membership.allowed_project_ids(svc.db, request.state.user)
        if ids is None:
            pid = svc.db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
            if pid is None:
                raise ApiError(404, "not_found", "no project exists")
        elif ids:
            pid = ids[0]
        else:  # no visible project: an empty answer, not a 403 on a viewer route
            return {"project_id": None, "min_windows_for_established": 12, "window_seconds": 10, "items": []}
    rows = svc.db.query("SELECT device_ip, metric, median, mad, n, window_seconds, config, created_at, updated_at FROM behavioral_baselines WHERE project_id=? ORDER BY device_ip, metric", (pid,))
    devs: dict[str, dict[str, Any]] = {}
    for r in rows:
        d = devs.setdefault(r["device_ip"], {"device_ip": r["device_ip"], "metrics": [], "samples": 0, "created_at": r["created_at"], "updated_at": r["updated_at"], "captures": loads(r["config"], {}).get("order", [])})
        d["metrics"].append({"metric": r["metric"], "median": r["median"], "mad": r["mad"], "n": r["n"]})
        d["samples"] = max(d["samples"], r["n"])
    for d in devs.values():
        d["status"] = "established" if d["samples"] >= 12 else "cold-start"
    return {"project_id": pid, "min_windows_for_established": 12, "window_seconds": 10, "items": list(devs.values())}


@route("DELETE", "/baselines", "Reset behavioural baselines (all devices in a project, or one with ?device_ip=)", "Baselines", role="admin")
def delete_baselines(request: Request) -> dict[str, Any]:
    svc = services(request)
    pid = qint(request, "project_id") or svc.db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
    ip = request.query_params.get("device_ip") or None
    n = reset_baselines(svc.db, pid, ip)
    svc.db.audit("user", "baseline.reset", f"project:{pid}", {"device_ip": ip, "rows": n})
    return {"reset_rows": n, "project_id": pid, "device_ip": ip}


@route("GET", "/audit-logs", "Administrative audit log", "System", role="admin")
def audit_logs(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = Query(request, {"time": "ts"}, "time")
    q.eq("action", "action")
    total = db.scalar(f"SELECT COUNT(*) FROM audit_logs {q.where}", q.params)
    tail, p = q.page_sql()
    items = [dict(r) | {"detail": loads(r["detail"], {})} for r in db.query(f"SELECT * FROM audit_logs {q.where} {tail}", q.params + p)]
    return paged(items, total, q)


# ---------------------------------------------------------------- OpenAPI
def openapi_doc() -> dict[str, Any]:
    paths: dict[str, Any] = {}
    for rd in REGISTRY:
        path = "/api/v1" + rd.path.replace(":int", "")
        op: dict[str, Any] = {"summary": rd.summary, "tags": [rd.tag], "responses": {str(rd.status): {"description": "Success"}, "4XX": {"description": "Error: {error:{code,message,details}}"}}}
        op["x-required-role"] = "public" if rd.public else (rd.role or ("viewer" if rd.method == "GET" else "analyst"))
        params = [{"name": n, "in": "path", "required": True, "schema": {"type": "integer" if f"{n}:int" in rd.path else "string"}} for n in [s.split("}")[0].split(":")[0] for s in rd.path.split("{")[1:]]]
        if params:
            op["parameters"] = params
        if rd.body is not None:
            op["requestBody"] = {"required": True, "content": {"application/json": {"schema": rd.body.model_json_schema()}}}
        if rd.path == "/captures/upload":
            op["requestBody"] = {"required": True, "content": {"multipart/form-data": {"schema": {"type": "object", "required": ["file"], "properties": {"file": {"type": "string", "format": "binary"}, "project_id": {"type": "integer"}, "auto_analyze": {"type": "boolean"}}}}}}
        paths.setdefault(path, {})[rd.method.lower()] = op
    return {"openapi": "3.0.3", "info": {"title": "NetShield API", "version": VERSION, "description": "Local-first network threat detection and investigation. List endpoints accept page, page_size, sort, order."}, "paths": paths}


def openapi_json(request: Request) -> JSONResponse:
    return JSONResponse(openapi_doc())


def docs_page(request: Request) -> HTMLResponse:
    doc = openapi_doc()
    rows = []
    for path, ops in sorted(doc["paths"].items()):
        for m, op in ops.items():
            rows.append(f"<tr><td><b>{m.upper()}</b></td><td><code>{html.escape(path)}</code></td><td>{html.escape(op['summary'])}</td><td>{html.escape(op['tags'][0])}</td><td>{op['x-required-role']}</td></tr>")
    body = ("<!doctype html><meta charset=utf-8><title>NetShield API</title><style>body{font:14px system-ui;margin:24px;background:#0f1419;color:#e6e6e6}table{border-collapse:collapse}td,th{border:1px solid #333;padding:4px 10px}a{color:#6cb6ff}</style>"
            f"<h1>NetShield API v{VERSION}</h1><p>Machine-readable schema: <a href='/api/v1/openapi.json'>/api/v1/openapi.json</a></p><table><tr><th>Method</th><th>Path</th><th>Summary</th><th>Tag</th><th>Role</th></tr>{''.join(rows)}</table>")
    return HTMLResponse(body)
