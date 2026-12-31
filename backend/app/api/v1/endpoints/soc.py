"""SOC workspace API: per-device behaviour profiles and their drift events."""
from __future__ import annotations

from typing import Any

from starlette.requests import Request

from ....database.db import loads
from ....detection.profiles import list_profiles, reset_profile
from ....detection.tls_history import change_rows, inventory_rows, reset_inventory
from ....services import assets as assetsvc
from ....services import triage as triagesvc
from pydantic import BaseModel, Field
from ..common import ApiError, qint, qstr, route, services


def _project(request: Request) -> int:
    """The project this request is about: the one it names, else the first one the caller may read.

    It used to fall back to the first project on the install, which handed every caller project 1's assets,
    behaviour profiles, drift and TLS inventory whether or not they were a member of it.
    """
    from ....services import membership

    db = services(request).db
    pid = qint(request, "project_id")
    if pid is not None:
        return pid
    ids = membership.allowed_project_ids(db, request.state.user)
    if ids is None:  # global administrator: any project is readable, so the oldest is as good a default as any
        v = db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
        if v is None:
            raise ApiError(404, "not_found", "no project exists")
        return int(v)
    if not ids:
        if request.method == "GET":
            # No project is visible to this account, and an empty answer is the right one: a viewer route must not turn
            # into a 403 just because the account has not been added to a project yet.
            return 0
        raise ApiError(403, "not_a_member", "you are not a member of any project")
    return int(ids[0])


@route("GET", "/profiles", "Per-device behaviour profiles: the features each internal device has shown so far", "Behaviour")
def get_profiles(request: Request) -> dict[str, Any]:
    db = services(request).db
    pid = _project(request)
    items = list_profiles(db, pid)
    return {"project_id": pid, "items": items, "count": len(items),
            "features": sorted({k for i in items for k in i["counts"]}),
            "note": "Profiles are learned from every analysed capture of this project. A feature is reported as drift once, when it is new; repeating it makes it part of the profile."}


@route("GET", "/profiles/{ip}", "One device profile: features, capture history and drift events", "Behaviour")
def get_profile(request: Request) -> dict[str, Any]:
    db = services(request).db
    pid = _project(request)
    ip = request.path_params["ip"]
    row = db.one("SELECT * FROM device_profiles WHERE project_id=? AND device_ip=?", (pid, ip))
    if row is None:
        raise ApiError(404, "not_found", f"no behaviour profile for {ip} in this project yet")
    drift = [dict(r) | {"detail": loads(r["detail"], {})} for r in db.query("SELECT * FROM device_drift WHERE project_id=? AND device_ip=? ORDER BY first_seen DESC LIMIT 100", (pid, ip))]
    findings = [{"id": r["id"], "capture_id": r["capture_id"], "rule_id": r["rule_id"], "title": r["title"], "risk_score": r["risk_score"], "first_seen": r["first_seen"]}
                for r in db.query("SELECT id, capture_id, rule_id, title, risk_score, first_seen FROM findings WHERE rule_id='NS-R020' AND src_ip=? ORDER BY first_seen DESC LIMIT 50", (ip,))]
    return {"device_ip": ip, "features": loads(row["features"], {}), "captures": loads(row["captures"], []),
            "first_seen": row["first_seen"], "last_seen": row["last_seen"], "updated_at": row["updated_at"], "drift": drift, "findings": findings}


@route("DELETE", "/profiles", "Forget learned behaviour profiles (all devices, or one with ?device_ip=)", "Behaviour")
def delete_profiles(request: Request) -> dict[str, Any]:
    svc = services(request)
    pid = _project(request)
    ip = qstr(request, "device_ip", maxlen=60)
    n = reset_profile(svc.db, pid, ip)
    svc.db.audit("user", "profiles.reset", ip or "all", {"project_id": pid, "rows": n})
    return {"reset_rows": n}


@route("GET", "/drift", "Behaviour drift events across captures", "Behaviour")
def get_drift(request: Request) -> dict[str, Any]:
    db = services(request).db
    pid = _project(request)
    ip = qstr(request, "device_ip", maxlen=60)
    cap = qint(request, "capture_id")
    conds: list[str] = ["project_id=?"]
    params: list[Any] = [pid]
    if ip:
        conds.append("device_ip=?")
        params.append(ip)
    if cap is not None:
        conds.append("capture_id=?")
        params.append(cap)
    rows = db.query(f"SELECT * FROM device_drift WHERE {' AND '.join(conds)} ORDER BY first_seen DESC LIMIT 500", params)
    return {"items": [dict(r) | {"detail": loads(r["detail"], {})} for r in rows], "count": len(rows)}


@route("GET", "/tls/inventory", "TLS fingerprint inventory over time: which device presented which JA3 to which server", "Behaviour")
def get_tls_inventory(request: Request) -> dict[str, Any]:
    db = services(request).db
    pid = _project(request)
    rows = inventory_rows(db, pid)
    return {"items": rows, "count": len(rows),
            "note": "One row per device and server (the TLS server name when visible, else the address). A change is reported once, when the JA3 differs from the recorded one."}


@route("GET", "/tls/changes", "Recorded TLS fingerprint changes (device, server, old and new JA3)", "Behaviour")
def get_tls_changes(request: Request) -> dict[str, Any]:
    db = services(request).db
    pid = _project(request)
    ip = qstr(request, "device_ip", maxlen=60)
    rows = change_rows(db, pid, ip)
    return {"items": rows, "count": len(rows)}


@route("DELETE", "/tls/inventory", "Forget the TLS fingerprint inventory (all devices, or one with ?device_ip=)", "Behaviour")
def delete_tls_inventory(request: Request) -> dict[str, Any]:
    svc = services(request)
    pid = _project(request)
    ip = qstr(request, "device_ip", maxlen=60)
    n = reset_inventory(svc.db, pid, ip)
    svc.db.audit("user", "tls.inventory.reset", ip or "all", {"project_id": pid, "rows": n})
    return {"reset_rows": n}


class AssetPatch(BaseModel):
    owner: str | None = Field(default=None, max_length=80)
    tags: list[str] | None = Field(default=None, max_length=12)
    criticality: str | None = Field(default=None, max_length=20)
    notes: str | None = Field(default=None, max_length=2000)


@route("GET", "/assets", "Asset inventory: internal addresses with first/last seen, MACs, ownership and tags", "Assets")
def get_assets(request: Request) -> dict[str, Any]:
    db = services(request).db
    pid = _project(request)
    items = assetsvc.list_assets(db, pid, q=qstr(request, "q", maxlen=60), owner=qstr(request, "owner", maxlen=80),
                                 tag=qstr(request, "tag", maxlen=32), criticality=qstr(request, "criticality", maxlen=20),
                                 unowned=(qstr(request, "unowned", maxlen=5) or "") in ("1", "true", "yes"))
    return {"items": items, "count": len(items), "summary": assetsvc.summary(db, pid)}


@route("POST", "/assets/sync", "Rebuild the asset inventory from the analysed captures (annotations are kept)", "Assets")
def sync_assets_endpoint(request: Request) -> dict[str, Any]:
    svc = services(request)
    pid = _project(request)
    n = assetsvc.sync_assets(svc.db, pid)
    svc.db.audit("user", "assets.sync", "", {"project_id": pid, "rows": n})
    return {"assets": n, "summary": assetsvc.summary(svc.db, pid)}


@route("GET", "/assets/{ip}", "One asset with its findings and incidents", "Assets")
def get_asset(request: Request) -> dict[str, Any]:
    try:
        return assetsvc.get_asset(services(request).db, _project(request), request.path_params["ip"])
    except assetsvc.AssetError as exc:
        raise ApiError(404, "not_found", str(exc)) from None


@route("PATCH", "/assets/{ip}", "Set the owner, tags, criticality or notes of an asset", "Assets", body=AssetPatch)
def patch_asset(request: Request, body: AssetPatch) -> dict[str, Any]:
    svc = services(request)
    try:
        return assetsvc.update_asset(svc.db, _project(request), request.path_params["ip"], owner=body.owner, tags=body.tags,
                                     criticality=body.criticality, notes=body.notes,
                                     actor=request.state.user.username if request.state.user else "local")
    except assetsvc.AssetError as exc:
        raise ApiError(422 if "criticality" in str(exc) else 404, "invalid_asset", str(exc)) from None


class TriagePatch(BaseModel):
    status: str | None = Field(default=None, max_length=20)
    assignee: str | None = Field(default=None, max_length=80)
    suppression_minutes: int | None = Field(default=None, ge=5, le=525600)
    reason: str | None = Field(default=None, max_length=500)


@route("GET", "/triage", "Triage queue: findings and incidents with assignee, status and active suppression", "Triage")
def get_triage(request: Request) -> dict[str, Any]:
    db = services(request).db
    pid = _project(request)
    include = (qstr(request, "include_suppressed", maxlen=5) or "") in ("1", "true", "yes")
    return triagesvc.queue(db, pid, status=qstr(request, "status", set(triagesvc.STATUSES)), assignee=qstr(request, "assignee", maxlen=80), include_suppressed=include)


@route("PATCH", "/triage/{kind}/{id:int}", "Set the assignee, status or a time-boxed suppression on one item", "Triage", body=TriagePatch)
def patch_triage(request: Request, body: TriagePatch) -> dict[str, Any]:
    svc = services(request)
    try:
        return triagesvc.set_state(svc.db, _project(request), request.path_params["kind"], int(request.path_params["id"]),
                                   status=body.status, assignee=body.assignee, suppression_minutes=body.suppression_minutes,
                                   reason=body.reason, actor=request.state.user.username if request.state.user else "local")
    except triagesvc.TriageError as exc:
        raise ApiError(422, "invalid_triage", str(exc)) from None


@route("DELETE", "/triage/{kind}/{id:int}", "Clear the triage state of one item (back to 'new', no assignee, no suppression)", "Triage")
def delete_triage(request: Request) -> dict[str, Any]:
    svc = services(request)
    try:
        triagesvc.clear_state(svc.db, request.path_params["kind"], int(request.path_params["id"]))
    except triagesvc.TriageError as exc:
        raise ApiError(422, "invalid_triage", str(exc)) from None
    svc.db.audit("user", "triage.clear", f"{request.path_params['kind']}:{request.path_params['id']}")
    return {"cleared": True}
