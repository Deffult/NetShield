"""Notification channels (webhook, syslog, e-mail) for new high-risk incidents. Admin only: channels can reach other hosts and hold secrets."""
from __future__ import annotations

import json
import time
from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....core.secrets import box as secret_box
from ....services.notify import MASK, SECRET_FIELDS, ConfigError, public_config, validate_config
from ..common import ApiError, not_found, qint, route, services


class ChannelCreate(BaseModel):
    name: str = Field(min_length=1, max_length=60, pattern=r"^[\w .@:/-]+$")
    kind: str = Field(pattern="^(webhook|syslog|email)$")
    config: dict[str, Any]
    min_risk: float = Field(default=70, ge=0, le=100)
    enabled: bool = True


class ChannelPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=60, pattern=r"^[\w .@:/-]+$")
    config: dict[str, Any] | None = None
    min_risk: float | None = Field(default=None, ge=0, le=100)
    enabled: bool | None = None


def _sealed(kind: str, cfg: dict[str, Any], svc: Any) -> dict[str, Any]:
    """Seal the secret field before it is stored; the API only ever returns it masked."""
    field = SECRET_FIELDS.get(kind)
    if not field or not cfg.get(field):
        return cfg
    out = dict(cfg)
    out[field] = secret_box(svc.settings).seal(str(cfg[field]))
    return out


def _row(r: Any) -> dict[str, Any]:
    cfg = json.loads(r["config"])
    last = None
    return {"id": r["id"], "name": r["name"], "kind": r["kind"], "config": public_config(r["kind"], cfg), "min_risk": r["min_risk"], "enabled": bool(r["enabled"]),
            "created_by": r["created_by"], "created_at": r["created_at"], "updated_at": r["updated_at"], "last_delivery": last}


def _validate(kind: str, cfg: dict[str, Any]) -> dict[str, Any]:
    try:
        return validate_config(kind, cfg)
    except ConfigError as exc:
        raise ApiError(422, "validation_error", str(exc)) from None


@route("GET", "/notification-channels", "List notification channels (secrets are masked)", "Notifications", role="admin")
def list_channels(request: Request) -> dict[str, Any]:
    db = services(request).db
    items = []
    for r in db.query("SELECT * FROM notification_channels ORDER BY id"):
        d = _row(r)
        last = db.one("SELECT ts, ok, detail, kind FROM notification_log WHERE channel_id=? ORDER BY id DESC LIMIT 1", (r["id"],))
        d["last_delivery"] = dict(last) if last else None
        items.append(d)
    return {"items": items}


@route("POST", "/notification-channels", "Create a notification channel", "Notifications", ChannelCreate, status=201, role="admin")
def create_channel(request: Request, body: ChannelCreate) -> dict[str, Any]:
    svc = services(request)
    db = svc.db
    cfg = _sealed(body.kind, _validate(body.kind, body.config), svc)
    if db.one("SELECT 1 FROM notification_channels WHERE name=?", (body.name,)):
        raise ApiError(409, "conflict", "a channel with this name already exists")
    if db.scalar("SELECT COUNT(*) FROM notification_channels") >= 20:
        raise ApiError(409, "limit_reached", "at most 20 channels")
    from ....core.security import CURRENT_ACTOR
    now = time.time()
    cid = db.execute("INSERT INTO notification_channels(name,kind,config,min_risk,enabled,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)",
                     (body.name, body.kind, json.dumps(cfg), body.min_risk, int(body.enabled), CURRENT_ACTOR.get() or "", now, now))
    db.audit("user", "notification_channel.create", f"channel:{cid}", {"name": body.name, "kind": body.kind, "min_risk": body.min_risk})
    return _row(db.one("SELECT * FROM notification_channels WHERE id=?", (cid,)))


@route("PATCH", "/notification-channels/{id:int}", "Change a channel (a secret sent as ******** or omitted is kept)", "Notifications", ChannelPatch, role="admin")
def patch_channel(request: Request, body: ChannelPatch) -> dict[str, Any]:
    svc = services(request)
    db = svc.db
    cid = int(request.path_params["id"])
    r = db.one("SELECT * FROM notification_channels WHERE id=?", (cid,))
    if r is None:
        raise not_found("channel")
    cfg = json.loads(r["config"])
    if body.config is not None:
        new = dict(body.config)
        f = SECRET_FIELDS.get(r["kind"])
        if f and new.get(f, MASK) == MASK:
            new[f] = cfg.get(f, "")
        cfg = _sealed(r["kind"], _validate(r["kind"], new), svc)
    if body.name and body.name != r["name"] and db.one("SELECT 1 FROM notification_channels WHERE name=?", (body.name,)):
        raise ApiError(409, "conflict", "a channel with this name already exists")
    db.execute("UPDATE notification_channels SET name=?, config=?, min_risk=?, enabled=?, updated_at=? WHERE id=?",
               (body.name or r["name"], json.dumps(cfg), r["min_risk"] if body.min_risk is None else body.min_risk, int(r["enabled"] if body.enabled is None else body.enabled), time.time(), cid))
    db.audit("user", "notification_channel.update", f"channel:{cid}", {"fields": sorted(k for k, v in body.model_dump().items() if v is not None)})
    return _row(db.one("SELECT * FROM notification_channels WHERE id=?", (cid,)))


@route("DELETE", "/notification-channels/{id:int}", "Delete a channel and its delivery log", "Notifications", role="admin")
def delete_channel(request: Request) -> dict[str, Any]:
    db = services(request).db
    cid = int(request.path_params["id"])
    if db.one("SELECT 1 FROM notification_channels WHERE id=?", (cid,)) is None:
        raise not_found("channel")
    db.execute("DELETE FROM notification_channels WHERE id=?", (cid,))
    db.audit("user", "notification_channel.delete", f"channel:{cid}")
    return {"deleted": cid}


@route("POST", "/notification-channels/{id:int}/test", "Send a test message through a channel now and report the result", "Notifications", role="admin")
def test_channel(request: Request) -> dict[str, Any]:
    svc = services(request)
    cid = int(request.path_params["id"])
    r = svc.db.one("SELECT * FROM notification_channels WHERE id=?", (cid,))
    if r is None:
        raise not_found("channel")
    ok, detail = svc.notifier.send_test(r)
    svc.db.audit("user", "notification_channel.test", f"channel:{cid}", {"ok": ok})
    return {"ok": ok, "detail": detail}


@route("GET", "/notification-log", "Delivery log (newest first); optional channel_id", "Notifications", role="admin")
def notification_log(request: Request) -> dict[str, Any]:
    db = services(request).db
    ch = qint(request, "channel_id", None, 1)
    n = qint(request, "limit", 100, 1, 500) or 100
    rows = db.query("SELECT l.*, c.name AS channel FROM notification_log l JOIN notification_channels c ON c.id=l.channel_id " + ("WHERE l.channel_id=? " if ch else "") + "ORDER BY l.id DESC LIMIT ?", ([ch, n] if ch else [n]))
    return {"items": [dict(r) for r in rows]}
