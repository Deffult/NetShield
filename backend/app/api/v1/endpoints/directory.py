"""The directory sync: configure it, read its state, and run it - with the credential never coming back out."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....core.secrets import box as secret_box
from ....services import directory_sync as sync_svc
from ..common import ApiError, route, services


class DirectoryIn(BaseModel):
    enabled: bool | None = None
    url: str | None = Field(default=None, max_length=200)
    bind_dn: str | None = Field(default=None, max_length=300)
    bind_password: str | None = Field(default=None, max_length=300)
    base_dn: str | None = Field(default=None, max_length=300)
    group_attribute: str | None = Field(default=None, max_length=60)
    user_attribute: str | None = Field(default=None, max_length=60)
    group_map: dict[str, dict[str, Any]] | None = None
    default_role: str | None = Field(default=None, max_length=20)
    sync_seconds: int | None = Field(default=None, ge=0, le=86400)


def _cfg(svc: Any) -> dict[str, Any]:
    return sync_svc.config(svc.get_settings().get("directory"))


@route("GET", "/directory", "The directory sync: its configuration (credential masked), its last run and the memberships it grants", "Security", role="admin")
def directory_status(request: Request) -> dict[str, Any]:
    svc = services(request)
    return sync_svc.status(svc.db, _cfg(svc))


@route("PATCH", "/directory", "Configure the LDAP group sync: url, bind, the group-to-role map and how often it runs (admin)", "Security",
       DirectoryIn, role="admin")
def configure_directory(request: Request, body: DirectoryIn) -> dict[str, Any]:
    """The bind credential is sealed here and only here; no route returns it, and the mask means "leave it alone"."""
    svc = services(request)
    current = _cfg(svc)
    before = sync_svc.public_config(current)
    change = body.model_dump(exclude_none=True)
    try:
        merged = sync_svc.validate(svc.db, change, current)
    except sync_svc.DirectoryError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from None
    if change.get("bind_password") and change["bind_password"] != sync_svc.MASK:
        merged["bind_password"] = secret_box(svc.settings).seal(str(change["bind_password"]))
    saved = svc.get_settings()
    saved["directory"] = merged
    svc.save_settings(saved)
    svc.set_directory_interval(float(merged["sync_seconds"]))
    after = sync_svc.public_config(merged)
    svc.db.audit(request.state.user.username, "directory.configure", "directory", after, before=before)
    return sync_svc.status(svc.db, merged)


@route("POST", "/directory/sync", "Read the directory now and apply the group mapping; a run that fails changes nothing", "Security",
       status=200, role="admin")
def run_directory_sync(request: Request) -> dict[str, Any]:
    svc = services(request)
    cfg = _cfg(svc)
    if not cfg.get("enabled"):
        raise ApiError(409, "directory_disabled", "the directory sync is off; enable it before running it")
    out = sync_svc.sync(svc.db, svc.settings, cfg)
    svc.db.audit(request.state.user.username, "directory.sync_now", "directory",
                 {"ok": out.get("ok"), "added": out.get("added"), "removed": out.get("removed"), "error": out.get("error")})
    if not out.get("ok"):
        raise ApiError(502, "directory_unreadable", out["error"] + "; nothing was changed, the previous mapping stands")
    return out
