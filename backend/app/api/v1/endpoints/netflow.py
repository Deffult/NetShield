"""NetFlow collector: the listener's status, who may turn it on, and flushing what arrived into an analysis."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ..common import ApiError, route, services


class CollectorIn(BaseModel):
    enabled: bool | None = None
    bind_host: str | None = Field(default=None, max_length=120)
    port: int | None = Field(default=None, ge=0, le=65535)
    project_id: int | None = None
    max_datagram_bytes: int | None = Field(default=None, ge=64, le=65535)
    queue_max: int | None = Field(default=None, ge=1, le=1_000_000)


@route("GET", "/netflow/collector", "The NetFlow listener: whether it is on, where it is bound, and what it has dropped", "Captures")
def collector_status(request: Request) -> dict[str, Any]:
    return services(request).netflow.status()


@route("PATCH", "/netflow/collector", "Turn the NetFlow listener on or off, and set where it binds (admin)", "Captures", CollectorIn, role="admin")
def configure_collector(request: Request, body: CollectorIn) -> dict[str, Any]:
    """Off by default; enabling it opens an unauthenticated UDP port, so the change is recorded with both states."""
    svc = services(request)
    before = svc.netflow.status()
    cfg = dict(svc.netflow.config)
    for k, v in body.model_dump(exclude_none=True).items():
        cfg[k] = v
    if cfg.get("bind_host") in (None, ""):
        raise ApiError(422, "invalid_bind", "bind_host must be set explicitly; loopback is the default, 0.0.0.0 is not")
    out = svc.netflow.configure(cfg)
    saved = svc.get_settings()
    saved["netflow"] = {k: svc.netflow.config[k] for k in ("enabled", "bind_host", "port", "project_id",
                                                           "max_datagram_bytes", "queue_max")}
    svc.save_settings(saved)
    svc.db.audit(request.state.user.username, "netflow.configure", "netflow",
                 {"state": out["state"], "enabled": out["enabled"], "bind": out["bind"], "error": out["error"]},
                 before={"enabled": before["enabled"], "bind": before["bind"], "state": before["state"]})
    if out["state"] == "error":
        raise ApiError(409, "collector_error", f"the listener could not start: {out['error']}")
    return out


@route("POST", "/netflow/flush", "Close the current NetFlow capture and queue its analysis; a new capture starts for what arrives next", "Captures", status=200, role="analyst")
def flush_collector(request: Request) -> dict[str, Any]:
    svc = services(request)
    out = svc.netflow.flush()
    if out["capture_id"] is None:
        return out
    svc.db.audit(request.state.user.username, "netflow.flush", f"capture:{out['capture_id']}", {"flows": out["flows"]})
    try:
        out["job_id"] = svc.analysis.submit(int(out["capture_id"]))
    except Exception as exc:  # a full queue must not lose the capture: it is recorded and analysable later
        out["error"] = f"{type(exc).__name__}: {exc}"
        out["note"] = "the capture is recorded but its analysis was not queued; analyse it from the captures list"
    return out
