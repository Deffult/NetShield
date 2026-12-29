"""Sensor health: which continuous feeds are receiving, and the alert when one goes quiet while the board looks green."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import sensor_health as health_svc
from ..common import route, services


class SensorHealthIn(BaseModel):
    stale_after_seconds: int | None = Field(default=None, ge=0, le=604_800)
    sweep_seconds: int | None = Field(default=None, ge=5, le=3600)


@route("GET", "/sensor-health", "Every continuous feed, when it last received data, and the alerts raised when one went quiet", "System")
def sensor_health_view(request: Request) -> dict[str, Any]:
    svc = services(request)
    return health_svc.report(svc.db, svc.netflow, svc.sensor_health_config())


@route("PATCH", "/sensor-health", "How long a feed may be silent before it is stale, and how often that is checked (admin)", "System",
       SensorHealthIn, role="admin")
def configure_sensor_health(request: Request, body: SensorHealthIn) -> dict[str, Any]:
    """Silence that pages is a decision an operator makes; the change is audited with both states."""
    svc = services(request)
    before = svc.sensor_health_config()
    merged = {**before, **body.model_dump(exclude_none=True)}
    after = health_svc.config(merged)
    saved = svc.get_settings()
    saved["sensor_health"] = after
    svc.save_settings(saved)
    svc.set_sensor_health_interval(after["sweep_seconds"])
    svc.db.audit(request.state.user.username, "sensor_health.configure", "sensor_health", after, before=before)
    return health_svc.report(svc.db, svc.netflow, after)
