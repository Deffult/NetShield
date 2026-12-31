"""Escalation: steps per severity, the record of who was paged, and "nobody answered" as a state."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import escalation as esc_svc
from ....services import notify as notify_svc
from ..common import ApiError, path_id, require_object_project, route, services


class StepIn(BaseModel):
    severity: str = Field(max_length=10)
    after_minutes: int
    channel_id: int
    enabled: bool = True


class PoliciesIn(BaseModel):
    steps: list[StepIn] = Field(default_factory=list)


def _notifier(request: Request) -> Any:
    return notify_svc.Notifier(services(request).db, services(request).settings)


@route("GET", "/escalation/policies", "Escalation steps per severity: how long before each channel is paged", "Triage")
def get_policies(request: Request) -> dict[str, Any]:
    return {"steps": esc_svc.policies(services(request).db),
            "note": "Each step fires once per incident, when its time has come and the incident is still unacknowledged."}


@route("PUT", "/escalation/policies", "Replace the escalation steps (all of them, in one decision)", "Triage", PoliciesIn, 200, role="admin")
def put_policies(request: Request, body: PoliciesIn) -> dict[str, Any]:
    svc = services(request)
    try:
        steps = esc_svc.set_policies(svc.db, [s.model_dump() for s in body.steps], request.state.user.username)
    except esc_svc.EscalationError as exc:
        raise ApiError(exc.status, "invalid_escalation_policy", exc.message) from None
    return {"steps": steps}


@route("POST", "/escalation/sweep", "Fire every escalation step that is due and has not fired, recording each outcome", "Triage", status=200, role="analyst")
def sweep(request: Request) -> dict[str, Any]:
    svc = services(request)
    return esc_svc.sweep(svc.db, _notifier(request))


@route("GET", "/escalation/incidents/{id:int}", "One incident's escalation state and the chain of who was paged and when", "Triage")
def incident_escalation(request: Request) -> dict[str, Any]:
    db = services(request).db
    iid = path_id(request)
    row = db.one("SELECT project_id FROM incidents WHERE id=?", (iid,))
    require_object_project(request, row["project_id"] if row else None)
    return esc_svc.state(db, iid)


@route("GET", "/escalation/unanswered", "Incidents where nobody answered, with the chain that shows who was paged", "Triage")
def unanswered(request: Request) -> dict[str, Any]:
    return esc_svc.unanswered(services(request).db)
