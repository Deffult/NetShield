"""SLA timers: the policy, the per-incident state, and the acknowledgement that stops the clock."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import sla as slasvc
from ..common import ApiError, path_id, qint, route, services


class PolicyIn(BaseModel):
    targets: dict[str, int] = Field(default_factory=dict)


def _project(request: Request) -> int | None:
    return qint(request, "project_id")


@route("GET", "/sla/policy", "Response targets per severity, in minutes", "Triage")
def get_policy(request: Request) -> dict[str, Any]:
    return {"targets": slasvc.targets(services(request).db),
            "note": ("Targets apply to incidents created after they are set. An incident keeps the target it was created "
                     "under, so changing the policy never makes an old incident retroactively breached.")}


@route("PUT", "/sla/policy", "Set the response target per severity, in minutes", "Triage", PolicyIn, 200, role="admin")
def put_policy(request: Request, body: PolicyIn) -> dict[str, Any]:
    svc = services(request)
    try:
        return {"targets": slasvc.set_targets(svc.db, body.targets, request.state.user.username)}
    except slasvc.SlaError as exc:
        raise ApiError(exc.status, "invalid_sla_policy", exc.message) from None


@route("GET", "/sla/status", "Every incident's SLA state, worst first: computed from the stored deadline when you ask", "Triage")
def get_status(request: Request) -> dict[str, Any]:
    svc = services(request)
    # Opportunistic escalation: a sweep runs whenever someone looks at the board, so a process that was down catches up
    # here rather than only when an administrator remembers to call the sweep. No background schedule exists yet.
    from ....services import escalation as esc_svc
    from ....services import notify as notify_svc

    from ....services import membership

    swept = esc_svc.sweep(svc.db, notify_svc.Notifier(svc.db, svc.settings))
    project_id = _project(request)
    # No project named: the board shows the caller's own projects, not every project on the install.
    out = slasvc.status(svc.db, project_id,
                        project_ids=None if project_id is not None else membership.allowed_project_ids(svc.db, request.state.user))
    out["escalation"] = {"fired_now": len(swept["fired"]), "note": swept["note"]}
    return out


@route("POST", "/incidents/{id:int}/ack", "Acknowledge an incident, which is what meets its response target", "Incidents", status=200, role="analyst")
def acknowledge(request: Request) -> dict[str, Any]:
    svc = services(request)
    out = slasvc.acknowledge(svc.db, path_id(request), request.state.user.username if request.state.user else "local")
    if out is None:
        raise ApiError(404, "not_found", "incident not found")
    return out
