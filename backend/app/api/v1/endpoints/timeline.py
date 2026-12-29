"""Entity timeline: one host's activity across every capture, on one axis."""
from __future__ import annotations

from typing import Any

from starlette.requests import Request

from ....services import membership
from ....services import timeline as timeline_svc
from ..common import ApiError, qint, qstr, route, services


@route("GET", "/timeline/{ip}", "One host across every capture: its flows, findings and incidents on one time axis, newest first", "Search")
def entity_timeline(request: Request) -> dict[str, Any]:
    svc = services(request)
    kinds = qstr(request, "kinds", maxlen=60)
    wanted = [k.strip() for k in kinds.split(",") if k.strip()] if kinds else None
    if wanted is not None:
        bad = [k for k in wanted if k not in timeline_svc.KINDS]
        if bad:
            raise ApiError(422, "invalid_kind", f"unknown kind(s): {', '.join(bad)}; use any of {', '.join(timeline_svc.KINDS)}")
    try:
        return timeline_svc.timeline(svc.db, request.state.user, request.path_params["ip"], kinds=wanted,
                                     project_id=qint(request, "project_id"),
                                     page=qint(request, "page", 1, 1, 10**6) or 1,
                                     page_size=qint(request, "page_size", 50, 1, timeline_svc.MAX_ROWS) or 50)
    except timeline_svc.TimelineError as exc:
        raise ApiError(exc.status, "invalid_entity", exc.message) from None
    except membership.MembershipError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from None
