"""One search across findings, incidents, analyst notes and indicators.

What it is careful about:

* **The query is never a wildcard.** ``%`` and ``_`` are escaped and every LIKE carries ``ESCAPE``, so a search for ``%``
  looks for a percent sign instead of matching the whole table. A search box that turns one character into "everything"
  is a search box that hides the thing you were looking for.
* **The scope is the caller's.** Findings, incidents and notes are restricted to the projects this account may read, by the
  same membership clause the list endpoints use; an account with no membership gets an empty answer rather than everything.
  Indicators are the exception and say so in the response: they are a global, admin-managed list, not project data.
* **Ranking is explainable.** A match in the specific field (a finding's title, an indicator's value, an incident's title)
  outranks a match in the prose around it (summary, note body), and within the same rank the newer item comes first. The
  score is returned with each hit so nobody has to guess why something came first.

The search itself lives in ``services.investigations.run_search`` because a saved investigation re-runs the same query, and
two implementations of one search would drift apart.
"""
from __future__ import annotations

from typing import Any

from starlette.requests import Request

from ....services import investigations as inv_svc
from ....services import membership
from ..common import ApiError, qint, qstr, route, services

MIN_QUERY = inv_svc.MIN_QUERY
MAX_PER_KIND = inv_svc.MAX_PER_KIND
KINDS = inv_svc.KINDS


@route("GET", "/search", "Search findings, incidents, analyst notes and indicators in one call (filters: q, kinds, project_id, limit)", "Search")
def search(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = (qstr(request, "q", maxlen=200) or "").strip()
    if len(q) < MIN_QUERY:
        raise ApiError(422, "query_too_short", f"q must be at least {MIN_QUERY} characters: a shorter term matches everything")
    limit = min(max(1, qint(request, "limit", 20, 1) or 20), MAX_PER_KIND)
    kinds = [k.strip() for k in (qstr(request, "kinds", maxlen=120) or "").split(",") if k.strip()] or list(KINDS)
    unknown = [k for k in kinds if k not in KINDS]
    if unknown:
        raise ApiError(422, "unknown_kind", f"unknown kind(s) {', '.join(unknown)}; use any of {', '.join(KINDS)}")
    project = qint(request, "project_id", None, 1)
    allowed = membership.allowed_project_ids(db, request.state.user)
    items = inv_svc.run_search(db, allowed, q, kinds, limit, project)
    counts = {k: sum(1 for i in items if i["kind"] == k) for k in ("finding", "incident", "note", "indicator")}
    return {"query": q, "kinds": kinds, "limit_per_kind": limit, "counts": counts, "total": len(items),
            "items": items,
            "note": ("Findings, incidents and notes are restricted to the projects you may read; indicators are a global, "
                     "admin-managed list. score 3 is a match in the specific field (title, indicator value), 2 in the "
                     "prose (summary, note body). Wildcards in the query are literal.")}
