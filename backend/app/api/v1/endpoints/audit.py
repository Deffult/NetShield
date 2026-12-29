"""The audit log: read-only, filterable, and impossible to edit from the application."""
from __future__ import annotations

import json
from typing import Any

from starlette.requests import Request

from ....database.db import loads
from ..common import Query, paged, qstr, route, services


@route("GET", "/audit", "Audit log: every state-changing action with actor, time, target and the prior value where one applies", "System", role="analyst")
def list_audit(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = Query(request, {"time": "ts", "actor": "actor", "action": "action"}, "time")
    q.eq("actor", "actor")
    action = qstr(request, "action", maxlen=80)
    if action:
        q.add("action LIKE ?", f"{action}%")
    target = qstr(request, "target", maxlen=120)
    if target:
        q.add("target LIKE ?", f"%{target}%")
    total = db.scalar(f"SELECT COUNT(*) FROM audit_logs {q.where}", q.params)
    tail, p = q.page_sql()
    rows = db.query(f"SELECT id, ts, actor, action, target, detail, before FROM audit_logs {q.where} {tail}", q.params + p)
    items = []
    for r in rows:
        d = dict(r)
        d["detail"] = loads(d.get("detail") or "{}", {})
        d["before"] = loads(d["before"], None) if d.get("before") else None
        items.append(d)
    return paged(items, total, q)


@route("GET", "/audit/actions", "The distinct audit actions recorded on this instance, with counts", "System", role="analyst")
def audit_actions(request: Request) -> dict[str, Any]:
    db = services(request).db
    rows = db.query("SELECT action, COUNT(*) AS n, MAX(ts) AS last FROM audit_logs GROUP BY action ORDER BY n DESC")
    return {"items": [dict(r) for r in rows], "total": len(rows),
            "note": "The log is append-only: the application cannot update or delete a row (database triggers enforce it)."}
