"""Bulk actions on the triage queue: one decision, applied to a selection, recorded per item.

An analyst who has 60 findings from the same scanner does not want to click 60 times, and a queue that is painful to
work is a queue that stops being worked. This module applies one action - assign, set status, suppress, tag, untag -
to a selection of findings or incidents.

Three rules make a bulk action safe to use:

* **The selection is explicit.** Either an id list or a filter, never "everything". A filter that matches more items
  than the cap is refused with the count, not silently truncated: a bulk action that quietly skipped half its target
  is worse than one that asked the analyst to narrow the filter.
* **Every item is recorded separately.** Each item goes through the same ``triage.set_state`` path a single-item edit
  uses, so each one produces its own audit row and its own before/after detail. One summary row names the action, the
  selection and the outcome counts.
* **Partial failure is reported, not hidden.** An id that is not in the project, or an item the action cannot apply
  to, comes back in ``items`` with ``ok: false`` and a reason while the rest still apply. The caller sees exactly
  which items were changed.

``dry_run`` resolves the selection and returns it without writing anything: no triage row, no tag, no audit entry.
"""
from __future__ import annotations

from typing import Any

from ..database.db import Database
from . import membership, triage as triagesvc

ACTIONS = ("assign", "status", "suppress", "tag", "untag")
KINDS = ("finding", "incident")
MAX_ITEMS = 500
MIN_REASON = 8

# Filters an analyst can select by, per kind. Anything else is refused rather than ignored: a filter that silently
# did nothing would apply the action to more items than the caller asked for.
COMMON_FILTERS = ("severity", "min_risk", "max_risk", "capture_id", "status", "assignee", "tag", "since", "until")
KIND_FILTERS = {
    "finding": COMMON_FILTERS + ("rule_id", "src_ip", "incident_id"),
    "incident": COMMON_FILTERS,
}


class BulkError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def _validate(kind: str, action: str, *, assignee: str | None, status: str | None, suppression_minutes: int | None,
              reason: str | None, tags: list[str] | None, ids: list[int] | None, filters: dict[str, Any] | None) -> list[str]:
    """Check the whole request before the first write, so a bad action cannot half-apply."""
    if kind not in KINDS:
        raise BulkError(422, f"kind must be one of {', '.join(KINDS)}")
    if action not in ACTIONS:
        raise BulkError(422, f"action must be one of {', '.join(ACTIONS)}")
    if action == "assign" and not (assignee or "").strip():
        raise BulkError(422, "assign needs an assignee")
    if action == "status":
        if status not in triagesvc.STATUSES:
            raise BulkError(422, f"status must be one of {', '.join(triagesvc.STATUSES)}")
    if action == "suppress":
        if suppression_minutes is None:
            raise BulkError(422, "suppress needs suppression_minutes: a suppression without an expiry never ends")
        if not (reason or "").strip() or len((reason or "").strip()) < MIN_REASON:
            raise BulkError(422, f"suppress needs a reason of at least {MIN_REASON} characters: it is a decision someone will review")
    if action in ("tag", "untag") and not tags:
        raise BulkError(422, f"{action} needs at least one tag")
    if not ids and not filters:
        raise BulkError(422, "give ids or a filter: a bulk action never means 'everything'")
    if ids and filters:
        raise BulkError(422, "give ids or a filter, not both: a selection has to mean one thing")
    if filters:
        allowed = KIND_FILTERS[kind]
        unknown = sorted(set(filters) - set(allowed))
        if unknown:
            raise BulkError(422, f"unknown filter {', '.join(unknown)} for {kind}; allowed: {', '.join(allowed)}")
    return [t for t in triagesvc.normalise_tags(tags or [])]


def _scope(user: Any, db: Database) -> tuple[str, list[Any]]:
    clause, params = membership.scope_clause(db, user) if user is not None else ("", [])
    return (f" AND {clause}" if clause else ""), list(params)


def _selection_sql(kind: str, project_id: int, filters: dict[str, Any], scope_sql: str, scope_params: list[Any]) -> tuple[str, list[Any]]:
    alias = "f" if kind == "finding" else "i"
    table = "findings" if kind == "finding" else "incidents"
    where = [f"{alias}.project_id = ?"]
    params: list[Any] = [project_id]
    if filters.get("severity") is not None:
        where.append(f"{alias}.severity = ?")
        params.append(str(filters["severity"]))
    if filters.get("min_risk") is not None:
        where.append(f"{alias}.risk_score >= ?")
        params.append(float(filters["min_risk"]))
    if filters.get("max_risk") is not None:
        where.append(f"{alias}.risk_score <= ?")
        params.append(float(filters["max_risk"]))
    if filters.get("capture_id") is not None:
        where.append(f"{alias}.capture_id = ?")
        params.append(int(filters["capture_id"]))
    if filters.get("since") is not None:
        where.append(f"{alias}.first_seen >= ?")
        params.append(float(filters["since"]))
    if filters.get("until") is not None:
        where.append(f"{alias}.first_seen <= ?")
        params.append(float(filters["until"]))
    if filters.get("status") is not None:
        if filters["status"] not in triagesvc.STATUSES:
            raise BulkError(422, f"status filter must be one of {', '.join(triagesvc.STATUSES)}")
        where.append("COALESCE(t.status,'new') = ?")
        params.append(filters["status"])
    if filters.get("assignee") is not None:
        where.append("COALESCE(t.assignee,'') = ?")
        params.append(str(filters["assignee"]))
    if filters.get("tag") is not None:
        tag = triagesvc.normalise_tags([filters["tag"]])[0]
        where.append("t.tags LIKE ?")
        params.append(f'%"{tag}"%')
    if kind == "finding":
        if filters.get("rule_id") is not None:
            where.append("f.rule_id = ?")
            params.append(str(filters["rule_id"]))
        if filters.get("incident_id") is not None:
            where.append("f.incident_id = ?")
            params.append(int(filters["incident_id"]))
        if filters.get("src_ip") is not None:
            where.append("(f.src_ip = ? OR f.dst_ips LIKE ?)")
            params.extend([str(filters["src_ip"]), f'%"{filters["src_ip"]}"%'])
    sql = (f"SELECT {alias}.id AS id FROM {table} {alias} "
           f"LEFT JOIN triage t ON t.object_kind = ? AND t.object_id = {alias}.id "
           f"WHERE {' AND '.join(where)}{scope_sql} ORDER BY {alias}.risk_score DESC, {alias}.id")
    return sql, [kind] + params + scope_params


def run(db: Database, project_id: int, *, action: str, kind: str = "finding", user: Any = None, ids: list[int] | None = None,
        filters: dict[str, Any] | None = None, assignee: str | None = None, status: str | None = None,
        suppression_minutes: int | None = None, reason: str | None = None, tags: list[str] | None = None,
        actor: str = "", dry_run: bool = False) -> dict[str, Any]:
    tags = _validate(kind, action, assignee=assignee, status=status, suppression_minutes=suppression_minutes,
                     reason=reason, tags=tags, ids=ids, filters=filters)
    scope_sql, scope_params = _scope(user, db)
    missing: list[dict[str, Any]] = []
    if ids:
        requested = sorted({int(i) for i in ids})
        if len(requested) > MAX_ITEMS:
            raise BulkError(422, f"{len(requested)} ids is more than the {MAX_ITEMS}-item cap; narrow the selection")
        table = "findings" if kind == "finding" else "incidents"
        rows = db.query(f"SELECT id FROM {table} WHERE id IN ({','.join('?' * len(requested))}){scope_sql}", (*requested, *scope_params))
        found = {int(r["id"]) for r in rows}
        missing = [{"id": i, "ok": False, "error": f"{kind} #{i} does not exist in a project you can act on"} for i in requested if i not in found]
        targets = [i for i in requested if i in found]
    else:
        sql, params = _selection_sql(kind, project_id, filters or {}, scope_sql, scope_params)
        matched = [int(r["id"]) for r in db.query(sql, params)]
        if len(matched) > MAX_ITEMS:
            raise BulkError(422, f"this selection matches {len(matched)} items, more than the {MAX_ITEMS}-item cap; "
                                 f"narrow the filter so the action applies to what you meant")
        targets = matched
    if not targets:
        return {"action": action, "kind": kind, "dry_run": bool(dry_run), "wrote": False, "selected": 0, "applied": 0,
                "failed": len(missing), "items": missing, "limit": MAX_ITEMS,
                "note": "nothing matched, so nothing was changed"}

    if dry_run:
        items = [{"id": i, "would_apply": True} for i in targets] + missing
        return {"action": action, "kind": kind, "dry_run": True, "wrote": False, "selected": len(targets), "applied": 0,
                "failed": len(missing), "items": items, "limit": MAX_ITEMS,
                "note": "dry run: the selection is resolved and returned, nothing was written and no audit entry was made"}

    results: list[dict[str, Any]] = []
    applied = 0
    for object_id in targets:
        try:
            triagesvc.set_state(db, project_id, kind, object_id,
                                status=status if action == "status" else None,
                                assignee=assignee if action == "assign" else None,
                                suppression_minutes=suppression_minutes if action == "suppress" else None,
                                reason=reason if action in ("suppress", "status") else None,
                                add_tags=tags if action == "tag" else (),
                                remove_tags=tags if action == "untag" else (),
                                actor=actor)
        except triagesvc.TriageError as exc:
            results.append({"id": object_id, "ok": False, "error": str(exc)})
            continue
        applied += 1
        results.append({"id": object_id, "ok": True})
    results.extend(missing)
    db.audit(actor or "user", "triage.bulk", f"{kind}s",
             {"action": action, "project_id": project_id, "selected": len(targets), "applied": applied,
              "failed": len(results) - applied, "ids": ids is not None, "filters": filters or {}})
    return {"action": action, "kind": kind, "dry_run": False, "wrote": applied > 0, "selected": len(targets),
            "applied": applied, "failed": len(results) - applied, "items": results, "limit": MAX_ITEMS,
            "note": "every item was recorded separately in the audit log; failed items are listed with their reason"}
