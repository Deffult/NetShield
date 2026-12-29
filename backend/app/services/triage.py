"""Triage queue: who owns an item, what state it is in, and time-boxed suppression.

A detection that nobody owns is a detection nobody acts on. This module adds the smallest workflow that makes
ownership real, without pretending to be a ticketing system:

* **assignee** - a free-text name (the analyst who owns it),
* **status** - new, assigned, in_progress, suppressed, closed,
* **suppression** - a *time-boxed* silence with a mandatory reason and an expiry. Suppression hides an item from
  the default queue and from notifications until it expires; it never deletes it, never hides it from an explicit
  ``include_suppressed`` request, and cannot be set without an expiry and a reason.

The queue is computed from findings and incidents joined with their triage row, so an item that has never been
touched still appears (as ``new``), and a suppression that has expired simply stops applying - no background job
needed to "un-suppress" anything.
"""
from __future__ import annotations

import time
from typing import Any

from ..database.db import Database, dumps, loads

STATUSES = ("new", "assigned", "in_progress", "suppressed", "closed")
KINDS = ("finding", "incident")
MAX_SUPPRESSION_DAYS = 365
MIN_SUPPRESSION_MINUTES = 5
MAX_TAGS = 10
MAX_TAG_LENGTH = 32


class TriageError(ValueError):
    pass


def normalise_tags(tags: list[str] | tuple[str, ...]) -> list[str]:
    """Lower-case, printable, de-duplicated tags, bounded in count and length.

    One normaliser for every caller, so a tag written by a single edit and a tag written by a bulk action are the same
    tag. A tag that would be stored differently from how it was searched for is a filter that quietly misses.
    """
    out: list[str] = []
    for raw in tags:
        t = "".join(ch for ch in str(raw) if ch.isprintable()).strip().lower()
        if not t:
            continue
        if len(t) > MAX_TAG_LENGTH:
            raise TriageError(f"tag {t[:16]!r} is longer than {MAX_TAG_LENGTH} characters")
        if t not in out:
            out.append(t)
    if len(out) > MAX_TAGS:
        raise TriageError(f"at most {MAX_TAGS} tags can be set at once")
    return out


def _key(kind: str, object_id: int) -> tuple[str, int]:
    if kind not in KINDS:
        raise TriageError(f"kind must be one of {', '.join(KINDS)}")
    return kind, int(object_id)


def set_state(db: Database, project_id: int, kind: str, object_id: int, *, status: str | None = None, assignee: str | None = None,
              suppression_minutes: int | None = None, reason: str | None = None, add_tags: tuple[str, ...] | list[str] = (),
              remove_tags: tuple[str, ...] | list[str] = (), actor: str = "") -> dict[str, Any]:
    kind, object_id = _key(kind, object_id)
    table = "findings" if kind == "finding" else "incidents"
    row = db.one(f"SELECT id, project_id FROM {table} WHERE id=?", (object_id,))
    if row is None or row["project_id"] != project_id:
        raise TriageError(f"{kind} #{object_id} does not exist in this project")
    now = time.time()
    existing = db.one("SELECT * FROM triage WHERE object_kind=? AND object_id=?", (kind, object_id))
    state: dict[str, Any] = dict(existing) if existing else {"status": "new", "assignee": "", "suppression_until": None, "reason": ""}
    state["tags"] = loads(existing["tags"], []) if existing else []
    if status is not None:
        if status not in STATUSES:
            raise TriageError(f"status must be one of {', '.join(STATUSES)}")
        state["status"] = status
    if assignee is not None:
        state["assignee"] = "".join(ch for ch in assignee if ch.isprintable())[:80]
        if state["assignee"] and state["status"] == "new":
            state["status"] = "assigned"
    if suppression_minutes is not None:
        if suppression_minutes < MIN_SUPPRESSION_MINUTES or suppression_minutes > MAX_SUPPRESSION_DAYS * 24 * 60:
            raise TriageError(f"suppression must be between {MIN_SUPPRESSION_MINUTES} minutes and {MAX_SUPPRESSION_DAYS} days")
        if not (reason or "").strip():
            raise TriageError("suppression needs a reason: it is a decision someone will have to review")
        state["suppression_until"] = now + suppression_minutes * 60
        state["status"] = "suppressed"
        state["reason"] = "".join(ch for ch in (reason or "") if ch.isprintable())[:500]
    if reason is not None and suppression_minutes is None:
        state["reason"] = "".join(ch for ch in reason if ch.isprintable())[:500]
    tags = list(state["tags"])
    if add_tags or remove_tags:
        drop = set(normalise_tags(remove_tags))
        tags = [t for t in tags if t not in drop]
        for t in normalise_tags(add_tags):
            if t not in tags:
                tags.append(t)
        if len(tags) > MAX_TAGS:
            raise TriageError(f"this item would carry {len(tags)} tags; at most {MAX_TAGS} are allowed")
    with db.transaction() as c:
        c.execute("""INSERT INTO triage(project_id,object_kind,object_id,status,assignee,suppression_until,reason,tags,updated_at,updated_by)
                     VALUES (?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(object_kind,object_id) DO UPDATE SET status=excluded.status, assignee=excluded.assignee,
                       suppression_until=excluded.suppression_until, reason=excluded.reason, tags=excluded.tags,
                       updated_at=excluded.updated_at, updated_by=excluded.updated_by""",
                  (project_id, kind, object_id, state["status"], state["assignee"], state["suppression_until"], state["reason"],
                   dumps(tags), now, actor or "user"))
    if kind == "incident" and state["status"] in ("assigned", "in_progress", "suppressed", "closed"):
        from . import sla as sla_svc

        sla_svc.acknowledge(db, object_id, actor or "user")  # first acknowledgement wins; a later one does not overwrite
    db.audit(actor or "user", "triage.update", f"{kind}:{object_id}", {"status": state["status"], "assignee": state["assignee"],
                                                                     "suppression_until": state["suppression_until"], "tags": tags})
    return get_state(db, kind, object_id) or {}


def get_state(db: Database, kind: str, object_id: int) -> dict[str, Any] | None:
    r = db.one("SELECT * FROM triage WHERE object_kind=? AND object_id=?", (kind, object_id))
    if r is None:
        return None
    d = dict(r)
    d["tags"] = loads(d.get("tags"), [])
    return d


def clear_state(db: Database, kind: str, object_id: int) -> bool:
    kind, object_id = _key(kind, object_id)
    return db.execute("DELETE FROM triage WHERE object_kind=? AND object_id=?", (kind, object_id)) is not None


def active_suppressions(db: Database, project_id: int, now: float | None = None) -> dict[tuple[str, int], dict[str, Any]]:
    """Suppressions that are still in force. Expired rows stay in the table as history but stop applying."""
    now = now or time.time()
    out: dict[tuple[str, int], dict[str, Any]] = {}
    for r in db.query("SELECT * FROM triage WHERE project_id=? AND suppression_until IS NOT NULL AND suppression_until > ?", (project_id, now)):
        out[(r["object_kind"], r["object_id"])] = dict(r)
    return out


def suppressed_incident_ids(db: Database, project_id: int) -> set[int]:
    return {oid for (kind, oid) in active_suppressions(db, project_id) if kind == "incident"}


def queue(db: Database, project_id: int, *, status: str | None = None, assignee: str | None = None, include_suppressed: bool = False,
          limit: int = 200) -> dict[str, Any]:
    now = time.time()
    sup = active_suppressions(db, project_id, now)
    items: list[dict[str, Any]] = []
    for r in db.query("""SELECT f.id, f.title, f.rule_id, f.severity, f.risk_score, f.confidence_score, f.first_seen, f.capture_id, f.src_ip, f.incident_id
                         FROM findings f WHERE f.project_id=? ORDER BY f.risk_score DESC LIMIT 1000""", (project_id,)):
        t = db.one("SELECT * FROM triage WHERE object_kind='finding' AND object_id=?", (r["id"],))
        state = _state_of(t, now)
        if not include_suppressed and state["suppressed"]:
            continue
        if status and state["status"] != status:
            continue
        if assignee and state["assignee"] != assignee:
            continue
        items.append({"kind": "finding", "id": r["id"], "title": r["title"], "rule_id": r["rule_id"], "severity": r["severity"],
                      "risk_score": r["risk_score"], "confidence_score": r["confidence_score"], "first_seen": r["first_seen"],
                      "capture_id": r["capture_id"], "src_ip": r["src_ip"], "incident_id": r["incident_id"], **state})
    for r in db.query("""SELECT id, title, category, severity, risk_score, confidence_score, first_seen, last_seen, capture_id, status AS incident_status, src_ips
                         FROM incidents WHERE project_id=? ORDER BY risk_score DESC LIMIT 500""", (project_id,)):
        t = db.one("SELECT * FROM triage WHERE object_kind='incident' AND object_id=?", (r["id"],))
        state = _state_of(t, now)
        if not include_suppressed and state["suppressed"]:
            continue
        if status and state["status"] != status:
            continue
        if assignee and state["assignee"] != assignee:
            continue
        items.append({"kind": "incident", "id": r["id"], "title": r["title"], "rule_id": None, "severity": r["severity"],
                      "risk_score": r["risk_score"], "confidence_score": r["confidence_score"], "first_seen": r["first_seen"],
                      "last_seen": r["last_seen"], "capture_id": r["capture_id"], "src_ip": loads(r["src_ips"], [None])[0],
                      "incident_status": r["incident_status"], **state})
    items.sort(key=lambda x: (-(x["risk_score"] or 0), x["first_seen"] or 0))
    return {"items": items[:limit], "count": len(items[:limit]), "total": len(items),
            "suppressed_hidden": 0 if include_suppressed else sum(1 for (k, _o) in sup if k in KINDS),
            "counts": {s: sum(1 for i in items if i["status"] == s) for s in STATUSES},
            "note": "Suppression is time-boxed and needs a reason. An expired suppression stops applying on its own; nothing is deleted."}


def _state_of(row: Any, now: float) -> dict[str, Any]:
    if row is None:
        return {"status": "new", "assignee": "", "suppression_until": None, "reason": "", "suppressed": False, "tags": []}
    until = row["suppression_until"]
    suppressed = bool(until and until > now and row["status"] == "suppressed")
    return {"status": row["status"], "assignee": row["assignee"], "suppression_until": until, "reason": row["reason"],
            "suppressed": suppressed, "tags": loads(row["tags"], [])}
