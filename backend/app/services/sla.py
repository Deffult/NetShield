"""SLA timers per severity: a deadline stored once, and a state derived from it on every read.

The failure that matters with an SLA is not a wrong number, it is a timer that silently stops: a background sweep that
dies, a job that runs late, a clock that moves. So there is no timer here.

* **The deadline is computed once, from the incident's start, and stored.** ``sla_due_at`` and ``sla_response_minutes``
  are written when the incident is created and never moved. A scheduler that never runs, or runs an hour late, cannot
  push a deadline out; there is nothing to increment.
* **The state is derived on read** from ``sla_due_at`` and ``sla_acknowledged_at``. Nothing has to run for a breach to
  be visible: ``GET /api/v1/incidents/{id}`` and ``GET /api/v1/sla/status`` compute it from the clock at the moment they
  are asked. A process that was down for a day reports breaches the moment it answers.
* **A policy change does not rewrite history.** Each incident keeps the response target it was created under, so
  tightening the policy today does not make last week's incidents retroactively breached. New incidents use the new
  targets.
* **Acknowledging is what meets the SLA**, not closing. An incident acknowledged before its deadline is ``met`` even if
  it is still open; one acknowledged after is ``met_late``; one never acknowledged is ``open`` or ``breached``.

Severities without a configured target get no SLA (``state: "none"``) rather than a made-up number.
"""
from __future__ import annotations

import time
from typing import Any

from ..database.db import Database, dumps, loads

SEVERITIES = ("critical", "high", "medium", "low", "info")
DEFAULT_TARGETS = {"critical": 60, "high": 240, "medium": 1440, "low": 4320}  # minutes; info has no target by default
DUE_SOON_FRACTION = 0.25   # "due_soon" when a quarter of the window is left
MIN_TARGET = 5
MAX_TARGET = 60 * 24 * 30
SETTINGS_KEY = "sla_targets"


class SlaError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


# ---------------------------------------------------------------- policy
def targets(db: Database) -> dict[str, int]:
    row = db.one("SELECT value FROM settings WHERE key=?", (SETTINGS_KEY,))
    stored = loads(row["value"], {}) if row else {}
    out = dict(DEFAULT_TARGETS)
    for sev, minutes in (stored or {}).items():
        if sev in SEVERITIES:
            out[sev] = int(minutes)
    return out


def set_targets(db: Database, values: dict[str, int], actor: str) -> dict[str, int]:
    clean: dict[str, int] = {}
    for sev, minutes in (values or {}).items():
        if sev not in SEVERITIES:
            raise SlaError(422, f"unknown severity {sev!r}; use one of {', '.join(SEVERITIES)}")
        try:
            minutes = int(minutes)
        except (TypeError, ValueError):
            raise SlaError(422, f"{sev}: the target must be a whole number of minutes") from None
        if minutes < MIN_TARGET or minutes > MAX_TARGET:
            raise SlaError(422, f"{sev}: the target must be between {MIN_TARGET} minutes and {MAX_TARGET // 1440} days")
        clean[sev] = minutes
    before = targets(db)
    db.execute("INSERT INTO settings(key,value,updated_at) VALUES (?,?,?) "
               "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
               (SETTINGS_KEY, dumps(clean), time.time()))
    db.audit(actor or "user", "sla.policy", "sla", {"targets": clean}, before={"targets": before})
    return targets(db)


# ---------------------------------------------------------------- per incident
def stamp(db: Database, incident_id: int, severity: str, *, started_at: float | None = None) -> dict[str, Any] | None:
    """Record the deadline once. Idempotent: a second call never moves an existing deadline."""
    row = db.one("SELECT sla_due_at, created_at FROM incidents WHERE id=?", (incident_id,))
    if row is None:
        return None
    if row["sla_due_at"] is not None:
        return None  # already stamped: the deadline does not move
    minutes = targets(db).get(severity)
    if not minutes:
        return None
    start = float(started_at if started_at is not None else row["created_at"])
    due = start + minutes * 60
    db.execute("UPDATE incidents SET sla_started_at=?, sla_due_at=?, sla_response_minutes=? WHERE id=? AND sla_due_at IS NULL",
               (start, due, minutes, incident_id))
    return {"started_at": start, "due_at": due, "response_minutes": minutes}


def acknowledge(db: Database, incident_id: int, actor: str, *, now: float | None = None) -> dict[str, Any] | None:
    """Acknowledge once. A later acknowledgement does not overwrite the first one."""
    now = time.time() if now is None else now
    row = db.one("SELECT sla_acknowledged_at FROM incidents WHERE id=?", (incident_id,))
    if row is None:
        return None
    if row["sla_acknowledged_at"] is not None:
        return state(db, incident_id, now=now)
    db.execute("UPDATE incidents SET sla_acknowledged_at=? WHERE id=? AND sla_acknowledged_at IS NULL", (now, incident_id))
    db.audit(actor or "user", "incident.acknowledged", f"incident:{incident_id}", {"at": now})
    return state(db, incident_id, now=now)


def state(db: Database, incident_id: int, *, now: float | None = None) -> dict[str, Any] | None:
    """The SLA state, derived from the stored deadline. Never writes."""
    now = time.time() if now is None else now
    row = db.one("SELECT id, severity, sla_started_at, sla_due_at, sla_response_minutes, sla_acknowledged_at "
                 "FROM incidents WHERE id=?", (incident_id,))
    if row is None:
        return None
    return _derive(dict(row), now)


def _derive(row: dict[str, Any], now: float) -> dict[str, Any]:
    due = row.get("sla_due_at")
    if due is None:
        return {"state": "none", "note": "no response target is configured for this severity", "due_at": None,
                "started_at": row.get("sla_started_at"), "response_minutes": row.get("sla_response_minutes"),
                "acknowledged_at": row.get("sla_acknowledged_at"), "remaining_seconds": None, "overdue_seconds": None}
    due = float(due)
    ack = row.get("sla_acknowledged_at")
    window = float(row.get("sla_response_minutes") or 0) * 60
    remaining = due - now
    if ack is not None:
        ack = float(ack)
        late = ack > due
        return {"state": "met_late" if late else "met", "due_at": due, "started_at": row.get("sla_started_at"),
                "response_minutes": row.get("sla_response_minutes"), "acknowledged_at": ack,
                "remaining_seconds": round(remaining, 1),
                "overdue_seconds": round(max(0.0, ack - due), 1) if late else 0.0,
                "note": "acknowledged after the deadline" if late else "acknowledged within the deadline"}
    if remaining < 0:
        return {"state": "breached", "due_at": due, "started_at": row.get("sla_started_at"),
                "response_minutes": row.get("sla_response_minutes"), "acknowledged_at": None,
                "remaining_seconds": round(remaining, 1), "overdue_seconds": round(-remaining, 1),
                "note": "past its deadline and never acknowledged"}
    soon = window and remaining <= window * DUE_SOON_FRACTION
    return {"state": "due_soon" if soon else "open", "due_at": due, "started_at": row.get("sla_started_at"),
            "response_minutes": row.get("sla_response_minutes"), "acknowledged_at": None,
            "remaining_seconds": round(remaining, 1), "overdue_seconds": 0.0,
            "note": "inside the last quarter of its window" if soon else "inside its response window"}


def status(db: Database, project_id: int | None = None, *, project_ids: list[int] | None = None,
           now: float | None = None, limit: int = 200) -> dict[str, Any]:
    """Every incident's SLA state, worst first. Computed on read: nothing has to have run for a breach to appear.

    ``project_ids`` restricts the answer to a set of projects (a caller's memberships) when no single project is named;
    ``None`` means every project and is for a global administrator.
    """
    now = time.time() if now is None else now
    if project_id is not None:
        where, params = "WHERE project_id = ?", [project_id]
    elif project_ids is not None:
        where = f"WHERE project_id IN ({','.join('?' * len(project_ids))})" if project_ids else "WHERE 1=0"
        params = list(project_ids)
    else:
        where, params = "", []
    rows = db.query(f"""SELECT id, project_id, title, severity, status, created_at, sla_started_at, sla_due_at,
                               sla_response_minutes, sla_acknowledged_at
                        FROM incidents {where} ORDER BY COALESCE(sla_due_at, created_at) LIMIT 5000""", params)
    items = []
    counts = {"breached": 0, "due_soon": 0, "open": 0, "met": 0, "met_late": 0, "none": 0}
    for r in rows:
        d = _derive(dict(r), now)
        counts[d["state"]] = counts.get(d["state"], 0) + 1
        items.append({"incident_id": r["id"], "project_id": r["project_id"], "title": r["title"], "severity": r["severity"],
                      "incident_status": r["status"], **d})
    order = {"breached": 0, "met_late": 1, "due_soon": 2, "open": 3, "met": 4, "none": 5}
    items.sort(key=lambda x: (order.get(x["state"], 9), x["due_at"] or 0))
    return {"generated_at": now, "counts": counts, "items": items[:limit], "total": len(items),
            "note": ("Deadlines are stored once, when an incident is created, and never moved. The state is computed from "
                     "the clock at the moment you ask, so a process that was down still reports the breaches it missed.")}


def stamp_missing(db: Database, *, now: float | None = None) -> int:
    """Stamp incidents created before this feature existed, or whose severity had no target at the time.

    Uses the incident's own creation time, never the current time: back-filling from "now" would give an old incident a
    fresh window and quietly extend its deadline.
    """
    now = time.time() if now is None else now
    stamped = 0
    for r in db.query("SELECT id, severity, created_at FROM incidents WHERE sla_due_at IS NULL"):
        if stamp(db, int(r["id"]), r["severity"], started_at=float(r["created_at"])) is not None:
            stamped += 1
    return stamped
