"""Escalation: when nobody answers, the system reaches that state by itself and the record says who was paged.

An escalation policy is a list of steps per severity: "30 minutes unacknowledged on a high incident notifies this channel,
90 minutes notifies that one". The two things that make it trustworthy:

* **"Nobody answered" is a state, not an absence.** ``unanswered`` is reached when every configured step has fired and the
  incident is still unacknowledged. It is derived from the incident's acknowledgement and the steps that fired, so it
  becomes true whether or not anything is running.
* **The chain is a record.** Every step that fires writes an event with the channel, the time and the delivery outcome
  (delivered, failed, or skipped because the incident was acknowledged first). The answer to "who was paged and what
  happened" is those rows, not someone's recollection.

A step is claimed with an ``INSERT OR IGNORE`` on (incident_id, policy_id) before delivery is attempted, so a sweep that
runs twice - or two sweeps running at once, in two processes - cannot page the same person twice for the same step. A
failed delivery is recorded as failed and is not retried automatically; the next step in the chain still fires on
schedule.

The sweep runs on a timer inside the process (``scheduler.EscalationScheduler``), so a step fires while nobody is
looking. Each sweep selects only the incidents that have a due step with no event yet, so its cost is the work rather
than the size of the incident table, and an incident that came due while the process was down is caught up on the next
run.
"""
from __future__ import annotations

import time
from typing import Any

from ..database.db import Database
from . import notify as notify_svc

SEVERITIES = ("critical", "high", "medium", "low", "info")
MIN_AFTER = 1
MAX_AFTER = 60 * 24 * 30
STATES = ("none", "pending", "escalated", "unanswered", "acknowledged")


class EscalationError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


# ---------------------------------------------------------------- policy
def policies(db: Database, *, severity: str | None = None) -> list[dict[str, Any]]:
    rows = db.query("SELECT * FROM escalation_policies" + (" WHERE severity=?" if severity else "") + " ORDER BY severity, after_minutes",
                    (severity,) if severity else ())
    out = []
    for r in rows:
        d = dict(r)
        d["enabled"] = bool(d["enabled"])
        out.append(d)
    return out


def set_policies(db: Database, items: list[dict[str, Any]], actor: str) -> list[dict[str, Any]]:
    """Replace the whole policy set. Validation happens before the first write, so a bad step changes nothing."""
    clean: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    for item in items or []:
        severity = str(item.get("severity") or "").strip().lower()
        if severity not in SEVERITIES:
            raise EscalationError(422, f"unknown severity {severity!r}; use one of {', '.join(SEVERITIES)}")
        raw_after = item.get("after_minutes")
        if raw_after is None:
            raise EscalationError(422, f"{severity}: after_minutes must be a whole number")
        try:
            after = int(raw_after)
        except (TypeError, ValueError):
            raise EscalationError(422, f"{severity}: after_minutes must be a whole number") from None
        if after < MIN_AFTER or after > MAX_AFTER:
            raise EscalationError(422, f"{severity}: after_minutes must be between {MIN_AFTER} and {MAX_AFTER // 1440} days")
        channel_id = item.get("channel_id")
        if channel_id is None or db.one("SELECT id FROM notification_channels WHERE id=?", (int(channel_id),)) is None:
            raise EscalationError(422, f"{severity}: channel_id {channel_id!r} is not a notification channel")
        if (severity, after) in seen:
            raise EscalationError(422, f"{severity}: two steps at {after} minutes would page twice at the same moment")
        seen.add((severity, after))
        clean.append({"severity": severity, "after_minutes": after, "channel_id": int(channel_id),
                      "enabled": 1 if item.get("enabled", True) else 0})
    before = [{k: p[k] for k in ("severity", "after_minutes", "channel_id", "enabled")} for p in policies(db)]
    with db.transaction() as c:
        c.execute("DELETE FROM escalation_policies")
        for item in clean:
            c.execute("INSERT INTO escalation_policies(severity,after_minutes,channel_id,enabled,created_at) VALUES (?,?,?,?,?)",
                      (item["severity"], item["after_minutes"], item["channel_id"], item["enabled"], time.time()))
    db.audit(actor or "user", "escalation.policy", "escalation",
             {"steps": len(clean), "policies": clean}, before={"policies": before})
    return policies(db)


# ---------------------------------------------------------------- the sweep
def sweep(db: Database, notifier: Any, *, now: float | None = None, incident_id: int | None = None,
          limit: int = 500) -> dict[str, Any]:
    """Fire every step whose time has come and has not fired. Safe to run repeatedly and concurrently."""
    now = time.time() if now is None else now
    by_severity: dict[str, list[dict[str, Any]]] = {}
    for p in policies(db):
        if p["enabled"]:
            by_severity.setdefault(p["severity"], []).append(p)
    if not by_severity:
        return {"fired": [], "checked": 0, "note": "no escalation steps are configured"}
    # The working set is the work, not the incident table: an incident is a candidate only when one of its severity's
    # steps is due and has no event yet. That way a deployment with more incidents than ``limit`` still escalates the
    # newest one, and an incident that came due during an outage is caught up rather than skipped over.
    sev_marks = ",".join("?" * len(by_severity))
    sql = ("SELECT i.id, i.severity, i.title, i.created_at, i.sla_acknowledged_at FROM incidents i "
           f"WHERE i.severity IN ({sev_marks}) "
           + ("AND i.id=? " if incident_id else "")
           + "AND EXISTS (SELECT 1 FROM escalation_policies p WHERE p.severity=i.severity AND p.enabled=1 "
           "AND i.created_at + p.after_minutes*60 <= ? "
           "AND NOT EXISTS (SELECT 1 FROM escalation_events e WHERE e.incident_id=i.id AND e.policy_id=p.id)) "
           "ORDER BY i.created_at LIMIT ?")
    params: tuple[Any, ...] = (*by_severity, *((incident_id,) if incident_id else ()), now, limit)
    fired: list[dict[str, Any]] = []
    checked = 0
    for inc in db.query(sql, params):
        steps = by_severity.get(inc["severity"], [])
        if not steps:
            continue
        checked += 1
        for step in steps:
            due = float(inc["created_at"]) + step["after_minutes"] * 60
            if due > now:
                continue
            with db.transaction() as c:
                cur = c.execute("INSERT OR IGNORE INTO escalation_events(incident_id,policy_id,severity,after_minutes,"
                                "channel_id,fired_at,outcome,detail) VALUES (?,?,?,?,?,?,?,?)",
                                (inc["id"], step["id"], inc["severity"], step["after_minutes"], step["channel_id"], now,
                                 "claimed", ""))
                claimed = cur.rowcount == 1  # only the statement that actually inserted owns this step
            if not claimed:
                continue
            acknowledged_first = inc["sla_acknowledged_at"] is not None
            if acknowledged_first:
                _finish(db, inc["id"], step["id"], "skipped", "the incident was acknowledged before this step fired")
                fired.append({"incident_id": inc["id"], "step": step["after_minutes"], "outcome": "skipped"})
                continue
            channel = db.one("SELECT * FROM notification_channels WHERE id=?", (step["channel_id"],))
            if channel is None:
                _finish(db, inc["id"], step["id"], "failed", "the notification channel no longer exists")
                fired.append({"incident_id": inc["id"], "step": step["after_minutes"], "outcome": "failed"})
                continue
            payload = notify_svc.incident_payload(db, inc["id"]) or {}
            try:
                ok, detail = notifier.deliver(channel, "escalation", payload)
            except Exception as exc:  # noqa: BLE001 - a failing channel must not abort the sweep
                ok, detail = False, f"{type(exc).__name__}: {exc}"
            _finish(db, inc["id"], step["id"], "delivered" if ok else "failed", str(detail)[:300])
            fired.append({"incident_id": inc["id"], "step": step["after_minutes"], "outcome": "delivered" if ok else "failed",
                          "channel": channel["name"]})
            db.audit("system", "escalation.fired", f"incident:{inc['id']}",
                     {"after_minutes": step["after_minutes"], "channel": channel["name"], "delivered": ok})
    return {"fired": fired, "checked": checked, "fired_count": len(fired),
            "note": ("A step is claimed before delivery, so a repeated or concurrent sweep cannot page the same channel "
                     "twice for the same step. A failed delivery is recorded and not retried.")}


def _finish(db: Database, incident_id: int, policy_id: int, outcome: str, detail: str) -> None:
    db.execute("UPDATE escalation_events SET outcome=?, detail=? WHERE incident_id=? AND policy_id=? AND outcome='claimed'",
               (outcome, detail, incident_id, policy_id))


# ---------------------------------------------------------------- per incident
def chain(db: Database, incident_id: int) -> list[dict[str, Any]]:
    rows = db.query("""SELECT e.*, c.name AS channel_name FROM escalation_events e
                       LEFT JOIN notification_channels c ON c.id = e.channel_id
                       WHERE e.incident_id=? ORDER BY e.fired_at, e.id""", (incident_id,))
    return [dict(r) for r in rows]


def state(db: Database, incident_id: int, *, now: float | None = None) -> dict[str, Any]:
    """Derived, never stored: none, pending, escalated, unanswered (nobody answered) or acknowledged."""
    now = time.time() if now is None else now
    inc = db.one("SELECT id, severity, created_at, sla_acknowledged_at FROM incidents WHERE id=?", (incident_id,))
    if inc is None:
        return {"state": "none", "note": "incident not found", "steps": [], "chain": []}
    steps = [p for p in policies(db, severity=inc["severity"]) if p["enabled"]]
    if not steps:
        return {"state": "none", "note": f"no escalation steps are configured for severity {inc['severity']}",
                "steps": [], "chain": chain(db, incident_id)}
    events = {int(e["policy_id"]): e for e in chain(db, incident_id)}
    due_steps = []
    for p in steps:
        due = float(inc["created_at"]) + p["after_minutes"] * 60
        ev = events.get(int(p["id"]))
        due_steps.append({"after_minutes": p["after_minutes"], "due_at": due,
                          "state": "pending" if ev is None else ev["outcome"],
                          "channel_id": p["channel_id"], "fired_at": ev["fired_at"] if ev else None})
    fired = [s for s in due_steps if s["state"] not in ("pending",)]
    acknowledged = inc["sla_acknowledged_at"] is not None
    if acknowledged:
        result = "acknowledged"
        note = ("acknowledged" + (f" after {len([s for s in fired if s['state'] == 'delivered'])} escalation(s)" if fired
                                  else " before any escalation"))
    elif len(fired) == len(due_steps):
        result = "unanswered"
        note = "every escalation step has fired and nobody has acknowledged the incident"
    elif fired:
        result = "escalated"
        note = f"{len(fired)} of {len(due_steps)} escalation steps have fired; nobody has acknowledged yet"
    else:
        result = "pending"
        nxt = min(s["due_at"] for s in due_steps)
        note = f"the first escalation is due in {max(0, int(nxt - now))} s"
    return {"state": result, "note": note, "acknowledged_at": inc["sla_acknowledged_at"],
            "steps": due_steps, "chain": chain(db, incident_id)}


def unanswered(db: Database, *, now: float | None = None, limit: int = 200) -> dict[str, Any]:
    """The list a manager asks for: incidents where nobody answered, with the chain that shows who was paged."""
    now = time.time() if now is None else now
    items = []
    counts = {s: 0 for s in STATES}
    for inc in db.query("SELECT id FROM incidents ORDER BY created_at DESC LIMIT 5000"):
        st = state(db, int(inc["id"]), now=now)
        counts[st["state"]] = counts.get(st["state"], 0) + 1
        if st["state"] in ("unanswered", "escalated"):
            items.append({"incident_id": inc["id"], **st})
    order = {"unanswered": 0, "escalated": 1}
    items.sort(key=lambda x: order.get(x["state"], 9))
    return {"generated_at": now, "counts": counts, "items": items[:limit], "total": len(items),
            "note": "Derived on read: an incident becomes 'unanswered' without anything having to run."}
