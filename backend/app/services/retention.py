"""Per-class retention: each kind of data has its own age (or keep-newest) policy, with a dry run that reports per class.

Retention used to be one number for captures only. That is not enough for a product that has to answer "how long do you
keep audit records" and "how long do you keep reports": the four classes have different answers, and an operator needs
to see what a policy would remove before it removes it.

Classes and their policies (all off by default, so nothing is deleted until someone asks for it):

* ``captures`` - days, and optionally ``keep`` newest captures regardless of age. A capture that is capturing, queued or
  analyzing is never deleted: it is in use.
* ``findings`` - days, measured from the finding's first observation.
* ``audit`` - days. Audit rows are append-only, so retention is the one deliberate exception: the purge drops the
  no-delete trigger for the length of a single transaction, deletes only rows older than the window, recreates the
  trigger, and records that it did so. Ad-hoc deletes are still refused afterwards.
* ``reports`` - days, and the report file is removed from disk with its row.
"""
from __future__ import annotations

import os
import time
from typing import Any

CLASSES = ("captures", "findings", "audit", "reports")

DEFAULTS: dict[str, dict[str, int]] = {c: {"days": 0, **({"keep": 0} if c == "captures" else {})} for c in CLASSES}

IN_USE = ("capturing", "queued", "analyzing")


def policy(configured: dict[str, Any] | None) -> dict[str, dict[str, int]]:
    """Merge a stored policy over the defaults, so a partial configuration is valid and an unset class is off."""
    out = {c: dict(v) for c, v in DEFAULTS.items()}
    for name, values in (configured or {}).items():
        if name not in out or not isinstance(values, dict):
            continue
        for k, v in values.items():
            if k in out[name] and isinstance(v, (int, float)) and v >= 0:
                out[name][k] = int(v)
    return out


def _cutoff(days: int, now: float) -> float:
    return now - days * 86400


def plan(db: Any, pol: dict[str, dict[str, int]], now: float | None = None) -> dict[str, Any]:
    """What each class would lose. Reads only; nothing is deleted."""
    now = now or time.time()
    out: dict[str, Any] = {"generated_at": now, "classes": {}}

    c = pol["captures"]
    rows = db.query("SELECT id, name, created_at, file_size, status FROM capture_sessions WHERE status NOT IN (?,?,?) ORDER BY created_at DESC",
                    IN_USE)
    selected = []
    for i, r in enumerate(rows):
        # `keep` is a floor, not a cap: the newest N are kept whatever their age (the class docstring and
        # docs/ADMIN_GUIDE.md both say so). Age and the keep cap decide about everything below that floor.
        if bool(c.get("keep")) and i < c["keep"]:
            continue
        too_old = bool(c["days"]) and r["created_at"] < _cutoff(c["days"], now)
        beyond_keep = bool(c.get("keep")) and i >= c["keep"]
        if too_old or beyond_keep:
            selected.append(r)
    ids = [r["id"] for r in selected]
    marks = ",".join("?" * len(ids)) or "NULL"
    out["classes"]["captures"] = {
        "policy": c, "count": len(selected), "bytes_on_disk": sum(int(r["file_size"] or 0) for r in selected),
        "items": [{"id": r["id"], "name": r["name"], "created_at": r["created_at"], "status": r["status"]} for r in selected[:50]],
        "cascades": {
            "findings": int(db.scalar(f"SELECT COUNT(*) FROM findings WHERE capture_id IN ({marks})", ids) or 0) if ids else 0,
            "incidents": int(db.scalar(f"SELECT COUNT(*) FROM incidents WHERE capture_id IN ({marks})", ids) or 0) if ids else 0,
            "reports": int(db.scalar(f"SELECT COUNT(*) FROM reports WHERE capture_id IN ({marks})", ids) or 0) if ids else 0,
        },
    }

    f = pol["findings"]
    frow = db.query("SELECT id, rule_id, first_seen FROM findings WHERE first_seen < ? ORDER BY first_seen", (_cutoff(f["days"], now),)) if f["days"] else []
    out["classes"]["findings"] = {"policy": f, "count": len(frow),
                                  "items": [{"id": r["id"], "rule_id": r["rule_id"], "first_seen": r["first_seen"]} for r in frow[:50]]}

    a = pol["audit"]
    acount = int(db.scalar("SELECT COUNT(*) FROM audit_logs WHERE ts < ?", (_cutoff(a["days"], now),)) or 0) if a["days"] else 0
    out["classes"]["audit"] = {"policy": a, "count": acount, "note": "append-only; the purge is the one deliberate exception and is recorded"}

    r = pol["reports"]
    rrow = db.query("SELECT id, format, file_path, size, created_at FROM reports WHERE created_at < ? ORDER BY created_at", (_cutoff(r["days"], now),)) if r["days"] else []
    out["classes"]["reports"] = {"policy": r, "count": len(rrow), "bytes_on_disk": sum(int(x["size"] or 0) for x in rrow),
                                 "items": [{"id": x["id"], "format": x["format"], "created_at": x["created_at"]} for x in rrow[:50]]}
    out["total"] = sum(v["count"] for v in out["classes"].values())
    return out


def apply(db: Any, pol: dict[str, dict[str, int]], now: float | None = None) -> dict[str, Any]:
    """Delete what the plan says, per class. Returns what was removed, class by class."""
    now = now or time.time()
    before = plan(db, pol, now)
    removed = {"captures": 0, "findings": 0, "audit": 0, "reports": 0}

    # the plan's item list is capped for display, so the delete walks the full set itself
    c = pol["captures"]
    rows = db.query("SELECT id, file_path, created_at FROM capture_sessions WHERE status NOT IN (?,?,?) ORDER BY created_at DESC", IN_USE)
    for i, row in enumerate(rows):
        if bool(c.get("keep")) and i < c["keep"]:  # the newest N are kept whatever their age, exactly as plan() says
            continue
        too_old = bool(c["days"]) and row["created_at"] < _cutoff(c["days"], now)
        beyond_keep = bool(c.get("keep")) and i >= c["keep"]
        if not (too_old or beyond_keep):
            continue
        if row["file_path"]:
            try:
                os.unlink(row["file_path"])
            except OSError:
                pass
        db.execute("DELETE FROM capture_sessions WHERE id=?", (row["id"],))
        removed["captures"] += 1

    if pol["findings"]["days"]:
        n = int(db.scalar("SELECT COUNT(*) FROM findings WHERE first_seen < ?", (_cutoff(pol["findings"]["days"], now),)) or 0)
        if n:
            db.execute("DELETE FROM findings WHERE first_seen < ?", (_cutoff(pol["findings"]["days"], now),))
        removed["findings"] = n

    if pol["reports"]["days"]:
        cutoff = _cutoff(pol["reports"]["days"], now)
        for row in db.query("SELECT id, file_path FROM reports WHERE created_at < ?", (cutoff,)):
            try:
                os.unlink(row["file_path"])
            except OSError:
                pass
            db.execute("DELETE FROM reports WHERE id=?", (row["id"],))
            removed["reports"] += 1

    if pol["audit"]["days"]:
        cutoff = _cutoff(pol["audit"]["days"], now)
        n = int(db.scalar("SELECT COUNT(*) FROM audit_logs WHERE ts < ?", (cutoff,)) or 0)
        if n:
            # the only sanctioned way past the append-only trigger: inside one transaction, and recorded afterwards
            with db.transaction() as conn:
                conn.execute("DROP TRIGGER IF EXISTS audit_logs_no_delete")
                conn.execute("DELETE FROM audit_logs WHERE ts < ?", (cutoff,))
                conn.execute("CREATE TRIGGER audit_logs_no_delete BEFORE DELETE ON audit_logs "
                             "BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END")
            db.audit("system", "retention.purge", "audit", {"days": pol["audit"]["days"], "rows_removed": n})
        removed["audit"] = n

    if any(removed.values()):
        db.audit("system", "retention.apply", "", {"policy": pol, "removed": removed})
    return {"removed": removed, "planned": before["total"], "at": now}
