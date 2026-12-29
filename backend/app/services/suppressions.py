"""Suppressions: a first-class record that an analyst has decided a finding is expected.

A suppression is not a deletion and not a mute switch buried in a rule. It is a row that says **what** is suppressed,
**why**, **who** decided, and **until when** - and the expiry is evaluated on every read, so an expired suppression stops
suppressing by itself. Nobody has to remember to clean up, and nothing has to run for it to take effect.

Two scopes:

* ``rule`` - one rule's findings for one entity (an IP), for example "NS-R001 for 192.168.1.14 is our scanner".
* ``finding`` - one specific finding id.

Suppressed findings stay in the database and stay visible with ``?include_suppressed=1``; the list marks them and names
the suppression, so a suppressed finding can always be found again. That is the difference between suppressing and hiding.
"""
from __future__ import annotations

import time
from typing import Any

SCOPES = ("rule", "finding")


class SuppressionError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def create(db: Any, scope: str, rule_id: str | None, entity: str | None, finding_id: int | None,
           reason: str, created_by: str, expires_at: float | None = None, now: float | None = None) -> dict[str, Any]:
    now = time.time() if now is None else now
    if scope not in SCOPES:
        raise SuppressionError(422, f"scope must be one of {', '.join(SCOPES)}")
    reason = (reason or "").strip()
    if len(reason) < 8:
        raise SuppressionError(422, "give a reason of at least 8 characters: a suppression without a reason is a silent mute")
    if expires_at is not None and expires_at <= now:
        raise SuppressionError(422, "expires_at is in the past; an expired suppression would suppress nothing")
    if scope == "rule":
        if not rule_id:
            raise SuppressionError(422, "a rule-scoped suppression needs a rule_id")
        if db.one("SELECT id FROM findings WHERE rule_id=? LIMIT 1", (rule_id,)) is None and not entity:
            # a rule that has never fired is still a valid target; this is only a guard against typos in the id form
            pass
    else:
        if finding_id is None:
            raise SuppressionError(422, "a finding-scoped suppression needs a finding_id")
        if db.one("SELECT id FROM findings WHERE id=?", (finding_id,)) is None:
            raise SuppressionError(404, f"finding {finding_id} does not exist")
    sid = db.execute(
        "INSERT INTO suppressions(scope,rule_id,entity,finding_id,reason,created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?)",
        (scope, rule_id or "", entity or "", finding_id, reason, created_by, now, expires_at))
    db.audit(created_by, "suppression.create", f"suppression:{sid}",
             {"scope": scope, "rule_id": rule_id, "entity": entity, "finding_id": finding_id, "reason": reason,
              "expires_at": expires_at})
    return get(db, sid, now)


def get(db: Any, suppression_id: int, now: float | None = None) -> dict[str, Any]:
    row = db.one("SELECT * FROM suppressions WHERE id=?", (suppression_id,))
    if row is None:
        raise SuppressionError(404, f"suppression {suppression_id} does not exist")
    return _shape(row, time.time() if now is None else now)


def _shape(row: Any, now: float) -> dict[str, Any]:
    d = dict(row)
    d["expired"] = d["expires_at"] is not None and d["expires_at"] <= now
    d["active"] = not d["expired"] and d["revoked_at"] is None
    return d


def list_all(db: Any, now: float | None = None, active_only: bool = False) -> list[dict[str, Any]]:
    now = time.time() if now is None else now
    rows = [_shape(r, now) for r in db.query("SELECT * FROM suppressions ORDER BY id DESC")]
    return [r for r in rows if r["active"]] if active_only else rows


def revoke(db: Any, suppression_id: int, actor: str, now: float | None = None) -> dict[str, Any]:
    now = time.time() if now is None else now
    row = db.one("SELECT * FROM suppressions WHERE id=?", (suppression_id,))
    if row is None:
        raise SuppressionError(404, f"suppression {suppression_id} does not exist")
    if row["revoked_at"] is None:
        db.execute("UPDATE suppressions SET revoked_at=? WHERE id=?", (now, suppression_id))
        db.audit(actor, "suppression.revoke", f"suppression:{suppression_id}", {"reason_given": row["reason"]})
    return get(db, suppression_id, now)


def active_for(db: Any, now: float | None = None) -> list[dict[str, Any]]:
    """Active suppressions only: expiry is evaluated here, on read, so an expired row cannot suppress anything."""
    now = time.time() if now is None else now
    rows = db.query("SELECT * FROM suppressions WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", (now,))
    return [dict(r) for r in rows]


def match(finding: Any, suppressions: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The suppression covering this finding, if any. Finding-scoped wins over rule-scoped."""
    fid = finding["id"] if not isinstance(finding, dict) else finding.get("id")
    rule_id = finding["rule_id"] if not isinstance(finding, dict) else finding.get("rule_id")
    src = (finding["src_ip"] if not isinstance(finding, dict) else finding.get("src_ip")) or ""
    for s in suppressions:
        if s["scope"] == "finding" and s["finding_id"] == fid:
            return s
    for s in suppressions:
        if s["scope"] == "rule" and s["rule_id"] == rule_id and (not s["entity"] or s["entity"] == src):
            return s
    return None
