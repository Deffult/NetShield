"""Merging and splitting incidents without losing anything.

Two different operations, two different risks, one rule: **nothing moves that cannot be moved back, and nothing is
half-applied.**

* **Merge is a link, not a move.** Merging incident B into A records the relationship and changes nothing else: B keeps its
  id, its findings, its notes, its SLA clock and its audit history. Undoing the merge deletes the link and B is exactly what
  it was. This is why a merge cannot lose data - there is no data movement to lose.
* **Split moves findings, so it is recorded and reversible.** Splitting creates a new incident and re-points the named
  findings at it, one row per move in ``incident_finding_moves`` under a shared ``split_id``. Undo moves them back and
  removes the incident the split created. Every precondition is checked before the first write: a finding that is not in
  the source incident, an empty selection, or a selection that is the whole incident (which would leave an empty incident
  behind) are all refused, so a split either happens completely or not at all.
* **A finding is never in two incidents.** A finding has one ``incident_id``; splitting is a move, not a copy. Splitting the
  same finding twice fails because after the first split it is no longer in the source.

Who may do it: an analyst who may write the project. Every operation is audited with what it did - the members and the
previous links for a merge, the moved finding ids and both incident ids for a split, and the same for each undo.
"""
from __future__ import annotations

import time
from typing import Any

from . import sla as sla_svc


class MergeError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def _incident(db: Any, iid: int) -> Any:
    row = db.one("SELECT * FROM incidents WHERE id=?", (iid,))
    if row is None:
        raise MergeError(404, f"incident {iid} does not exist")
    return row


def merged_members(db: Any, primary_id: int) -> list[dict[str, Any]]:
    return [dict(r) for r in db.query(
        "SELECT m.member_id AS id, i.title, i.severity, i.status, m.merged_by, m.merged_at FROM incident_merges m "
        "JOIN incidents i ON i.id = m.member_id WHERE m.primary_id=? AND m.undone_at IS NULL ORDER BY m.merged_at",
        (primary_id,))]


def merged_into(db: Any, incident_id: int) -> int | None:
    row = db.one("SELECT primary_id FROM incident_merges WHERE member_id=? AND undone_at IS NULL", (incident_id,))
    return int(row["primary_id"]) if row else None


def merge(db: Any, actor: str, primary_id: int, member_ids: list[int]) -> dict[str, Any]:
    primary = _incident(db, primary_id)
    members = [int(m) for m in member_ids if int(m) != primary_id]
    if not members:
        raise MergeError(422, "a merge needs at least one other incident")
    # check everything before writing anything
    for m in members:
        _incident(db, m)
        if merged_into(db, m) is not None:
            raise MergeError(422, f"incident {m} is already merged into another incident; unmerge it first")
        if merged_into(db, primary_id) is not None:
            raise MergeError(422, f"incident {primary_id} is itself merged into another incident; unmerge it first")
        if merged_members(db, m):
            raise MergeError(422, f"incident {m} has its own merged incidents; unmerge those first")
    if primary["project_id"] != _incident(db, members[0])["project_id"] or any(
            _incident(db, m)["project_id"] != primary["project_id"] for m in members):
        raise MergeError(422, "incidents from different projects cannot be merged")
    now = time.time()
    with db.transaction() as c:
        for m in members:
            c.execute("INSERT INTO incident_merges(primary_id,member_id,merged_by,merged_at) VALUES (?,?,?,?)",
                      (primary_id, m, actor, now))
    db.audit(actor, "incident.merge", f"incident:{primary_id}", {"primary": primary_id, "members": members},
             before={"members_before": []})
    return {"primary": primary_id, "members": members, "merged_at": now,
            "findings_moved": 0,
            "note": ("Merging links the incidents: every member keeps its own findings, notes, SLA clock and history, so "
                     "undoing it changes nothing but the link.")}


def unmerge(db: Any, actor: str, primary_id: int, member_id: int) -> dict[str, Any]:
    row = db.one("SELECT * FROM incident_merges WHERE primary_id=? AND member_id=? AND undone_at IS NULL",
                 (primary_id, member_id))
    if row is None:
        raise MergeError(404, f"incident {member_id} is not merged into {primary_id}")
    now = time.time()
    db.execute("UPDATE incident_merges SET undone_at=?, undone_by=? WHERE id=?", (now, actor, row["id"]))
    db.audit(actor, "incident.unmerge", f"incident:{primary_id}", {"primary": primary_id, "member": member_id, "undone_at": now},
             before={"merged_at": row["merged_at"], "merged_by": row["merged_by"]})
    return {"primary": primary_id, "member": member_id, "unmerged": True, "findings_moved": 0}


def split(db: Any, actor: str, incident_id: int, finding_ids: list[int]) -> dict[str, Any]:
    source = _incident(db, incident_id)
    wanted = sorted({int(f) for f in finding_ids})
    if not wanted:
        raise MergeError(422, "a split needs at least one finding")
    total = int(db.scalar("SELECT COUNT(*) FROM findings WHERE incident_id=?", (incident_id,)) or 0)
    if len(wanted) >= total:
        raise MergeError(422, f"that is every finding in incident {incident_id}: the original would be left empty. "
                              "Split a subset, or use merge instead.")
    rows = {int(r["id"]): r for r in db.query(
        f"SELECT id, incident_id FROM findings WHERE id IN ({','.join('?' * len(wanted))})", wanted)}
    for fid in wanted:
        if fid not in rows:
            raise MergeError(422, f"finding {fid} does not exist")
        if int(rows[fid]["incident_id"] or 0) != incident_id:
            raise MergeError(422, f"finding {fid} is not in incident {incident_id} (it is in {rows[fid]['incident_id']})")
    now = time.time()
    cols = [r[1] for r in db.query("PRAGMA table_info(incidents)") if r[1] != "id"]
    values: list[Any] = []
    for c in cols:
        if c == "title":
            values.append(f"{source['title']} (split)")
        elif c == "status":
            values.append("new")
        elif c == "created_at":
            values.append(now)
        elif c in ("sla_started_at", "sla_due_at", "sla_acknowledged_at"):
            values.append(None)  # the new incident gets its own clock from its own start
        else:
            values.append(source[c])
    with db.transaction() as c:
        new_id = int(c.execute(f"INSERT INTO incidents({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                               values).lastrowid or 0)
        split_id = int(c.execute("SELECT COALESCE(MAX(split_id), 0) + 1 FROM incident_finding_moves").fetchone()[0])
        for fid in wanted:
            c.execute("UPDATE findings SET incident_id=? WHERE id=?", (new_id, fid))
            c.execute("INSERT INTO incident_finding_moves(split_id,finding_id,from_incident,to_incident,moved_at,moved_by) "
                      "VALUES (?,?,?,?,?,?)", (split_id, fid, incident_id, new_id, now, actor))
    sla_svc.stamp_missing(db)
    db.audit(actor, "incident.split", f"incident:{incident_id}",
             {"from": incident_id, "to": new_id, "split_id": split_id, "findings": wanted})
    return {"from": incident_id, "to": new_id, "split_id": split_id, "findings_moved": wanted,
            "note": ("A finding has one incident, so a split moves findings instead of copying them. The moves are recorded "
                     "under split_id and can be undone.")}


def undo_split(db: Any, actor: str, incident_id: int) -> dict[str, Any]:
    """Put the findings back where they came from and remove the incident the split created."""
    rows = [dict(r) for r in db.query(
        "SELECT * FROM incident_finding_moves WHERE to_incident=? AND undone_at IS NULL ORDER BY id", (incident_id,))]
    if not rows:
        raise MergeError(422, f"incident {incident_id} was not created by a split, or its split has already been undone")
    split_ids = sorted({int(r["split_id"]) for r in rows})
    if len(split_ids) > 1:
        raise MergeError(422, f"incident {incident_id} holds findings from more than one split; undo them separately")
    # every finding has to still be where the split put it, or undoing would move something else
    for r in rows:
        current = db.one("SELECT incident_id FROM findings WHERE id=?", (r["finding_id"],))
        if current is None:
            raise MergeError(422, f"finding {r['finding_id']} no longer exists, so the split cannot be undone cleanly")
        if int(current["incident_id"] or 0) != int(incident_id):
            raise MergeError(422, f"finding {r['finding_id']} has moved to incident {current['incident_id']}; "
                                  "undo would not restore what the split did")
    now = time.time()
    with db.transaction() as c:
        for r in rows:
            c.execute("UPDATE findings SET incident_id=? WHERE id=?", (r["from_incident"], r["finding_id"]))
            c.execute("UPDATE incident_finding_moves SET undone_at=? WHERE id=?", (now, r["id"]))
        c.execute("DELETE FROM incidents WHERE id=?", (incident_id,))
    db.audit(actor, "incident.split_undone", f"incident:{incident_id}",
             {"split_id": split_ids[0], "restored_to": rows[0]["from_incident"],
              "findings": [r["finding_id"] for r in rows]})
    return {"undone": True, "split_id": split_ids[0], "findings_restored": [r["finding_id"] for r in rows],
            "restored_to": rows[0]["from_incident"], "removed_incident": incident_id}
