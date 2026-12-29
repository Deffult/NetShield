"""Analyst marks on findings, and the detection-quality report that uses them.

A feedback loop only helps if it cannot launder a bad number. So this module keeps two things apart on purpose:

* **What the detector produced** - counts per rule, exactly as measured. No mark ever changes these.
* **What an analyst decided** - a mark on a finding: benign (a false positive) or confirmed (a true positive), with a
  reason and an author, always naming the rule the finding came from.

The report (:func:`quality_report`) returns both, in separate sections, and states how many marks it used. The marked
section never overwrites the raw one, so a precision figure that exists only because someone labelled the misses cannot
be quoted as the detector's precision: it is reported with its own denominator and its own caveat.

A mark is history, not state that disappears: revoking sets ``revoked_at`` and the row stays, the same way a revoked
suppression does. A mark whose finding was deleted by retention stops applying and is reported as ``orphaned_marks``
rather than being counted as if it still suppressed something.
"""
from __future__ import annotations

import time
from typing import Any

VERDICTS = ("benign", "confirmed")
MIN_REASON = 8


class MarkError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def _row(r: Any) -> dict[str, Any]:
    d = dict(r)
    d["active"] = d.get("revoked_at") is None
    return d


def create(db: Any, project_id: int, *, finding_id: int | None, reason: str, created_by: str, verdict: str = "benign",
           rule_id: str | None = None, now: float | None = None) -> dict[str, Any]:
    """Mark a finding. The rule is taken from the finding and checked, never assumed."""
    now = time.time() if now is None else now
    verdict = (verdict or "").strip().lower()
    if verdict not in VERDICTS:
        raise MarkError(422, f"verdict must be one of {', '.join(VERDICTS)}")
    reason = (reason or "").strip()
    if len(reason) < MIN_REASON:
        raise MarkError(422, f"give a reason of at least {MIN_REASON} characters: a mark is a decision someone will review")
    if finding_id is None:
        raise MarkError(422, "a mark needs the finding it applies to")
    finding = db.one("SELECT id, project_id, rule_id FROM findings WHERE id=?", (int(finding_id),))
    if finding is None or finding["project_id"] != project_id:
        raise MarkError(404, f"finding {finding_id} does not exist in this project")
    if rule_id and rule_id != finding["rule_id"]:
        raise MarkError(422, f"finding #{finding_id} fired rule {finding['rule_id']}, not {rule_id}: "
                             f"a mark has to name the rule it applies to")
    existing = db.one("SELECT id FROM finding_marks WHERE finding_id=? AND revoked_at IS NULL", (int(finding_id),))
    if existing is not None:
        raise MarkError(409, f"finding #{finding_id} already carries mark #{existing['id']}; revoke it first to change the verdict")
    mark_id = db.execute("""INSERT INTO finding_marks(project_id,finding_id,rule_id,verdict,reason,created_by,created_at)
                            VALUES (?,?,?,?,?,?,?)""",
                         (project_id, int(finding_id), finding["rule_id"], verdict, reason, created_by, now))
    db.audit(created_by or "user", "finding.mark", f"finding:{finding_id}",
             {"mark_id": mark_id, "rule_id": finding["rule_id"], "verdict": verdict, "reason": reason})
    return get(db, mark_id)


def get(db: Any, mark_id: int) -> dict[str, Any]:
    r = db.one("SELECT * FROM finding_marks WHERE id=?", (mark_id,))
    if r is None:
        raise MarkError(404, f"mark {mark_id} does not exist")
    return _row(r)


def revoke(db: Any, mark_id: int, *, project_id: int | None = None, actor: str = "") -> dict[str, Any]:
    r = db.one("SELECT * FROM finding_marks WHERE id=?", (mark_id,))
    if r is None or (project_id is not None and r["project_id"] != project_id):
        raise MarkError(404, f"mark {mark_id} does not exist in this project")
    if r["revoked_at"] is not None:
        return _row(r)
    now = time.time()
    db.execute("UPDATE finding_marks SET revoked_at=? WHERE id=?", (now, mark_id))
    db.audit(actor or "user", "finding.mark_revoked", f"finding:{r['finding_id']}",
             {"mark_id": mark_id, "rule_id": r["rule_id"], "verdict": r["verdict"]})
    return get(db, mark_id)


def list_marks(db: Any, project_id: int, *, verdict: str | None = None, rule_id: str | None = None,
               include_revoked: bool = False) -> list[dict[str, Any]]:
    where: list[str] = ["project_id = ?"]
    params: list[Any] = [project_id]
    if not include_revoked:
        where.append("revoked_at IS NULL")
    if verdict:
        if verdict not in VERDICTS:
            raise MarkError(422, f"verdict must be one of {', '.join(VERDICTS)}")
        where.append("verdict = ?")
        params.append(verdict)
    if rule_id:
        where.append("rule_id = ?")
        params.append(rule_id)
    return [_row(r) for r in db.query(f"SELECT * FROM finding_marks WHERE {' AND '.join(where)} ORDER BY id DESC", params)]


def active_by_finding(db: Any, project_id: int) -> dict[int, dict[str, Any]]:
    """Active marks keyed by finding id, for attaching to a finding row without a query per finding."""
    return {int(r["finding_id"]): _row(r) for r in
            db.query("SELECT * FROM finding_marks WHERE project_id=? AND revoked_at IS NULL", (project_id,))}


def active_all(db: Any) -> dict[int, dict[str, Any]]:
    """Every active mark, keyed by finding id, for a findings listing that spans projects."""
    return {int(r["finding_id"]): _row(r) for r in db.query("SELECT * FROM finding_marks WHERE revoked_at IS NULL")}


def for_finding(db: Any, finding_id: int) -> dict[str, Any] | None:
    r = db.one("SELECT * FROM finding_marks WHERE finding_id=? AND revoked_at IS NULL", (finding_id,))
    return _row(r) if r is not None else None


def quality_report(db: Any, project_id: int, *, now: float | None = None) -> dict[str, Any]:
    now = time.time() if now is None else now
    findings = db.query("SELECT id, rule_id, severity, risk_score FROM findings WHERE project_id=?", (project_id,))
    by_id = {int(r["id"]): r for r in findings}
    marks = list_marks(db, project_id)

    raw: dict[str, dict[str, Any]] = {}
    for r in findings:
        d = raw.setdefault(r["rule_id"], {"rule_id": r["rule_id"], "findings": 0, "max_severity": "", "risk_sum": 0.0})
        d["findings"] += 1
        d["risk_sum"] += float(r["risk_score"] or 0)
        d["max_severity"] = max((d["max_severity"], r["severity"] or ""), key=_severity_rank)
    raw_rows = []
    for d in raw.values():
        raw_rows.append({"rule_id": d["rule_id"], "findings": d["findings"], "max_severity": d["max_severity"],
                         "mean_risk": round(d["risk_sum"] / d["findings"], 1) if d["findings"] else 0.0})
    raw_rows.sort(key=lambda x: (-x["findings"], x["rule_id"]))

    marked: dict[str, dict[str, int]] = {}
    applied = orphaned = 0
    for m in marks:
        if int(m["finding_id"]) not in by_id:
            orphaned += 1  # its finding was deleted by retention: the mark stays as history, it no longer applies
            continue
        applied += 1
        d = marked.setdefault(m["rule_id"], {"benign": 0, "confirmed": 0})
        d[m["verdict"]] += 1
    marked_rows = []
    for rule_id, counts in sorted(marked.items()):
        total = raw.get(rule_id, {}).get("findings", 0)
        decided = counts["benign"] + counts["confirmed"]
        marked_rows.append({
            "rule_id": rule_id, "findings": total, "benign": counts["benign"], "confirmed": counts["confirmed"],
            "unmarked": max(0, total - decided),
            # only over the findings an analyst actually looked at - never a precision figure for the rule as a whole
            "precision_over_marked": round(counts["confirmed"] / decided, 3) if decided else None,
            "precision_denominator": decided,
        })
    total_findings = len(findings)
    return {
        "project_id": project_id,
        "generated_at": now,
        "raw": {"findings": total_findings, "rules_with_findings": len(raw_rows), "by_rule": raw_rows,
                "note": "counts exactly as the detector produced them; no mark changes anything in this section"},
        "marked": {
            "marks_used": applied, "orphaned_marks": orphaned,
            "benign": sum(m["verdict"] == "benign" for m in marks if int(m["finding_id"]) in by_id),
            "confirmed": sum(m["verdict"] == "confirmed" for m in marks if int(m["finding_id"]) in by_id),
            "coverage": round(applied / total_findings, 4) if total_findings else 0.0,
            "adjusted_findings": total_findings - sum(m["verdict"] == "benign" for m in marks if int(m["finding_id"]) in by_id),
            "by_rule": marked_rows,
            "note": ("this section is what analysts decided, not what the detector measured. "
                     "precision_over_marked is computed only over marked findings and must not be quoted as the rule's "
                     "precision. The raw section above is the detector's result and is unaffected by marks."),
        },
        "marks": marks,
    }


def _severity_rank(value: str) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(value or "", -1)
