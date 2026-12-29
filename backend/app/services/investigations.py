"""Saved investigations: a query, the scope it was run in, and the items an analyst pinned to it.

The reason this is not just "remember the URL": a saved search that silently starts returning different results is worse
than one that fails. So what is saved is the **query and the scope resolved at save time** - the q, the kinds, the limit,
the project ids the saver could read - and re-running it uses those, not the caller's current scope or the current rule
set. Three consequences, each deliberate:

* Results are computed against the stored project ids. If the reader can no longer read one of them, that is reported as
  drift and the results from it are left out - the count changes, but it says why.
* Pinned items are stored by kind and id and resolved on read. One that has since been deleted is reported as missing
  rather than silently dropped from the investigation.
* Nothing is re-derived: renaming a rule, re-tagging a finding or narrowing a project does not quietly rewrite what the
  investigation contains.

Who may change one: its owner, or an admin. Creation, update and deletion are audited with the previous values.
"""
from __future__ import annotations

import json
import time
from typing import Any

from . import membership

MIN_QUERY = 2
MAX_PER_KIND = 100
SNIPPET = 240
KINDS = ("findings", "incidents", "notes", "indicators")
PIN_KINDS = ("finding", "incident", "note")


def like_pattern(q: str) -> str:
    """A LIKE pattern for a literal substring: % and _ in the query are escaped, so they cannot become wildcards."""
    esc = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{esc}%"


def snippet(text: str | None, q: str) -> str:
    t = " ".join((text or "").split())
    if not t:
        return ""
    i = t.lower().find(q.lower())
    if i < 0:
        return t[:SNIPPET]
    start = max(0, i - SNIPPET // 3)
    out = t[start:start + SNIPPET]
    return ("…" if start else "") + out + ("…" if start + SNIPPET < len(t) else "")


def run_search(db: Any, project_ids: list[int] | None, q: str, kinds: list[str], limit: int,
               project_id: int | None = None) -> list[dict[str, Any]]:
    """The search itself, over an explicit set of project ids (``None`` means every project, for an admin scope).

    Shared by the live search endpoint and by a saved investigation, so a saved investigation returns what the same query
    returns - not a second implementation that drifts.
    """
    pattern = like_pattern(q)
    items: list[dict[str, Any]] = []
    if project_ids is None:
        scope_sql = ""
        scope_params: list[Any] = []
    elif not project_ids:
        scope_sql, scope_params = " AND project_id IN (NULL)", []
    else:
        scope_sql, scope_params = f" AND project_id IN ({','.join('?' * len(project_ids))})", list(project_ids)
    extra = " AND project_id = ?" if project_id else ""
    extra_params = [project_id] if project_id else []

    if "findings" in kinds:
        for r in db.query(
                "SELECT id, project_id, capture_id, incident_id, rule_id, title, summary, severity, risk_score, first_seen FROM findings "
                f"WHERE (title LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\'){scope_sql}{extra} "
                "ORDER BY (title LIKE ? ESCAPE '\\') DESC, first_seen DESC LIMIT ?",
                (pattern, pattern, *scope_params, *extra_params, pattern, limit)):
            in_title = q.lower() in (r["title"] or "").lower()
            items.append({"kind": "finding", "id": r["id"], "title": r["title"], "snippet": snippet(r["summary"], q),
                          "score": 3 if in_title else 2, "project_id": r["project_id"], "capture_id": r["capture_id"],
                          "incident_id": r["incident_id"], "rule_id": r["rule_id"], "severity": r["severity"],
                          "risk_score": r["risk_score"], "at": r["first_seen"],
                          "matched_in": "title" if in_title else "summary"})
    if "incidents" in kinds:
        for r in db.query(
                "SELECT id, project_id, capture_id, title, summary, severity, status, risk_score, first_seen FROM incidents "
                f"WHERE (title LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\'){scope_sql}{extra} "
                "ORDER BY (title LIKE ? ESCAPE '\\') DESC, first_seen DESC LIMIT ?",
                (pattern, pattern, *scope_params, *extra_params, pattern, limit)):
            in_title = q.lower() in (r["title"] or "").lower()
            items.append({"kind": "incident", "id": r["id"], "title": r["title"], "snippet": snippet(r["summary"], q),
                          "score": 3 if in_title else 2, "project_id": r["project_id"], "capture_id": r["capture_id"],
                          "severity": r["severity"], "status": r["status"], "risk_score": r["risk_score"],
                          "at": r["first_seen"], "matched_in": "title" if in_title else "summary"})
    if "notes" in kinds:
        for r in db.query(
                "SELECT n.id, n.incident_id, n.author, n.body, n.created_at, i.project_id, i.title AS incident_title "
                "FROM investigation_notes n JOIN incidents i ON i.id = n.incident_id "
                f"WHERE n.body LIKE ? ESCAPE '\\'{scope_sql.replace('project_id', 'i.project_id')}{extra.replace('project_id', 'i.project_id')} "
                "ORDER BY n.created_at DESC LIMIT ?",
                (pattern, *scope_params, *extra_params, limit)):
            items.append({"kind": "note", "id": r["id"], "title": f"Note on: {r['incident_title']}",
                          "snippet": snippet(r["body"], q), "score": 2, "project_id": r["project_id"],
                          "incident_id": r["incident_id"], "author": r["author"], "at": r["created_at"],
                          "matched_in": "note"})
    if "indicators" in kinds:
        for r in db.query(
                "SELECT id, kind AS ioc_kind, value, note, added_by, feed, created_at FROM iocs "
                "WHERE (value LIKE ? ESCAPE '\\' OR note LIKE ? ESCAPE '\\') AND (expires_at IS NULL OR expires_at > ?) "
                "ORDER BY (value LIKE ? ESCAPE '\\') DESC, created_at DESC LIMIT ?",
                (pattern, pattern, time.time(), pattern, limit)):
            in_value = q.lower() in (r["value"] or "").lower()
            items.append({"kind": "indicator", "id": r["id"], "title": r["value"], "snippet": snippet(r["note"], q),
                          "score": 3 if in_value else 2, "ioc_kind": r["ioc_kind"], "feed": r["feed"],
                          "added_by": r["added_by"], "at": r["created_at"],
                          "matched_in": "value" if in_value else "note"})
    items.sort(key=lambda x: (-x["score"], -(x["at"] or 0), x["kind"], x["id"]))
    return items


# ------------------------------------------------------------------ saved investigations
def _row(db: Any, iid: int) -> Any:
    return db.one("SELECT * FROM saved_investigations WHERE id=?", (iid,))


def _out(r: Any) -> dict[str, Any]:
    return {"id": r["id"], "name": r["name"], "owner": r["owner"], "query": r["query"],
            "kinds": json.loads(r["kinds"]), "limit_per_kind": r["limit_per_kind"],
            "project_id": r["project_id"], "scope_projects": json.loads(r["scope_projects"]),
            "pinned": json.loads(r["pinned"]), "created_at": r["created_at"], "updated_at": r["updated_at"]}


def visible_to(db: Any, user: Any, row: Any) -> bool:
    """Owner, admin, or a member of the project the investigation was saved against."""
    if row["owner"] == getattr(user, "username", "") or getattr(user, "role", "") == "admin":
        return True
    allowed = membership.allowed_project_ids(db, user)
    if allowed is None:
        return True
    scope = json.loads(row["scope_projects"] or "[]")
    if row["project_id"]:
        return row["project_id"] in allowed
    return bool(set(scope) & set(allowed))


def create(db: Any, user: Any, *, name: str, q: str, kinds: list[str], limit: int, project_id: int | None,
           pinned: list[dict[str, Any]]) -> dict[str, Any]:
    name = (name or "").strip()
    if not name or len(name) > 120:
        raise ValueError("name must be 1-120 characters")
    if len(q) < MIN_QUERY:
        raise ValueError(f"q must be at least {MIN_QUERY} characters")
    allowed = membership.allowed_project_ids(db, user)
    scope = sorted(allowed) if allowed is not None else sorted(
        int(r["id"]) for r in db.query("SELECT id FROM projects"))
    if project_id is not None and allowed is not None and project_id not in allowed:
        raise PermissionError("that project is not one you may read")
    clean: list[dict[str, Any]] = []
    for p in pinned or []:
        kind, pid = str(p.get("kind")), int(p.get("id") or 0)
        if kind not in PIN_KINDS or pid <= 0:
            raise ValueError(f"a pinned item needs kind one of {', '.join(PIN_KINDS)} and a positive id")
        if not _pin_exists(db, kind, pid):
            raise ValueError(f"{kind} {pid} does not exist")
        clean.append({"kind": kind, "id": pid})
    now = time.time()
    iid = db.execute(
        "INSERT INTO saved_investigations(name,owner,query,kinds,limit_per_kind,project_id,scope_projects,pinned,created_at,updated_at) "
        "VALUES (?,?,?,?,?,?,?,?,?,?)",
        (name, getattr(user, "username", ""), q, json.dumps(kinds), limit, project_id, json.dumps(scope),
         json.dumps(clean), now, now))
    db.audit(getattr(user, "username", "user"), "investigation.create", f"investigation:{iid}",
             {"name": name, "query": q, "kinds": kinds, "project_id": project_id, "pinned": len(clean), "scope": scope})
    return _out(_row(db, int(iid)))


def _pin_exists(db: Any, kind: str, pid: int) -> bool:
    table = {"finding": "findings", "incident": "incidents", "note": "investigation_notes"}[kind]
    return db.one(f"SELECT 1 FROM {table} WHERE id=?", (pid,)) is not None


def run(db: Any, user: Any, iid: int, *, limit: int | None = None) -> dict[str, Any]:
    """Re-run a saved investigation against the scope it was saved with, and report anything that has drifted."""
    row = _row(db, iid)
    if row is None:
        raise KeyError(iid)
    if not visible_to(db, user, row):
        raise PermissionError("this investigation belongs to someone else")
    saved = _out(row)
    allowed = membership.allowed_project_ids(db, user)
    saved_scope = list(saved["scope_projects"])
    # the stored scope is what the query runs against; what the reader may still see is reported separately
    effective = saved_scope if allowed is None else [p for p in saved_scope if p in set(allowed)]
    lost = sorted(set(saved_scope) - set(effective)) if allowed is not None else []
    items = run_search(db, saved_scope, saved["query"], saved["kinds"], limit or saved["limit_per_kind"], saved["project_id"])
    if allowed is not None:
        items = [i for i in items if i.get("project_id") in set(effective) or i["kind"] == "indicator"]
    pins = []
    for p in saved["pinned"]:
        pins.append({"kind": p["kind"], "id": p["id"], "present": _pin_exists(db, p["kind"], p["id"])})
    drift: list[str] = []
    if lost:
        drift.append(f"{len(lost)} project(s) in the saved scope are no longer readable by you: {lost}. Their results are "
                     "left out and the counts differ from what the investigation was saved with.")
    missing = [f"{p['kind']} {p['id']}" for p in pins if not p["present"]]
    if missing:
        drift.append(f"pinned item(s) no longer exist: {', '.join(missing)}.")
    counts = {k: sum(1 for i in items if i["kind"] == k) for k in ("finding", "incident", "note", "indicator")}
    return {"investigation": saved, "counts": counts, "total": len(items), "items": items, "pins": pins,
            "drift": drift, "results_are_replayed": True,
            "note": ("This re-runs the saved query against the scope recorded when it was saved, not against your current "
                     "scope or the current rule set. Anything that has drifted is listed in `drift`.")}


def delete(db: Any, user: Any, iid: int) -> None:
    row = _row(db, iid)
    if row is None:
        raise KeyError(iid)
    if row["owner"] != getattr(user, "username", "") and getattr(user, "role", "") != "admin":
        raise PermissionError("only the owner or an admin may delete an investigation")
    before = _out(row)
    db.execute("DELETE FROM saved_investigations WHERE id=?", (iid,))
    db.audit(getattr(user, "username", "user"), "investigation.delete", f"investigation:{iid}", {"name": before["name"]},
             before=before)
