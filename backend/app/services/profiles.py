"""Threshold profiles: named parameter sets per environment, with the default made explicit.

An office, a data centre and an OT network do not share thresholds. A profile is a named set of per-rule parameter
overrides that a project selects; the rules themselves keep their own defaults, so a profile only says what it changes.

The default profile is a real row, created at first start with the name ``default`` and no overrides. It is listed,
selectable and visible in the API like any other profile - an implicit "no profile" would make it impossible to answer
"which thresholds was this capture analysed with?".

Resolution order for a rule parameter, most specific first: the rule's own stored parameters (what an admin edits on the
Detection page) win, then the project's profile override, then the rule's built-in default. The profile cannot quietly
override an explicit per-rule edit, and the effective set is reported so the answer is inspectable rather than inferred.
"""
from __future__ import annotations

import json
import time
from typing import Any

DEFAULT_NAME = "default"


class ProfileError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def ensure_default(db: Any, now: float | None = None) -> int:
    """Create the explicit default profile once, and return its id."""
    row = db.one("SELECT id FROM threshold_profiles WHERE name=?", (DEFAULT_NAME,))
    if row is not None:
        return int(row["id"])
    now = time.time() if now is None else now
    pid = db.execute("INSERT INTO threshold_profiles(name,description,params,is_default,created_by,created_at,updated_at) "
                     "VALUES (?,?,?,1,?,?,?)",
                     (DEFAULT_NAME, "Built-in defaults: no rule parameter is overridden.", "{}", "system", now, now))
    return int(pid)


def create(db: Any, name: str, description: str, params: dict[str, dict[str, Any]], created_by: str) -> dict[str, Any]:
    name = (name or "").strip()
    if not name or len(name) > 60:
        raise ProfileError(422, "give the profile a name of 1-60 characters")
    if name == DEFAULT_NAME:
        raise ProfileError(409, f"{DEFAULT_NAME!r} is reserved for the built-in profile")
    if db.one("SELECT id FROM threshold_profiles WHERE name=?", (name,)) is not None:
        raise ProfileError(409, f"a profile named {name!r} already exists")
    if not isinstance(params, dict) or not all(isinstance(v, dict) for v in params.values()):
        raise ProfileError(422, "params must be an object of rule_id -> parameter overrides")
    now = time.time()
    pid = db.execute("INSERT INTO threshold_profiles(name,description,params,is_default,created_by,created_at,updated_at) "
                     "VALUES (?,?,?,0,?,?,?)", (name, description or "", json.dumps(params), created_by, now, now))
    db.audit(created_by, "threshold_profile.create", f"profile:{pid}", {"name": name, "rules": sorted(params)})
    return get(db, pid)


def get(db: Any, profile_id: int) -> dict[str, Any]:
    row = db.one("SELECT * FROM threshold_profiles WHERE id=?", (profile_id,))
    if row is None:
        raise ProfileError(404, f"profile {profile_id} does not exist")
    d = dict(row)
    d["params"] = json.loads(d["params"] or "{}")
    d["is_default"] = bool(d["is_default"])
    d["projects"] = [r["id"] for r in db.query("SELECT id FROM projects WHERE threshold_profile_id=?", (profile_id,))]
    return d


def list_all(db: Any) -> list[dict[str, Any]]:
    ensure_default(db)
    out = []
    for r in db.query("SELECT id FROM threshold_profiles ORDER BY is_default DESC, name"):
        out.append(get(db, int(r["id"])))
    return out


def update(db: Any, profile_id: int, params: dict[str, dict[str, Any]] | None = None, description: str | None = None,
           actor: str = "user") -> dict[str, Any]:
    current = get(db, profile_id)
    if current["is_default"] and params:
        raise ProfileError(422, "the built-in default profile cannot carry overrides; create a named profile instead")
    sets: list[str] = []
    args: list[Any] = []
    if params is not None:
        sets.append("params=?")
        args.append(json.dumps(params))
    if description is not None:
        sets.append("description=?")
        args.append(description)
    if not sets:
        return current
    args += [time.time(), profile_id]
    db.execute(f"UPDATE threshold_profiles SET {', '.join(sets)}, updated_at=? WHERE id=?", args)
    db.audit(actor, "threshold_profile.update", f"profile:{profile_id}",
             {"before": current["params"], "after": params if params is not None else current["params"]})
    return get(db, profile_id)


def delete(db: Any, profile_id: int, actor: str) -> dict[str, Any]:
    current = get(db, profile_id)
    if current["is_default"]:
        raise ProfileError(422, "the built-in default profile cannot be deleted")
    if current["projects"]:
        raise ProfileError(409, f"{len(current['projects'])} project(s) still use this profile; move them first")
    db.execute("DELETE FROM threshold_profiles WHERE id=?", (profile_id,))
    db.audit(actor, "threshold_profile.delete", f"profile:{profile_id}", {"name": current["name"]})
    return {"id": profile_id, "deleted": True}


def select_for_project(db: Any, project_id: int, profile_id: int | None, actor: str) -> dict[str, Any]:
    if db.one("SELECT id FROM projects WHERE id=?", (project_id,)) is None:
        raise ProfileError(404, f"project {project_id} does not exist")
    if profile_id is not None:
        get(db, profile_id)  # existence check
    db.execute("UPDATE projects SET threshold_profile_id=?, updated_at=? WHERE id=?", (profile_id, time.time(), project_id))
    db.audit(actor, "threshold_profile.select", f"project:{project_id}", {"profile_id": profile_id})
    return {"project_id": project_id, "profile_id": profile_id}


def for_project(db: Any, project_id: int) -> dict[str, Any]:
    row = db.one("SELECT threshold_profile_id FROM projects WHERE id=?", (project_id,))
    if row is None or row["threshold_profile_id"] is None:
        return get(db, ensure_default(db))
    return get(db, int(row["threshold_profile_id"]))


def apply_to_config(config: dict[str, dict[str, Any]], profile: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Merge a profile under the stored per-rule parameters: an explicit rule edit wins, then the profile, then defaults."""
    overrides = profile.get("params") or {}
    merged: dict[str, dict[str, Any]] = {}
    for rule_id, cfg in config.items():
        base = dict(cfg)
        extra = overrides.get(rule_id) or {}
        if extra and not cfg.get("edited"):
            # a rule nobody has edited carries only its seeded defaults, so the profile sits over them;
            # a rule an admin has edited wins, because that edit is more specific than an environment profile
            base["params"] = dict(extra)
        merged[rule_id] = base
    for rule_id, extra in overrides.items():
        if rule_id not in merged:
            merged[rule_id] = {"enabled": True, "params": dict(extra), "severity": ""}
    return merged
