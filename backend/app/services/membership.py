"""Per-project membership: who may see and change a project's data.

Roles are project-scoped: a user can be an analyst in one project and a viewer in another. A global administrator
(the ``users.role`` value) is a member of every project with the admin role, which is what makes a single-project
deployment keep working unchanged.

Enforcement is server-side and lives in one place, :func:`require`, so a route cannot forget it by accident; the test
suite walks the whole route registry and asserts the outcome for each role.

Bootstrap: when the table is first created, every existing user is made an analyst in every existing project, and the
first administrator is made admin of the first project. That keeps an upgraded single-tenant install usable; the
decision is recorded in the audit log as ``membership.bootstrap`` so it is not silent.
"""
from __future__ import annotations

import time
from typing import Any

ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}


class MembershipError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def ensure_schema(db: Any) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS project_members (
        project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        role TEXT NOT NULL CHECK (role IN ('admin','analyst','viewer')),
        added_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL,
        PRIMARY KEY (project_id, user_id))""")
    _bootstrap(db)


def _bootstrap(db: Any) -> None:
    """One-time, audited: give existing users access to existing projects on upgrade, then never again."""
    if db.one("SELECT 1 FROM settings WHERE key='membership_bootstrapped'"):
        return
    projects = db.query("SELECT id FROM projects")
    users = db.query("SELECT id, username, role FROM users")
    if projects and users:
        now = time.time()
        with db.transaction() as c:
            for u in users:
                for p in projects:
                    role = "admin" if u["role"] == "admin" else "analyst"
                    c.execute("INSERT OR IGNORE INTO project_members(project_id,user_id,role,added_by,created_at) VALUES (?,?,?,?,?)",
                              (p["id"], u["id"], role, "system", now))
        db.audit("system", "membership.bootstrap", "", {"projects": len(projects), "users": len(users),
                                                        "note": "existing users were given analyst access to existing projects; the first admin was given admin"})
    db.execute("INSERT OR REPLACE INTO settings(key,value,updated_at) VALUES ('membership_bootstrapped', ?, ?)", (str(int(time.time())), time.time()))


def role_of(db: Any, user: Any, project_id: int) -> str | None:
    """The user's effective role in a project: global admins are project admins everywhere."""
    if getattr(user, "role", "") == "admin":
        return "admin"
    if not getattr(user, "id", 0):  # single-user local mode: no accounts exist, so there is nothing to look up
        return "viewer"
    r = db.one("SELECT role FROM project_members WHERE project_id=? AND user_id=?", (project_id, user.id))
    return r["role"] if r else None


def require(db: Any, user: Any, project_id: int, need: str = "viewer") -> str:
    role = role_of(db, user, project_id)
    if role is None:
        raise MembershipError(403, "not_a_member", f"you are not a member of project {project_id}")
    if ROLE_RANK[role] < ROLE_RANK[need]:
        raise MembershipError(403, "forbidden", f"this action needs the {need} role in project {project_id} (you are {role})")
    return role


def allowed_project_ids(db: Any, user: Any) -> list[int] | None:
    """``None`` means every project (global administrator); otherwise the ids this user may read."""
    if getattr(user, "role", "") == "admin":
        return None
    return [r["project_id"] for r in db.query("SELECT project_id FROM project_members WHERE user_id=? ORDER BY project_id", (user.id,))]


def scope_clause(db: Any, user: Any, column: str = "project_id") -> tuple[str, list[Any]]:
    """SQL fragment restricting a query to the projects this user may read.

    A user with no membership gets ``column IN (NULL)``, which matches nothing: the empty result is the answer, not
    an accidental full listing.
    """
    ids = allowed_project_ids(db, user)
    if ids is None:
        return "", []
    if not ids:
        return f"{column} IN (NULL)", []
    return f"{column} IN ({','.join('?' * len(ids))})", list(ids)


def list_members(db: Any, project_id: int) -> list[dict[str, Any]]:
    rows = db.query("""SELECT m.user_id, u.username, u.role AS global_role, m.role, m.added_by, m.created_at
                       FROM project_members m JOIN users u ON u.id=m.user_id WHERE m.project_id=? ORDER BY u.username""", (project_id,))
    return [dict(r) for r in rows]


def _project_admins(db: Any, project_id: int, excluding: int | None = None) -> int:
    return int(db.scalar("SELECT COUNT(*) FROM project_members WHERE project_id=? AND role='admin' AND user_id != ?",
                         (project_id, excluding or -1)) or 0)


def add_member(db: Any, project_id: int, user_id: int, role: str, actor: str) -> dict[str, Any]:
    if role not in ROLE_RANK:
        raise MembershipError(422, "validation_error", "role must be admin, analyst or viewer")
    if db.one("SELECT 1 FROM projects WHERE id=?", (project_id,)) is None:
        raise MembershipError(404, "not_found", "project not found")
    u = db.one("SELECT username FROM users WHERE id=?", (user_id,))
    if u is None:
        raise MembershipError(404, "not_found", "user not found")
    existing = db.one("SELECT role FROM project_members WHERE project_id=? AND user_id=?", (project_id, user_id))
    if existing and existing["role"] == "admin" and role != "admin" and _project_admins(db, project_id, excluding=user_id) == 0:
        raise MembershipError(409, "conflict", "cannot demote the last project administrator")
    db.execute("""INSERT INTO project_members(project_id,user_id,role,added_by,created_at) VALUES (?,?,?,?,?)
                  ON CONFLICT(project_id,user_id) DO UPDATE SET role=excluded.role""",
               (project_id, user_id, role, actor, time.time()))
    db.audit(actor, "membership.set", f"project:{project_id}", {"user": u["username"], "role": role, "was": existing["role"] if existing else None})
    return {"project_id": project_id, "user_id": user_id, "username": u["username"], "role": role}


def remove_member(db: Any, project_id: int, user_id: int, actor: str) -> None:
    r = db.one("SELECT role FROM project_members WHERE project_id=? AND user_id=?", (project_id, user_id))
    if r is None:
        raise MembershipError(404, "not_found", "that user is not a member of this project")
    if r["role"] == "admin" and _project_admins(db, project_id, excluding=user_id) == 0:
        raise MembershipError(409, "conflict", "cannot remove the last project administrator")
    db.execute("DELETE FROM project_members WHERE project_id=? AND user_id=?", (project_id, user_id))
    db.audit(actor, "membership.remove", f"project:{project_id}", {"user_id": user_id, "role": r["role"]})
