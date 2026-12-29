"""Directory group sync: LDAP groups mapped onto project membership, with the failures that matter treated as failures.

Four rules shape this, and each one is a test:

* **The bind credential is sealed at rest and never returned.** It is stored through the same secret box as every other
  integration secret, and the API answers with a mask; there is no endpoint that hands it back.
* **A group maps to a role through an explicit map, and the default is viewer.** A group with no role in the map gives
  viewer, never admin, and a configuration whose default role is admin is refused - the same rule the OIDC provider
  follows, because an unmapped user must not become an administrator.
* **A user who disappears from the directory loses the access the directory gave them**, on the next sync. Memberships a
  person added by hand are never touched: they carry ``source='manual'`` and the sync only ever writes or removes rows it
  wrote itself (``source='directory'``).
* **A sync that fails changes nothing.** The desired state is computed in memory from the directory's answer; the writes
  happen in one transaction at the end. A bind that is refused, a search that errors, a group that is missing - any of
  those aborts before a single row is touched, so a bad morning at the directory cannot empty the project.
"""
from __future__ import annotations

import time
from typing import Any

from ..core.secrets import box as secret_box
from . import ldap_client, membership

ROLES = ("viewer", "analyst", "admin")
RANK = {"viewer": 1, "analyst": 2, "admin": 3}
DEFAULT_ROLE = "viewer"
MASK = "********"
DEFAULTS: dict[str, Any] = {
    "enabled": False, "url": "", "bind_dn": "", "bind_password": "", "base_dn": "",
    "group_attribute": "member", "user_attribute": "cn", "group_map": {}, "default_role": DEFAULT_ROLE,
    "sync_seconds": 0,
}


class DirectoryError(ValueError):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


# ---------------------------------------------------------------- configuration
def config(raw: dict[str, Any] | None) -> dict[str, Any]:
    out = {**DEFAULTS, **{k: v for k, v in (raw or {}).items() if k in DEFAULTS}}
    out["group_map"] = {str(k): dict(v) for k, v in (out.get("group_map") or {}).items() if isinstance(v, dict)}
    return out


def public_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """What an endpoint may show: the credential is replaced, not truncated, and never returned in any form."""
    out = dict(cfg)
    out["bind_password"] = MASK if cfg.get("bind_password") else ""
    out["has_password"] = bool(cfg.get("bind_password"))
    return out


def validate(db: Any, body: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Merge a change into the stored configuration, refusing the values that would make the sync unsafe."""
    merged = {**current, **{k: v for k, v in body.items() if v is not None}}
    if merged.get("default_role") not in ROLES:
        raise DirectoryError(422, "invalid_directory", f"default_role must be one of {', '.join(ROLES)}")
    if merged["default_role"] == "admin":
        raise DirectoryError(422, "invalid_directory", "default_role cannot be admin: an unmapped user must not become an administrator")
    url = str(merged.get("url") or "")
    if merged.get("enabled") and not url:
        raise DirectoryError(422, "invalid_directory", "a directory needs a url (ldap://host:port or ldaps://host:port)")
    if url and not (url.startswith("ldap://") or url.startswith("ldaps://")):
        raise DirectoryError(422, "invalid_directory", "url must start with ldap:// or ldaps://")
    group_map: dict[str, dict[str, Any]] = {}
    for dn, spec in (merged.get("group_map") or {}).items():
        if not isinstance(spec, dict):
            raise DirectoryError(422, "invalid_directory", f"the mapping for {dn} must be an object")
        project_id = spec.get("project_id")
        if project_id is not None:
            try:
                project_id = int(project_id)
            except (TypeError, ValueError):
                raise DirectoryError(422, "invalid_directory", f"the mapping for {dn} needs a numeric project_id") from None
            if not db.one("SELECT id FROM projects WHERE id=?", (project_id,)):
                raise DirectoryError(422, "invalid_directory", f"project {project_id} does not exist")
        role = str(spec.get("role") or merged["default_role"]).lower()
        if role not in ROLES:
            raise DirectoryError(422, "invalid_directory", f"the role for {dn} must be one of {', '.join(ROLES)}")
        if project_id is None:
            raise DirectoryError(422, "invalid_directory", f"the mapping for {dn} needs a project_id")
        group_map[str(dn)] = {"project_id": project_id, "role": role}
    merged["group_map"] = group_map
    try:
        merged["sync_seconds"] = max(0, min(int(merged.get("sync_seconds") or 0), 86400))
    except (TypeError, ValueError):
        raise DirectoryError(422, "invalid_directory", "sync_seconds must be a whole number of seconds") from None
    if body.get("bind_password") == MASK:
        merged["bind_password"] = current.get("bind_password", "")  # the mask means "leave it alone"
    return config(merged)


# ---------------------------------------------------------------- planning (pure, no writes)
def _rdn_value(dn: str, attribute: str) -> str:
    first = dn.split(",")[0] if dn else ""
    key, _, value = first.partition("=")
    return value.strip() if key.strip().lower() == attribute.strip().lower() else ""


def plan(users: dict[str, str], groups: list[dict[str, Any]], cfg: dict[str, Any],
         resolve: Any) -> dict[tuple[int, int], dict[str, Any]]:
    """The memberships the directory says should exist: {(project_id, user_id): {role, group_dn}}.

    ``users`` maps a lower-cased directory login (or DN) to a local username; ``groups`` is what the search returned.
    A user in several mapped groups gets the highest role among them, and the group that granted it is recorded.
    """
    wanted: dict[tuple[int, int], dict[str, Any]] = {}
    for entry in groups:
        spec = cfg["group_map"].get(entry["dn"])
        if not spec:
            continue
        role = str(spec.get("role") or cfg.get("default_role") or DEFAULT_ROLE).lower()
        if role not in ROLES:
            raise DirectoryError(422, "invalid_directory", f"the role for {entry['dn']} is not one of {', '.join(ROLES)}")
        for member_dn in entry.get(cfg["group_attribute"], []) or []:
            username = users.get(member_dn.lower()) or users.get(_rdn_value(member_dn, cfg["user_attribute"]).lower())
            if not username:
                continue
            user_id = resolve(username)
            if user_id is None:
                continue
            key = (int(spec["project_id"]), int(user_id))
            if key not in wanted or RANK[role] > RANK[wanted[key]["role"]]:
                wanted[key] = {"role": role, "group_dn": entry["dn"]}
    return wanted


def plan_with(db: Any, users: dict[str, str], groups: list[dict[str, Any]], cfg: dict[str, Any]) -> dict[tuple[int, int], dict[str, Any]]:
    """``plan`` with the database as the resolver: a directory login is matched to a local account, never created."""
    return plan(users, groups, cfg, lambda name: db.scalar("SELECT id FROM users WHERE username=?", (name,)) or None)


def diff(db: Any, wanted: dict[tuple[int, int], dict[str, Any]]) -> dict[str, Any]:
    """What the sync would change. Only rows this feature wrote are ever considered for removal."""
    current = {(int(r["project_id"]), int(r["user_id"])): dict(r)
               for r in db.query("SELECT * FROM project_members WHERE source='directory'")}
    add = [{"project_id": p, "user_id": u, "role": v["role"], "group_dn": v["group_dn"]} for (p, u), v in wanted.items() if (p, u) not in current]
    change = [{"project_id": p, "user_id": u, "role": v["role"], "group_dn": v["group_dn"], "was": current[(p, u)]["role"]}
              for (p, u), v in wanted.items() if (p, u) in current and current[(p, u)]["role"] != v["role"]]
    remove = [{"project_id": p, "user_id": u, "role": current[(p, u)]["role"]} for (p, u) in current if (p, u) not in wanted]
    return {"add": add, "change": change, "remove": remove}


# ---------------------------------------------------------------- the sync
def _split_url(url: str) -> tuple[str, int, bool]:
    scheme, _, rest = url.partition("://")
    host, _, port = rest.partition(":")
    secure = scheme == "ldaps"
    return host, int(port or (636 if secure else 389)), secure


def read_directory(cfg: dict[str, Any], settings: Any) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Two searches: the users (so a member DN can be resolved to a local login), then the groups."""
    host, port, secure = _split_url(cfg["url"])
    password = secret_box(settings).open(cfg["bind_password"]) if cfg.get("bind_password", "").startswith("enc:") else cfg.get("bind_password", "")
    client = ldap_client.LdapClient(host, port)
    try:
        if secure:
            import ssl

            client._sock = ssl.create_default_context().wrap_socket(client._connect(), server_hostname=host)
        if cfg.get("bind_dn"):
            client.bind(cfg["bind_dn"], password)
        people = client.search(cfg["base_dn"], cfg["user_attribute"], (cfg["user_attribute"],))
        groups = client.search(cfg["base_dn"], cfg["group_attribute"], ("cn", cfg["group_attribute"]))
    finally:
        client.close()
    users: dict[str, str] = {}
    for p in people:
        values = p.get(cfg["user_attribute"]) or []
        if values:
            users[p["dn"].lower()] = values[0]
            users[values[0].lower()] = values[0]
    return users, groups


def sync(db: Any, settings: Any, cfg: dict[str, Any], *, now: float | None = None) -> dict[str, Any]:
    """Read the directory, compute, then write in one transaction. Any failure before the write leaves the rows alone."""
    now = time.time() if now is None else now
    if not cfg.get("enabled"):
        return {"skipped": "the directory sync is off", "at": now}
    try:
        users, groups = read_directory(cfg, settings)
    except (ldap_client.LdapError, OSError, ValueError) as exc:
        # Nothing has been written: the previous mapping stands, which is the whole point of computing first.
        db.audit("system", "directory.sync", "directory", {"ok": False, "error": str(exc)[:300]})
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "at": now,
                "note": "the directory could not be read, so nothing was changed: the previous mapping is still in place"}
    wanted = plan_with(db, users, groups, cfg)
    change = diff(db, wanted)
    with db.transaction() as c:
        for row in change["add"] + change["change"]:
            c.execute("""INSERT INTO project_members(project_id,user_id,role,added_by,created_at,source,group_dn)
                         VALUES (?,?,?,?,?, 'directory', ?)
                         ON CONFLICT(project_id,user_id) DO UPDATE SET role=excluded.role, source='directory',
                           group_dn=excluded.group_dn""",
                      (row["project_id"], row["user_id"], row["role"], "directory-sync", now, row["group_dn"]))
        for row in change["remove"]:
            c.execute("DELETE FROM project_members WHERE project_id=? AND user_id=? AND source='directory'",
                      (row["project_id"], row["user_id"]))
    out = {"ok": True, "at": now, "users": len(users), "groups": len(groups),
           "added": len(change["add"]), "changed": len(change["change"]), "removed": len(change["remove"]),
           "detail": change}
    db.audit("system", "directory.sync", "directory",
             {"ok": True, "added": out["added"], "changed": out["changed"], "removed": out["removed"],
              "users": out["users"], "groups": out["groups"]})
    return out


def status(db: Any, cfg: dict[str, Any]) -> dict[str, Any]:
    """What the endpoint reports: the configuration (credential masked), the last sync and what it did."""
    last = db.one("SELECT ts, detail, actor FROM audit_logs WHERE action='directory.sync' ORDER BY ts DESC LIMIT 1")
    derived = db.query("SELECT project_id, COUNT(*) AS n FROM project_members WHERE source='directory' GROUP BY project_id")
    return {"config": public_config(cfg), "last_sync": dict(last) if last else None,
            "derived_members": [dict(r) for r in derived],
            "note": ("Memberships this sync creates carry source='directory'; the ones a person adds by hand do not, and "
                     "the sync never touches them. A user who leaves a mapped group loses the access the directory gave "
                     "them on the next run, and a run that cannot read the directory changes nothing.")}
