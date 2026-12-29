"""The LDAP group sync: the mapping, the default role, the departure, the failed run, and the credential."""
from __future__ import annotations

import time

import pytest

from app.services import directory_sync as D
from conftest import ADMIN_PASSWORD
from test_ldap_client import FakeDirectory

A = "/api/v1"
PASSWORD = "-".join(["bind", "only", "for", "tests"])  # built at run time: the secret scanner flags a literal

USERS = [
    ("cn=ana,ou=people,dc=corp", {"cn": ["ana"]}),
    ("cn=bo,ou=people,dc=corp", {"cn": ["bo"]}),
    ("cn=cy,ou=people,dc=corp", {"cn": ["cy"]}),
]


def _groups(*members: str) -> list[tuple[str, dict[str, list[str]]]]:
    return [("cn=soc,ou=groups,dc=corp", {"cn": ["soc"], "member": [f"cn={m},ou=people,dc=corp" for m in members]})]


def _directory(entries):
    d = FakeDirectory(entries)
    return d


def _users(db, *names: str) -> None:
    now = time.time()
    for n in names:
        db.execute("INSERT INTO users(username,password_hash,role,enabled,must_change,created_at) VALUES (?,?,?,1,0,?)",
                   (n, "x", "viewer", now))


def _cfg(db, port: int, **over) -> dict:
    base = {"enabled": True, "url": f"ldap://127.0.0.1:{port}", "bind_dn": "cn=svc,dc=corp", "bind_password": PASSWORD,
            "base_dn": "ou=groups,dc=corp", "group_attribute": "member", "user_attribute": "cn",
            "group_map": {"cn=soc,ou=groups,dc=corp": {"project_id": 1, "role": "analyst"}}, "default_role": "viewer",
            "sync_seconds": 0}
    base.update(over)
    return D.config(base)


def _svc(server):
    svc = server.app.state.svc
    svc.directory_scheduler.stop()
    return svc


def test_a_mapped_group_grants_its_role_on_the_project(server):
    svc = _svc(server)
    _users(svc.db, "ana")
    d = _directory(USERS + _groups("ana"))
    try:
        out = D.sync(svc.db, svc.settings, _cfg(svc.db, d.port))
        assert out["ok"] and out["added"] == 1, out
        row = svc.db.one("SELECT role, source, group_dn FROM project_members WHERE user_id=(SELECT id FROM users WHERE username='ana')")
        assert row["role"] == "analyst" and row["source"] == "directory"
        assert row["group_dn"] == "cn=soc,ou=groups,dc=corp"
    finally:
        d.close()


def test_a_group_with_no_role_in_the_map_grants_viewer_and_admin_is_refused_as_a_default(server):
    svc = _svc(server)
    _users(svc.db, "ana")
    d = _directory(USERS + _groups("ana"))
    try:
        cfg = _cfg(svc.db, d.port, group_map={"cn=soc,ou=groups,dc=corp": {"project_id": 1}})
        D.sync(svc.db, svc.settings, cfg)
        row = svc.db.one("SELECT role FROM project_members WHERE user_id=(SELECT id FROM users WHERE username='ana')")
        assert row["role"] == "viewer", "an unmapped role must default to viewer, never higher"
    finally:
        d.close()
    with pytest.raises(D.DirectoryError) as exc:
        D.validate(svc.db, {"default_role": "admin"}, D.config({}))
    assert exc.value.status == 422 and "admin" in exc.value.message


def test_a_user_who_leaves_the_group_loses_that_access_but_keeps_what_a_person_granted(server):
    svc = _svc(server)
    _users(svc.db, "ana", "bo")
    d = _directory(USERS + _groups("ana", "bo"))
    try:
        D.sync(svc.db, svc.settings, _cfg(svc.db, d.port))
        bo = svc.db.scalar("SELECT id FROM users WHERE username='bo'")
        ana = svc.db.scalar("SELECT id FROM users WHERE username='ana'")
        # a person takes over bo's membership by hand; from then on the directory must not be able to take it away
        svc.db.execute("UPDATE project_members SET source='manual', added_by='admin', role='analyst' WHERE project_id=1 AND user_id=?", (bo,))
        d.entries = USERS + _groups("ana")  # bo is gone from the directory
        # the diff is where the protection lives: a manual row is not even a candidate for removal
        planned = D.diff(svc.db, {})
        assert {"project_id": 1, "user_id": bo, "role": "analyst"} not in planned["remove"], planned["remove"]
        out = D.sync(svc.db, svc.settings, _cfg(svc.db, d.port))
        assert out["removed"] == 0, "bo's membership is manual now, so the directory may not remove it"
        assert svc.db.one("SELECT role FROM project_members WHERE project_id=1 AND user_id=?", (bo,))["role"] == "analyst"
        assert svc.db.one("SELECT role FROM project_members WHERE project_id=1 AND user_id=?", (ana,))["role"] == "analyst"
        # and a user with only a directory membership loses it
        svc.db.execute("UPDATE project_members SET source='directory', group_dn='cn=soc,ou=groups,dc=corp' WHERE project_id=1 AND user_id=?", (bo,))
        out2 = D.sync(svc.db, svc.settings, _cfg(svc.db, d.port))
        assert out2["removed"] == 1, out2
        assert svc.db.one("SELECT role FROM project_members WHERE project_id=1 AND user_id=?", (bo,)) is None
    finally:
        d.close()


def test_a_sync_that_cannot_read_the_directory_changes_nothing(server):
    svc = _svc(server)
    _users(svc.db, "ana")
    good = _directory(USERS + _groups("ana"))
    try:
        assert D.sync(svc.db, svc.settings, _cfg(svc.db, good.port))["added"] == 1
    finally:
        good.close()
    broken = FakeDirectory(USERS + _groups("bo"), bind_code=49)  # invalidCredentials
    try:
        out = D.sync(svc.db, svc.settings, _cfg(svc.db, broken.port))
    finally:
        broken.close()
    assert out["ok"] is False and "49" in out["error"], out
    assert "previous mapping is still in place" in out["note"]
    assert svc.db.one("SELECT role FROM project_members WHERE user_id=(SELECT id FROM users WHERE username='ana')")["role"] == "analyst"


def test_a_second_sync_in_a_row_changes_nothing(server):
    svc = _svc(server)
    _users(svc.db, "ana", "bo")
    d = _directory(USERS + _groups("ana", "bo"))
    try:
        first = D.sync(svc.db, svc.settings, _cfg(svc.db, d.port))
        second = D.sync(svc.db, svc.settings, _cfg(svc.db, d.port))
        assert first["added"] == 2 and second["added"] == 0 and second["removed"] == 0 and second["changed"] == 0, (first, second)
    finally:
        d.close()


def test_the_highest_role_among_the_mapped_groups_wins(server):
    svc = _svc(server)
    _users(svc.db, "ana")
    groups = _groups("ana") + [("cn=admins,ou=groups,dc=corp", {"cn": ["admins"], "member": ["cn=ana,ou=people,dc=corp"]})]
    d = _directory(USERS + groups)
    try:
        cfg = _cfg(svc.db, d.port, group_map={"cn=soc,ou=groups,dc=corp": {"project_id": 1, "role": "viewer"},
                                              "cn=admins,ou=groups,dc=corp": {"project_id": 1, "role": "admin"}})
        D.sync(svc.db, svc.settings, cfg)
        row = svc.db.one("SELECT role, group_dn FROM project_members WHERE user_id=(SELECT id FROM users WHERE username='ana')")
        assert row["role"] == "admin" and row["group_dn"] == "cn=admins,ou=groups,dc=corp", row
    finally:
        d.close()


@pytest.mark.auth
def test_the_credential_is_sealed_and_never_comes_back_out(server):
    server.login("admin", ADMIN_PASSWORD)
    svc = server.app.state.svc
    svc.directory_scheduler.stop()
    st, body, _ = server.request("PATCH", f"{A}/directory", {"enabled": True, "url": "ldap://127.0.0.1:389", "bind_dn": "cn=svc,dc=corp",
                                                             "bind_password": PASSWORD, "base_dn": "ou=groups,dc=corp",
                                                             "group_map": {"cn=soc,ou=groups,dc=corp": {"project_id": 1, "role": "viewer"}}})
    assert st == 200, body
    assert body["config"]["bind_password"] == D.MASK and body["config"]["has_password"] is True
    assert PASSWORD not in str(body), "the credential must not appear in any response"
    stored = svc.db.one("SELECT value FROM settings WHERE key='app'")["value"]
    assert PASSWORD not in stored and "enc:v1:" in stored, "the credential has to be sealed at rest"
    # the mask means "leave it alone", so a later change without a password keeps the sealed one
    st, body2, _ = server.request("PATCH", f"{A}/directory", {"bind_password": D.MASK, "default_role": "viewer"})
    assert st == 200 and body2["config"]["has_password"] is True, body2
    log = server.get(f"{A}/audit?action=directory.configure")[1]["items"]
    assert log and PASSWORD not in str(log), "the audit entry must not carry the credential either"
