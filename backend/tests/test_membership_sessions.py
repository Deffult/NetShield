"""Identity and access: per-project membership, sessions, sign-out-everywhere, lockout, and the route/role matrix."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from app.api.v1.common import REGISTRY

from conftest import ADMIN_PASSWORD

pytestmark = pytest.mark.auth
A = "/api/v1"


def _admin(server) -> None:
    server.login("admin", ADMIN_PASSWORD)


def _user(server, name: str, role: str, password: str = "correct-horse-battery-9") -> int:
    st, body, _ = server.request("POST", f"{A}/users", {"username": name, "password": password, "role": role})
    assert st == 201, body
    return int(body["id"])


def _login(server, name: str, password: str = "correct-horse-battery-9") -> str:
    st, body, _ = server.request("POST", f"{A}/auth/login", {"username": name, "password": password})
    assert st == 200, body
    return str(body["token"])


def _as(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _ready(server, name: str, role: str) -> int:
    """Create a user, clear the forced first-login password change, and return the user id."""
    uid = _user(server, name, role)
    tok = _login(server, name)
    st, body, _ = server.request("POST", f"{A}/auth/change-password",
                                 {"current_password": "correct-horse-battery-9", "new_password": "correct-horse-battery-10"},
                                 headers=_as(tok))
    assert st == 200, body
    return uid


def test_creator_owns_the_project_and_others_are_not_members(server):
    _admin(server)
    st, proj, _ = server.request("POST", f"{A}/projects", {"name": "Alpha", "description": "first"})
    assert st == 201, proj
    _ready(server, "dana", "analyst")
    tok = _login(server, "dana", "correct-horse-battery-10")
    st, mine, _ = server.request("GET", f"{A}/projects", headers=_as(tok))
    assert st == 200 and mine["total"] == 0, "a new analyst is a member of nothing"
    st, body, _ = server.request("GET", f"{A}/projects/{proj['id']}", headers=_as(tok))
    assert st == 403 and body["error"]["code"] == "not_a_member"
    st, caps, _ = server.request("GET", f"{A}/captures", headers=_as(tok))
    assert st == 200 and caps["total"] == 0


def test_membership_controls_reading_and_uploading(server, scenario_dir: Path):
    _admin(server)
    st, alpha, _ = server.request("POST", f"{A}/projects", {"name": "Alpha"})
    st, beta, _ = server.request("POST", f"{A}/projects", {"name": "Beta"})
    assert st == 201
    uid = _ready(server, "dana", "analyst")
    st, m, _ = server.request("POST", f"{A}/projects/{alpha['id']}/members", {"user_id": uid, "role": "analyst"})
    assert st == 201, m
    st, cap, _ = server.upload(f"{A}/captures/upload", (scenario_dir / "01_normal_browsing.pcap").read_bytes(),
                               "browsing.pcap", {"project_id": str(beta["id"]), "auto_analyze": "false"})
    assert st == 201, cap
    tok = _login(server, "dana", "correct-horse-battery-10")
    st, caps, _ = server.request("GET", f"{A}/captures", headers=_as(tok))
    assert st == 200 and caps["total"] == 0, "Dana must not see Beta's capture"
    st, body, _ = server.upload(f"{A}/captures/upload", (scenario_dir / "01_normal_browsing.pcap").read_bytes(),
                                "browsing.pcap", {"project_id": str(beta["id"]), "auto_analyze": "false"}, headers=_as(tok))
    assert st == 403, body
    st, body, _ = server.upload(f"{A}/captures/upload", (scenario_dir / "01_normal_browsing.pcap").read_bytes(),
                                "browsing.pcap", {"project_id": str(alpha["id"]), "auto_analyze": "false"}, headers=_as(tok))
    assert st == 201, body


def test_project_roles_are_distinct_and_the_last_admin_is_protected(server):
    _admin(server)
    st, proj, _ = server.request("POST", f"{A}/projects", {"name": "Alpha"})
    uid = _ready(server, "dana", "viewer")
    server.request("POST", f"{A}/projects/{proj['id']}/members", {"user_id": uid, "role": "viewer"})
    tok = _login(server, "dana", "correct-horse-battery-10")
    st, _, _ = server.request("GET", f"{A}/projects/{proj['id']}", headers=_as(tok))
    assert st == 200
    st, body, _ = server.request("PATCH", f"{A}/projects/{proj['id']}", {"description": "x"}, headers=_as(tok))
    assert st == 403, "a project viewer cannot change the project"
    st, _, _ = server.request("POST", f"{A}/projects/{proj['id']}/members", {"user_id": uid, "role": "admin"})
    assert st == 201
    # demote the creator's own membership row, leaving Dana as the only project administrator
    admin_id = server.get(f"{A}/users")[1]["items"][0]["id"]
    st, _, _ = server.request("POST", f"{A}/projects/{proj['id']}/members", {"user_id": admin_id, "role": "viewer"})
    assert st == 201
    st, body, _ = server.request("DELETE", f"{A}/projects/{proj['id']}/members?user_id={uid}")
    assert st == 409 and "last project administrator" in body["error"]["message"], body


def test_findings_and_incidents_are_scoped_to_member_projects(server, scenario_dir: Path):
    _admin(server)
    st, alpha, _ = server.request("POST", f"{A}/projects", {"name": "Alpha"})
    st, beta, _ = server.request("POST", f"{A}/projects", {"name": "Beta"})
    st, cap, _ = server.upload(f"{A}/captures/upload", (scenario_dir / "02_port_scan.pcap").read_bytes(), "scan.pcap",
                               {"project_id": str(beta["id"])})
    assert st == 201, cap
    assert server.wait_job(cap["job_id"])["status"] == "completed"  # analysis is queued now, so wait for it
    uid = _ready(server, "dana", "analyst")
    server.request("POST", f"{A}/projects/{alpha['id']}/members", {"user_id": uid, "role": "analyst"})
    tok = _login(server, "dana", "correct-horse-battery-10")
    st, all_findings, _ = server.request("GET", f"{A}/findings", headers=_as(tok))
    assert st == 200 and all_findings["total"] == 0
    st, all_incidents, _ = server.request("GET", f"{A}/incidents", headers=_as(tok))
    assert st == 200 and all_incidents["total"] == 0
    st, admin_findings, _ = server.request("GET", f"{A}/findings")
    assert admin_findings["total"] > 0, "the global admin still sees everything"


def test_sessions_can_be_listed_and_revoked_and_signed_out_everywhere(server):
    _admin(server)
    _ready(server, "dana", "analyst")
    first = _login(server, "dana", "correct-horse-battery-10")
    st, _, _ = server.request("POST", f"{A}/auth/logout-all", {"keep_current": False}, headers=_as(first))
    assert st == 200
    first = _login(server, "dana", "correct-horse-battery-10")
    second = _login(server, "dana", "correct-horse-battery-10")
    st, sess, _ = server.request("GET", f"{A}/auth/sessions", headers=_as(second))
    assert st == 200 and sess["total"] == 2
    assert sum(1 for s in sess["items"] if s["current"]) == 1
    other = next(s for s in sess["items"] if not s["current"])
    st, body, _ = server.request("DELETE", f"{A}/auth/sessions/{other['id']}", headers=_as(second))
    assert st == 200 and body["revoked"] == 1
    st, _, _ = server.request("GET", f"{A}/auth/me", headers=_as(first))
    assert st == 401, "the revoked session must stop working"
    st, body, _ = server.request("POST", f"{A}/auth/logout-all", {"keep_current": False}, headers=_as(second))
    assert st == 200 and body["revoked"] == 1
    st, _, _ = server.request("GET", f"{A}/auth/me", headers=_as(second))
    assert st == 401


def test_repeated_failures_lock_the_account_and_an_admin_can_unlock_it(server):
    _admin(server)
    uid = _ready(server, "dana", "analyst")
    for _ in range(5):
        st, _, _ = server.request("POST", f"{A}/auth/login", {"username": "dana", "password": "wrong-password-1"})
        assert st == 401
    st, body, _ = server.request("POST", f"{A}/auth/login", {"username": "dana", "password": "correct-horse-battery-10"})
    assert st == 429 and body["error"]["code"] == "account_locked", body
    st, body, _ = server.request("POST", f"{A}/users/{uid}/unlock")
    assert st == 200 and body["unlocked"] is True
    assert _login(server, "dana", "correct-horse-battery-10")


def test_an_admin_can_end_another_users_sessions(server):
    _admin(server)
    uid = _ready(server, "dana", "analyst")
    tok = _login(server, "dana", "correct-horse-battery-10")
    st, body, _ = server.request("POST", f"{A}/users/{uid}/sign-out")
    assert st == 200 and body["revoked"] >= 1, "every session of that user is revoked"
    st, _, _ = server.request("GET", f"{A}/auth/me", headers=_as(tok))
    assert st == 401


# ---------------------------------------------------------------- route / role matrix
def _concrete(path: str) -> str:
    path = re.sub(r"\{session_id(?::\w+)?\}", "0123456789ab", path)
    path = re.sub(r"\{ip(?::\w+)?\}", "192.168.1.10", path)
    path = re.sub(r"\{kind(?::\w+)?\}", "finding", path)
    path = re.sub(r"\{[a-z_]+(?::\w+)?\}", "1", path)
    return path


# Routes that deliberately end the caller's own session cannot be part of a role sweep (they are covered by
# test_sessions_can_be_listed_and_revoked_and_signed_out_everywhere instead).
SESSION_ENDING = ("/auth/logout", "/auth/logout-all", "/auth/change-password", "/auth/sessions/")


def test_naming_a_project_or_capture_does_not_reach_past_membership(server, scenario_dir):
    """A project id in a query string is a claim, not a permission.

    Every endpoint that filters by project_id/capture_id used to honour it without checking that the caller is a member
    of that project, so a signed-in analyst could read another project's devices, flows, findings and incidents by
    guessing an id. The unscoped view had the same problem from the other side: it aggregated every project.
    """
    _admin(server)
    st, mine, _ = server.request("POST", f"{A}/projects", {"name": "Mine"})
    assert st == 201, mine
    st, theirs, _ = server.request("POST", f"{A}/projects", {"name": "Theirs"})
    assert st == 201, theirs
    uid = _ready(server, "eve", "analyst")
    st, _, _ = server.request("POST", f"{A}/projects/{mine['id']}/members", {"user_id": uid, "role": "analyst"})
    assert st == 201
    cap, _ = server.analyze_file(scenario_dir / "10_mixed.pcap", project_id=theirs["id"])
    tok = _login(server, "eve", "correct-horse-battery-10")

    # naming the other project, or its capture, is refused
    for path in (f"/overview?project_id={theirs['id']}", f"/topology?project_id={theirs['id']}",
                 f"/flows?project_id={theirs['id']}", f"/devices?project_id={theirs['id']}",
                 f"/overview?capture_id={cap['id']}", f"/topology?capture_id={cap['id']}",
                 f"/assets?project_id={theirs['id']}", f"/sla/status?project_id={theirs['id']}",
                 f"/cases?project_id={theirs['id']}", f"/export/events?project_id={theirs['id']}"):
        st, body, _ = server.request("GET", A + path, headers=_as(tok))
        assert st == 403, (path, st, body)
        assert body["error"]["code"] == "not_a_member", (path, body)

    # and the unscoped view shows only what the caller may read
    st, ov, _ = server.request("GET", f"{A}/overview", headers=_as(tok))
    assert st == 200 and ov["packets_analyzed"] == 0 and ov["flows"] == 0, ov
    st, topo, _ = server.request("GET", f"{A}/topology", headers=_as(tok))
    assert st == 200 and topo["nodes"] == [] and topo["edges"] == [], topo
    for path in ("/flows", "/devices", "/assets", "/cases", "/baselines"):
        st, body, _ = server.request("GET", A + path, headers=_as(tok))
        assert st == 200, (path, st, body)
        assert body.get("total", body.get("count", len(body.get("items", [])))) == 0, (path, body)
    st, sla, _ = server.request("GET", f"{A}/sla/status", headers=_as(tok))
    assert st == 200 and sla["total"] == 0, sla

    # an id in the path is a claim too: the object's own project decides, for reads and for writes
    st, theirs_inc, _ = server.request("GET", f"{A}/incidents?project_id={theirs['id']}")
    iid = theirs_inc["items"][0]["id"]
    fid = server.request("GET", f"{A}/findings?project_id={theirs['id']}&page_size=1")[1]["items"][0]["id"]
    for method, path, body in (("GET", f"/incidents/{iid}", None), ("GET", f"/findings/{fid}", None),
                               ("GET", f"/cases/{iid}", None), ("GET", f"/escalation/incidents/{iid}", None),
                               ("GET", f"/findings/{fid}/evidence-pack", None),
                               ("PATCH", f"/incidents/{iid}", {"status": "closed"}),
                               ("POST", f"/incidents/{iid}/notes", {"body": "from someone outside the project"}),
                               ("POST", "/reports", {"incident_id": iid}),
                               ("POST", f"/incidents/{iid}/merge", {"members": [iid]}),
                               ("POST", f"/incidents/{iid}/split", {"findings": [fid]})):
        st, body_out, _ = server.request(method, A + path, body, headers=_as(tok))
        if method == "POST" and path.endswith(("/merge", "/split")):
            assert st == 403, (method, path, st, body_out)  # never 500: the refusal is an answer, not a crash
        else:
            assert st == 404, (method, path, st, body_out)


def test_every_non_public_route_rejects_an_anonymous_request(server):
    _admin(server)
    server.headers.clear()
    failures = []
    for rd in REGISTRY:
        if rd.public:
            continue
        st, _, _ = server.request(rd.method, A + _concrete(rd.path))
        if st != 401:
            failures.append(f"{rd.method} {rd.path} -> {st}")
    assert not failures, failures


def test_a_viewer_cannot_use_a_state_changing_or_admin_route(server):
    _admin(server)
    _ready(server, "vera", "viewer")
    tok = _login(server, "vera", "correct-horse-battery-10")
    failures = []
    for rd in REGISTRY:
        if rd.public or rd.path.startswith(SESSION_ENDING):
            continue
        need = rd.role or ("viewer" if rd.method == "GET" else "analyst")
        st, _, _ = server.request(rd.method, A + _concrete(rd.path), headers=_as(tok))
        if need != "viewer" and st not in (403, 404, 409, 422, 400, 413):
            failures.append(f"{rd.method} {rd.path} needs {need} but a viewer got {st}")
        if need == "viewer" and st in (401, 403) and not rd.path.startswith("/projects/{id:int}"):
            failures.append(f"{rd.method} {rd.path} is a viewer route but a viewer got {st}")
    assert not failures, failures


def test_an_analyst_cannot_reach_admin_routes(server):
    _admin(server)
    _ready(server, "alice", "analyst")
    tok = _login(server, "alice", "correct-horse-battery-10")
    failures = []
    for rd in REGISTRY:
        if rd.public or (rd.role or "") != "admin":
            continue
        st, _, _ = server.request(rd.method, A + _concrete(rd.path), headers=_as(tok))
        if st not in (403, 404, 409, 422, 400, 413):
            failures.append(f"{rd.method} {rd.path} is admin-only but an analyst got {st}")
    assert not failures, failures
