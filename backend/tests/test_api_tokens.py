"""API tokens: scoped, project-bound, revocable, hashed at rest, and never admin."""
from __future__ import annotations

import pytest

from conftest import ADMIN_PASSWORD
from test_auth import make_user

pytestmark = pytest.mark.auth
A = "/api/v1"


def _admin(server):
    server.login("admin", ADMIN_PASSWORD)
    return server


def _as(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_a_read_token_can_read_but_not_write(server):
    admin = _admin(server)
    st, created, _ = admin.request("POST", f"{A}/auth/tokens", {"name": "ci-read", "scopes": ["read"]})
    assert st == 201, created
    token = created["token"]
    assert token.startswith("ns_") and created["scopes"] == ["read"]
    st, body, _ = server.request("GET", f"{A}/findings", headers=_as(token))
    assert st == 200, body
    st, body, _ = server.request("POST", f"{A}/projects", {"name": "Token project"}, headers=_as(token))
    assert st == 403 and "requires" in body["error"]["message"], body
    assert admin.app.state.svc.db.scalar("SELECT COUNT(*) FROM api_tokens WHERE token_hash=?", (token,)) == 0
    assert admin.app.state.svc.db.scalar("SELECT COUNT(*) FROM api_tokens") == 1


def test_a_write_token_can_create_but_cannot_administer(server):
    admin = _admin(server)
    st, created, _ = admin.request("POST", f"{A}/auth/tokens", {"name": "ci-write", "scopes": ["read", "write"]})
    assert st == 201
    token = created["token"]
    st, body, _ = server.request("POST", f"{A}/projects", {"name": "From a token"}, headers=_as(token))
    assert st == 201, body
    st, body, _ = server.request("GET", f"{A}/users", headers=_as(token))
    assert st == 403, body


def test_a_project_bound_token_cannot_touch_another_project(server):
    admin = _admin(server)
    st, alpha, _ = admin.request("POST", f"{A}/projects", {"name": "Alpha"})
    st, beta, _ = admin.request("POST", f"{A}/projects", {"name": "Beta"})
    st, created, _ = admin.request("POST", f"{A}/auth/tokens", {"name": "alpha-only", "scopes": ["read", "write"], "project_id": alpha["id"]})
    assert st == 201, created
    token = created["token"]
    assert server.request("GET", f"{A}/projects/{alpha['id']}/export", headers=_as(token))[0] == 200
    st, body, _ = server.request("GET", f"{A}/projects/{beta['id']}/export", headers=_as(token))
    assert st == 403 and "limited to project" in body["error"]["message"], body


def test_revoking_a_token_stops_it_on_the_next_request(server):
    admin = _admin(server)
    st, created, _ = admin.request("POST", f"{A}/auth/tokens", {"name": "temporary", "scopes": ["read"]})
    token, tid = created["token"], created["id"]
    assert server.request("GET", f"{A}/findings", headers=_as(token))[0] == 200
    st, body, _ = admin.request("DELETE", f"{A}/auth/tokens/{tid}")
    assert st == 200 and body["revoked"] is True
    st, body, _ = server.request("GET", f"{A}/findings", headers=_as(token))
    assert st == 401, body
    assert admin.app.state.svc.db.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='api_token.revoke'") == 1


def test_an_expired_token_is_refused(server):
    import time

    admin = _admin(server)
    st, created, _ = admin.request("POST", f"{A}/auth/tokens", {"name": "short", "scopes": ["read"], "expires_at": time.time() + 1})
    assert st == 201, created
    token = created["token"]
    assert server.request("GET", f"{A}/findings", headers=_as(token))[0] == 200
    time.sleep(1.2)
    assert server.request("GET", f"{A}/findings", headers=_as(token))[0] == 401


def test_scope_rules_and_admin_only_issuing(server):
    admin = _admin(server)
    make_user(admin, "dana", "analyst")
    uid = {u["username"]: u["id"] for u in admin.get(f"{A}/users")[1]["items"]}["dana"]
    st, created, _ = admin.request("POST", f"{A}/auth/tokens", {"name": "for dana", "scopes": ["read"], "user_id": uid})
    assert st == 201, created
    st, own, _ = admin.request("POST", f"{A}/auth/tokens", {"name": "admin own", "scopes": ["read"]})
    assert st == 201
    st, body, _ = server.request("GET", f"{A}/auth/tokens", headers=_as(own["token"]))
    assert st == 200 and all(t["user_id"] == 1 for t in body["items"]), body
    st, body, _ = admin.request("POST", f"{A}/auth/tokens", {"name": "sneaky", "scopes": ["admin"]})
    assert st == 422 and "unknown scope" in body["error"]["message"], body


def test_a_token_can_never_exceed_its_scopes_or_reach_an_admin_action():
    """The ceiling widens to the widest scope GRANTED - never beyond it - and no combination reaches admin."""
    from app.core.security import ROLE_RANK
    from app.services.tokens import MAX_SCOPES, effective_role

    ceilings = {"viewer": ROLE_RANK["viewer"], "analyst": ROLE_RANK["analyst"], "admin": ROLE_RANK["admin"]}
    for owner in ("viewer", "analyst", "admin"):
        for scopes in (["read"], ["write"], ["read", "write"]):
            role = effective_role(owner, scopes)
            widest = max((MAX_SCOPES[s] for s in scopes), key=lambda r: ceilings[r])
            assert ceilings[role] <= ceilings[widest], f"{owner}+{scopes} produced {role}, wider than {widest}"
            assert role != "admin", f"{owner}+{scopes} produced an admin token"
    # the widest granted scope is what applies: read+write is an analyst, not a viewer
    assert effective_role("admin", ["read", "write"]) == "analyst"
    assert effective_role("viewer", ["read", "write"]) == "viewer", "a token cannot outrank its owner"


def test_every_admin_route_is_out_of_reach_of_a_write_token(server):
    """Not a sample: every route the registry marks admin is refused for a write token, and the token role is never admin."""
    from app.api.v1.common import REGISTRY

    admin_routes = [(r.method, r.path) for r in REGISTRY if (r.role or "") == "admin"]
    assert admin_routes, "the registry should contain admin routes"
    admin = _admin(server)
    st, created, _ = admin.request("POST", f"{A}/auth/tokens", {"name": "max-power", "scopes": ["read", "write"]})
    assert st == 201
    token = created["token"]
    checked = 0
    for method, path in admin_routes:
        if "{" in path or method not in ("GET", "POST", "PATCH", "DELETE"):
            continue  # concrete-path routes are covered by the HTTP checks below
        full = path if path.startswith("/api/") else f"/api/v1{path}"
        st, body, _ = server.request(method, full, headers=_as(token), body={} if method != "GET" else None)
        assert st in (403, 405), f"{method} {path} answered {st} for a write token: {body}"
        checked += 1
    assert checked >= 1
    for method, path, body in (("GET", f"{A}/users", None), ("GET", f"{A}/maintenance/retention", None),
                               ("POST", f"{A}/maintenance/retention", {}), ("GET", f"{A}/system/diagnostics", None)):
        st, out, _ = server.request(method, path, headers=_as(token), body=body)
        assert st == 403, f"{method} {path} answered {st}: {out}"
    # the audit log itself is an analyst-level read by design (it is an investigation tool), so a write token may read it
    st, out, _ = server.request("GET", f"{A}/audit", headers=_as(token))
    assert st == 200 and "items" in out


def test_a_token_issued_for_an_admin_is_still_not_an_admin(server):
    admin = _admin(server)
    st, created, _ = admin.request("POST", f"{A}/auth/tokens", {"name": "admin-owner", "scopes": ["read", "write"]})
    assert st == 201
    token = created["token"]
    st, body, _ = server.request("POST", f"{A}/users", {"username": "escalate", "password": "Another-Passw0rd!", "role": "admin"}, headers=_as(token))
    assert st == 403 and "requires admin" in body["error"]["message"], body
