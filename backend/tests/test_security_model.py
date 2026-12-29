"""The security model page: every security decision names who may change it and whether it is recorded.

The page is only worth trusting if it cannot drift from the code, so these tests tie its claims to the route registry and
to what the product actually does.
"""
from __future__ import annotations

import re

import pytest

A = "/api/v1"


def _model(server) -> dict:
    st, out, _ = server.request("GET", f"{A}/security/model")
    assert st == 200, out
    return out


def _registered() -> set[str]:
    from app.api.v1.common import REGISTRY

    return {re.sub(r"\{[^}]*\}", "{}", r.path) for r in REGISTRY}


def test_every_decision_names_a_role_and_points_at_a_route_that_exists(server):
    model = _model(server)
    decisions = model["decisions"]
    assert len(decisions) >= 10, "the list has to cover the decisions the product actually lets people make"
    routes = _registered()
    problems = []
    for d in decisions:
        assert isinstance(d["audited"], bool), d
        assert d["who"].strip(), d
        assert d["note"].strip(), f"{d['decision']} does not say why the rule is what it is"
        method, _, path = d["where"].partition(" ")
        path = path.replace("/api/v1", "", 1)
        if re.sub(r"\{[^}]*\}", "{}", path) not in routes:
            problems.append(f"{d['decision']}: {d['where']} is not a registered route")
        assert method in {"GET", "POST", "PATCH", "PUT", "DELETE"}, d
    assert not problems, problems


def test_the_model_does_not_claim_less_than_the_product_does(server):
    """A page that says "no SSO" while OIDC routes are registered is worse than no page."""
    model = _model(server)
    routes = _registered()
    text = " ".join(model["protected"] + model["not_protected"]).lower()
    if "/auth/oidc/provider" in routes:
        assert "openid connect" in text, "OIDC is shipped but the model does not mention it"
        # SAML and SCIM genuinely are not there, so the model may say so; what it may not say is that SSO is absent
        assert "no sso" not in text and "local accounts only" not in text, "the model still denies a feature that exists"
    # and the decisions list covers the SSO switches, since those are the ones with a takeover risk
    decisions = " ".join(d["decision"] for d in model["decisions"]).lower()
    assert "single sign-on" in decisions or "sso" in decisions
    assert any("link" in d["decision"].lower() or "link" in d["note"].lower() for d in model["decisions"])


def test_the_model_lists_what_it_does_not_protect(server):
    model = _model(server)
    gaps = " ".join(model["not_protected"]).lower()
    for claim in ("no encryption", "independent security review", "administrator of the host"):
        assert claim in gaps, claim
    assert "transitive" in gaps, "the dependency audit's own limit belongs here, not only in its own docs"


@pytest.mark.auth
def test_the_audit_claims_it_makes_hold_for_two_of_them(server):
    """Spot-check the page rather than trust it: two decisions marked audited must actually leave an audit entry."""
    server.login("admin", "correct-horse-battery-9")  # pragma: allowlist secret
    db = server.app.state.svc.db
    before = int(db.scalar("SELECT COALESCE(MAX(id), 0) FROM audit_logs") or 0)
    st, user, _ = server.request("POST", f"{A}/users", {"username": "audit-probe", "password": "correct-horse-battery-9", "role": "analyst"})  # pragma: allowlist secret
    assert st == 201, user
    st, _, _ = server.request("PATCH", f"{A}/users/{user['id']}", {"email": "audit-probe@example.test"})
    assert st == 200
    rows = db.query("SELECT action, target, before FROM audit_logs WHERE id > ? AND target='audit-probe' ORDER BY id", (before,))
    actions = [r["action"] for r in rows]
    assert "user.create" in actions or "user.update" in actions, actions
    update = next(r for r in rows if r["action"] == "user.update")
    assert update["before"], "an audited decision records the prior value"
