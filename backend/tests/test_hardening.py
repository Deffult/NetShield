"""Security hardening: rate limiting on every API route, secure headers, and the security model page."""
from __future__ import annotations

import pytest

A = "/api/v1"


def test_rate_limit_counts_reads_and_answers_429_with_retry_after(server, monkeypatch):
    from app.main import RateLimitMiddleware

    calls = {"n": 0}

    async def fake_app(scope, receive, send):
        calls["n"] += 1
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    mw = RateLimitMiddleware(fake_app, read_limit=3, write_limit=10, window=60.0)
    sent = []

    async def send(msg):
        sent.append(msg)

    async def receive():
        return {"type": "http.request", "body": b""}

    import asyncio

    scope = {"type": "http", "path": "/api/v1/findings", "method": "GET", "headers": [], "client": ("10.0.0.9", 1234)}
    for _ in range(3):
        asyncio.run(mw(scope, receive, send))
    assert calls["n"] == 3
    asyncio.run(mw(scope, receive, send))
    assert calls["n"] == 3, "the fourth read is refused"
    assert sent[-2]["status"] == 429
    headers = {k.lower(): v for k, v in sent[-2]["headers"]}
    assert int(headers[b"retry-after"]) > 0


def test_rate_limit_separates_callers_and_buckets():
    from app.main import RateLimitMiddleware
    import asyncio

    async def fake_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    async def receive():
        return {"type": "http.request", "body": b""}

    mw = RateLimitMiddleware(fake_app, read_limit=1, write_limit=1, window=60.0)
    statuses = []

    async def send(msg):
        if msg["type"] == "http.response.start":
            statuses.append(msg["status"])

    def call(method, token=None, ip="10.0.0.1"):
        headers = [(b"authorization", f"Bearer {token}".encode())] if token else []
        asyncio.run(mw({"type": "http", "path": "/api/v1/x", "method": method, "headers": headers, "client": (ip, 1)}, receive, send))

    call("GET", token="a")
    call("GET", token="a")          # same caller, same bucket -> 429
    call("POST", token="a")         # same caller, other bucket -> allowed
    call("GET", token="b")          # different caller -> allowed
    call("GET", ip="10.0.0.2")      # anonymous caller keyed by address -> allowed
    assert statuses == [200, 429, 200, 200, 200]


def test_a_zero_limit_disables_the_bucket():
    from app.main import RateLimitMiddleware
    import asyncio

    async def fake_app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    async def receive():
        return {"type": "http.request", "body": b""}

    mw = RateLimitMiddleware(fake_app, read_limit=0, write_limit=0)
    statuses = []

    async def send(msg):
        if msg["type"] == "http.response.start":
            statuses.append(msg["status"])

    for _ in range(20):
        asyncio.run(mw({"type": "http", "path": "/api/v1/x", "method": "GET", "headers": [], "client": ("1.2.3.4", 1)}, receive, send))
    assert statuses == [200] * 20


def test_api_responses_carry_the_security_headers(server):
    st, _, headers = server.request("GET", f"{A}/version")
    assert st == 200
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    csp = headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "default-src 'self'" in csp
    assert "strict-transport-security" not in headers, "HSTS is only sent when TLS is on"


def test_the_security_model_page_states_what_is_not_protected(server):
    st, body, _ = server.request("GET", f"{A}/security/model")
    assert st == 200, body
    assert body["protected"] and body["not_protected"]
    # OIDC sign-in exists now, so what the page must still state is the federation that does not: SAML and SCIM, and the
    # untested interop. Claiming "no SSO" would now be false, which is the failure this assertion used to catch.
    gaps = " ".join(body["not_protected"])
    assert "SAML" in gaps and "SCIM" in gaps, "the missing federation must be stated on the page"
    assert "no sso" not in gaps.lower(), "the page must not deny a feature that ships"
    assert any("AES-256-GCM" in t for t in body["protected"])
    assert body["key_management"]["secrets_key_source"]
    assert body["roles"]["admin"] and body["boundaries"][0]["detail"]


def test_reseal_is_admin_only_and_idempotent(server):
    st, _, _ = server.request("POST", f"{A}/security/reseal")
    assert st in (200, 401)  # auth-off single-user mode runs as an implicit admin; auth-on requires a session
    if st == 200:
        st, body, _ = server.request("POST", f"{A}/security/reseal")
        assert st == 200 and all(v == 0 for v in body["resealed"].values()), "nothing left to seal on a second run"
