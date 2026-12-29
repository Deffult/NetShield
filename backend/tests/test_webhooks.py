"""Inbound webhooks: signature, freshness, replay, and what a verified delivery does (and does not) do."""
from __future__ import annotations

import hashlib
import hmac
import json
import time

import pytest

from conftest import ADMIN_PASSWORD

pytestmark = pytest.mark.auth
A = "/api/v1"


def _admin(server):
    server.login("admin", ADMIN_PASSWORD)
    return server


def _endpoint(admin) -> tuple[int, str]:
    st, out, _ = admin.request("POST", f"{A}/webhooks", {"name": f"siem-{time.time_ns()}"})
    assert st == 201, out
    return out["id"], out["secret"]


def _signed(secret: str, body: bytes, ts: float | None = None) -> dict[str, str]:
    stamp = str(int(time.time() if ts is None else ts))
    sig = "sha256=" + hmac.new(secret.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return {"X-NetShield-Timestamp": stamp, "X-NetShield-Signature": sig, "Content-Type": "application/json"}


def test_a_signed_delivery_is_stored_and_audited(server):
    admin = _admin(server)
    eid, secret = _endpoint(admin)
    body = json.dumps({"alert": "brute force", "src": "192.0.2.10"}).encode()
    st, out, _ = server.request("POST", f"{A}/webhooks/{eid}/receive", raw=body, headers=_signed(secret, body))
    assert st == 202, out
    assert out["stored"] is True and out["event_id"] > 0
    db = admin.app.state.svc.db
    assert db.scalar("SELECT payload FROM webhook_events WHERE id=?", (out["event_id"],)) == body.decode()
    assert db.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='webhook.receive'") == 1
    # a verified delivery stores the event and does nothing else
    assert db.scalar("SELECT COUNT(*) FROM analysis_jobs") == 0


def test_a_tampered_body_is_refused(server):
    admin = _admin(server)
    eid, secret = _endpoint(admin)
    body = json.dumps({"alert": "benign"}).encode()
    headers = _signed(secret, body)
    st, out, _ = server.request("POST", f"{A}/webhooks/{eid}/receive", raw=json.dumps({"alert": "malicious"}).encode(), headers=headers)
    assert st == 401 and out["error"]["code"] == "signature_invalid", out


def test_a_stale_timestamp_is_refused(server):
    admin = _admin(server)
    eid, secret = _endpoint(admin)
    body = json.dumps({"alert": "old"}).encode()
    st, out, _ = server.request("POST", f"{A}/webhooks/{eid}/receive", raw=body, headers=_signed(secret, body, time.time() - 3600))
    assert st == 401 and out["error"]["code"] == "timestamp_out_of_tolerance", out
    assert "tolerance" in out["error"]["message"]


def test_a_replayed_request_is_refused_even_inside_the_tolerance(server):
    """The point of the replay cache: a captured request stays valid for the tolerance window unless it is refused twice."""
    admin = _admin(server)
    eid, secret = _endpoint(admin)
    body = json.dumps({"alert": "replay me"}).encode()
    headers = _signed(secret, body)
    st1, first, _ = server.request("POST", f"{A}/webhooks/{eid}/receive", raw=body, headers=headers)
    assert st1 == 202, first
    st2, second, _ = server.request("POST", f"{A}/webhooks/{eid}/receive", raw=body, headers=headers)
    assert st2 == 409 and second["error"]["code"] == "replay_detected", second
    assert admin.app.state.svc.db.scalar("SELECT COUNT(*) FROM webhook_events") == 1
    # a fresh timestamp with a new signature is a new delivery, and is accepted
    st3, third, _ = server.request("POST", f"{A}/webhooks/{eid}/receive", raw=body, headers=_signed(secret, body, time.time() + 1))
    assert st3 == 202, third


def test_missing_headers_and_unknown_endpoints_are_refused(server):
    admin = _admin(server)
    eid, secret = _endpoint(admin)
    body = b'{"a":1}'
    st, out, _ = server.request("POST", f"{A}/webhooks/{eid}/receive", raw=body, headers={"Content-Type": "application/json"})
    assert st == 401 and out["error"]["code"] == "signature_missing", out
    st, out, _ = server.request("POST", f"{A}/webhooks/9999/receive", raw=body, headers=_signed(secret, body))
    assert st == 404, out


def test_a_correctly_signed_non_json_body_is_refused_with_a_reason(server):
    admin = _admin(server)
    eid, secret = _endpoint(admin)
    body = b"not json at all"
    st, out, _ = server.request("POST", f"{A}/webhooks/{eid}/receive", raw=body, headers=_signed(secret, body))
    assert st == 422 and "not JSON" in out["error"]["message"], out


def test_the_secret_is_shown_once_and_stored_sealed(server):
    admin = _admin(server)
    st, out, _ = admin.request("POST", f"{A}/webhooks", {"name": "once"})
    assert st == 201 and out["secret"].startswith("whsec_")
    db = admin.app.state.svc.db
    stored = db.scalar("SELECT secret FROM webhook_endpoints WHERE id=?", (out["id"],))
    assert stored != out["secret"] and stored.startswith("enc:v1:"), stored[:20]
    st, listing, _ = admin.request("GET", f"{A}/webhooks")
    assert st == 200 and all("secret" not in e for e in listing["items"])
    # a duplicate name is a clear conflict, not a silent second endpoint
    st, dup, _ = admin.request("POST", f"{A}/webhooks", {"name": "once"})
    assert st == 409, dup
