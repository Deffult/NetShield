"""Inbound webhooks with HMAC verification and replay protection.

Other tools push alerts here instead of NetShield polling them. The contract is deliberately narrow, because an inbound
endpoint that other systems can call is an attack surface:

* **Signed.** Every request carries `X-NetShield-Timestamp` (epoch seconds) and
  `X-NetShield-Signature: sha256=<hex>`, where the digest is HMAC-SHA256 over `"<timestamp>.<raw body>"` with the
  endpoint's secret. The body is verified as received bytes, before any parsing.
* **Fresh.** A timestamp more than `TOLERANCE_SECONDS` away from now is refused. Without that, a captured request is
  valid for ever.
* **Not replayable.** Every accepted signature is recorded per endpoint with a UNIQUE constraint, so a re-sent request
  is refused even inside the tolerance window. This is the part that makes the timestamp meaningful: tolerance alone
  still allows a replay within it.
* **Stored, not acted on.** A verified payload becomes a stored webhook event; nothing here triggers analysis, sends
  mail or touches a rule. What to do with the event is a later decision by a human.

Secrets are sealed at rest with the same key as the other stored secrets, and the secret is returned once at creation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any

from ..core.secrets import box
from ..core.security import new_token

TOLERANCE_SECONDS = 300


class WebhookError(ValueError):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def create_endpoint(db: Any, settings: Any, name: str, created_by: str = "") -> dict[str, Any]:
    name = (name or "").strip()
    if not name or len(name) > 80:
        raise WebhookError(422, "validation_error", "give the endpoint a name of 1-80 characters")
    if db.one("SELECT id FROM webhook_endpoints WHERE name=?", (name,)) is not None:
        raise WebhookError(409, "conflict", f"a webhook endpoint named {name!r} already exists")
    secret = "whsec_" + new_token()
    eid = db.execute("INSERT INTO webhook_endpoints(name,secret,created_by,created_at,enabled) VALUES (?,?,?,?,1)",
                     (name, box(settings).seal(secret), created_by, time.time()))
    db.audit(created_by or "user", "webhook.endpoint.create", f"endpoint:{eid}", {"name": name})
    return {"id": eid, "name": name, "secret": secret,
            "note": "store this secret now: it is sealed at rest and cannot be shown again"}


def list_endpoints(db: Any) -> list[dict[str, Any]]:
    rows = db.query("""SELECT e.id, e.name, e.created_by, e.created_at, e.enabled,
                              (SELECT COUNT(*) FROM webhook_events v WHERE v.endpoint_id=e.id) AS events,
                              (SELECT MAX(received_at) FROM webhook_events v WHERE v.endpoint_id=e.id) AS last_event
                       FROM webhook_endpoints e ORDER BY e.id""")
    return [dict(r) for r in rows]


def delete_endpoint(db: Any, endpoint_id: int, actor: str) -> dict[str, Any]:
    if db.one("SELECT id FROM webhook_endpoints WHERE id=?", (endpoint_id,)) is None:
        raise WebhookError(404, "not_found", f"endpoint {endpoint_id} does not exist")
    db.execute("DELETE FROM webhook_endpoints WHERE id=?", (endpoint_id,))
    db.audit(actor, "webhook.endpoint.delete", f"endpoint:{endpoint_id}", {})
    return {"id": endpoint_id, "deleted": True}


def _sign(secret: str, timestamp: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()


def receive(db: Any, settings: Any, endpoint_id: int, headers: dict[str, str], body: bytes,
            now: float | None = None) -> dict[str, Any]:
    """Verify and store one delivery. Raises WebhookError with the reason when it is not acceptable."""
    now = time.time() if now is None else now
    row = db.one("SELECT id, secret, enabled FROM webhook_endpoints WHERE id=?", (endpoint_id,))
    if row is None or not row["enabled"]:
        raise WebhookError(404, "not_found", "no such webhook endpoint")
    lower = {k.lower(): v for k, v in headers.items()}
    timestamp = (lower.get("x-netshield-timestamp") or "").strip()
    signature = (lower.get("x-netshield-signature") or "").strip()
    if not timestamp or not signature:
        raise WebhookError(401, "signature_missing", "send X-NetShield-Timestamp and X-NetShield-Signature")
    try:
        ts = float(timestamp)
    except ValueError:
        raise WebhookError(401, "signature_invalid", "the timestamp header is not a number") from None
    if abs(now - ts) > TOLERANCE_SECONDS:
        raise WebhookError(401, "timestamp_out_of_tolerance",
                           f"the timestamp is {int(abs(now - ts))} s from now; the tolerance is {TOLERANCE_SECONDS} s")
    secret = box(settings).open(row["secret"])
    expected = _sign(secret, timestamp, body)
    if not hmac.compare_digest(expected, signature):
        raise WebhookError(401, "signature_invalid", "the signature does not match the body and timestamp")
    # replay protection: the same signature is accepted once per endpoint, for ever
    try:
        db.execute("INSERT INTO webhook_deliveries(endpoint_id, signature, received_at) VALUES (?,?,?)",
                   (endpoint_id, signature, now))
    except Exception:
        raise WebhookError(409, "replay_detected",
                           "this exact signed request has already been delivered; re-sending it is refused") from None
    try:
        payload = json.loads(body.decode() or "{}")
    except (ValueError, UnicodeDecodeError):
        raise WebhookError(422, "validation_error", "the body is signed correctly but is not JSON") from None
    event_id = db.execute("INSERT INTO webhook_events(endpoint_id, received_at, signature, payload) VALUES (?,?,?,?)",
                          (endpoint_id, now, signature, json.dumps(payload)))
    db.audit("webhook", "webhook.receive", f"event:{event_id}", {"endpoint_id": endpoint_id, "bytes": len(body)})
    return {"event_id": event_id, "endpoint_id": endpoint_id, "received_at": now, "stored": True}
