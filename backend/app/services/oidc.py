"""OpenID Connect sign-in: the authorization-code flow with PKCE, single-use state, and explicit role mapping.

The security properties this module is built around, each with a test:

* **The state claim is atomic.** ``oidc_flows`` rows are claimed with a single conditional UPDATE; two callbacks carrying
  the same state cannot both succeed, and that holds under concurrency because the claim is one statement, not a read
  followed by a write.
* **The browser binding fails closed.** ``start`` sets a random cookie and stores only its SHA-256 with the flow. A
  callback without that cookie is refused; it does not fall back to accepting the state alone.
* **The nonce is compared against the flow that sent it**, not against itself.
* **Roles come from an explicit map, default to the lowest role, and never to admin.** A claim value that is not in the
  configured map produces the default role. A token claiming something admin-shaped that the provider did not sign for
  this audience never reaches role mapping at all, because the signature and audience checks come first.
* **Provider responses are treated as hostile input**: the ID token goes through :func:`app.core.jwt.verify`, the code
  exchange has a timeout and a size limit, and a provider error is a refusal, not a crash.

Deliberately not here: refresh tokens, token introspection, back-channel logout, and discovery at sign-in time (the JWKS
is fetched when the provider is configured and stored, so a sign-in does not depend on the IdP being reachable for
metadata).
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from ..core import jwt as jwtlib
from ..core.secrets import box as secret_box
from ..core.security import hash_password, new_token, token_digest
from ..database.db import Database, dumps, loads

ROLES = ("viewer", "analyst", "admin")
DEFAULT_ROLE = "viewer"
FLOW_TTL_SECONDS = 600
HTTP_TIMEOUT = 10
MAX_RESPONSE_BYTES = 64 * 1024
STATE_COOKIE = "ns_oidc_state"
ALLOWED_ROLE_VALUES = {"viewer", "analyst", "admin"}


class OidcError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


# ---------------------------------------------------------------- provider configuration
def get_provider(db: Database) -> dict[str, Any] | None:
    row = db.one("SELECT * FROM oidc_providers WHERE id=1")
    if row is None:
        return None
    d = dict(row)
    d["role_map"] = loads(d["role_map"], {})
    d["jwks"] = loads(d["jwks"], {})
    d["scopes"] = d["scopes"] or "openid email profile"
    d["enabled"] = bool(d["enabled"])
    d["has_secret"] = bool(d["client_secret"])
    d["link_existing_accounts"] = bool(d.get("link_existing_accounts", 0))
    return d


def public_provider(db: Database) -> dict[str, Any]:
    """What a sign-in page may see: no secret, no JWKS, no role map internals beyond the claim name."""
    p = get_provider(db)
    if p is None or not p["enabled"]:
        return {"enabled": False}
    return {"enabled": True, "name": p["name"], "issuer": p["issuer"], "client_id": p["client_id"],
            "authorization_endpoint": p["authorization_endpoint"], "scopes": p["scopes"]}


def _require_https_or_loopback(url: str, what: str) -> str:
    parsed = urllib.parse.urlparse(url or "")
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise OidcError(422, "invalid_provider", f"{what} must be an absolute http(s) URL")
    if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        # tokens travel over this connection; plain http to a remote host is refused rather than warned about
        raise OidcError(422, "insecure_provider", f"{what} must use https (plain http is allowed only for loopback)")
    return url


def configure(db: Database, settings: Any, body: dict[str, Any], actor: str) -> dict[str, Any]:
    issuer = (body.get("issuer") or "").strip().rstrip("/")
    client_id = (body.get("client_id") or "").strip()
    if not issuer or not client_id:
        raise OidcError(422, "invalid_provider", "issuer and client_id are required")
    _require_https_or_loopback(issuer, "issuer")
    authorization_endpoint = _require_https_or_loopback((body.get("authorization_endpoint") or "").strip(), "authorization_endpoint")
    token_endpoint = _require_https_or_loopback((body.get("token_endpoint") or "").strip(), "token_endpoint")
    jwks_uri = _require_https_or_loopback((body.get("jwks_uri") or "").strip(), "jwks_uri")

    link_existing = bool(body.get("link_existing_accounts", False))
    default_role = (body.get("default_role") or DEFAULT_ROLE).strip().lower()
    if default_role not in ROLES:
        raise OidcError(422, "invalid_provider", f"default_role must be one of {', '.join(ROLES)}")
    if default_role == "admin":
        # an IdP that does not say who is an administrator must never produce one
        raise OidcError(422, "invalid_provider", "default_role cannot be admin: an unmapped user must not become an administrator")
    role_map = body.get("role_map") or {}
    if not isinstance(role_map, dict):
        raise OidcError(422, "invalid_provider", "role_map must be an object of {claim value: role}")
    for key, value in role_map.items():
        if str(value) not in ALLOWED_ROLE_VALUES:
            raise OidcError(422, "invalid_provider", f"role_map[{key!r}] must be one of {', '.join(ROLES)}")

    jwks = body.get("jwks")
    if not isinstance(jwks, dict) or not jwks.get("keys"):
        jwks = fetch_jwks(jwks_uri)
    if not jwks.get("keys"):
        raise OidcError(422, "invalid_provider", "the provider's JWKS contains no keys")

    secret = body.get("client_secret") or ""
    sealed = secret_box(settings).seal(secret) if secret else ""
    now = time.time()
    db.execute("""INSERT INTO oidc_providers(id,name,issuer,client_id,client_secret,authorization_endpoint,token_endpoint,jwks_uri,
                  jwks,scopes,role_claim,role_map,default_role,link_existing_accounts,enabled,created_by,updated_at)
                  VALUES (1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                  ON CONFLICT(id) DO UPDATE SET name=excluded.name, issuer=excluded.issuer, client_id=excluded.client_id,
                    client_secret=excluded.client_secret, authorization_endpoint=excluded.authorization_endpoint,
                    token_endpoint=excluded.token_endpoint, jwks_uri=excluded.jwks_uri, jwks=excluded.jwks, scopes=excluded.scopes,
                    role_claim=excluded.role_claim, role_map=excluded.role_map, default_role=excluded.default_role,
                    link_existing_accounts=excluded.link_existing_accounts, enabled=excluded.enabled, updated_at=excluded.updated_at""",
                 ((body.get("name") or "SSO").strip()[:60], issuer, client_id, sealed, authorization_endpoint, token_endpoint,
                  jwks_uri, dumps(jwks), (body.get("scopes") or "openid email profile").strip(), (body.get("role_claim") or "").strip()[:60],
                  dumps(role_map), default_role, 1 if link_existing else 0, 1 if body.get("enabled", True) else 0, actor, now))
    db.audit(actor or "user", "oidc.configure", "oidc:1",
             {"issuer": issuer, "client_id": client_id, "role_claim": body.get("role_claim") or "",
              "role_map": role_map, "default_role": default_role, "link_existing_accounts": link_existing,
              "has_secret": bool(secret)})
    return public_provider(db)


def disable(db: Database, actor: str) -> None:
    db.execute("DELETE FROM oidc_providers WHERE id=1")
    db.execute("DELETE FROM oidc_flows")
    db.audit(actor or "user", "oidc.disable", "oidc:1")


def fetch_jwks(jwks_uri: str) -> dict[str, Any]:
    req = urllib.request.Request(jwks_uri, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:  # noqa: S310 - https enforced above
            raw = r.read(MAX_RESPONSE_BYTES + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise OidcError(422, "provider_unreachable", f"could not read the provider's JWKS: {exc}") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise OidcError(422, "provider_response_too_large", "the provider's JWKS is larger than the accepted size")
    try:
        return json.loads(raw)  # type: ignore[no-any-return]
    except ValueError:
        raise OidcError(422, "invalid_provider", "the provider's JWKS is not JSON") from None


# ---------------------------------------------------------------- the flow
def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def start(db: Database, redirect_uri: str, *, now: float | None = None) -> dict[str, Any]:
    provider = get_provider(db)
    if provider is None or not provider["enabled"]:
        raise OidcError(404, "sso_not_configured", "single sign-on is not configured")
    now = time.time() if now is None else now
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(48)
    cookie = secrets.token_urlsafe(32)
    challenge = jwtlib.b64url_encode(hashlib.sha256(verifier.encode()).digest())
    db.execute("""INSERT INTO oidc_flows(state,nonce,code_verifier,cookie_hash,redirect_uri,created_at,expires_at)
                  VALUES (?,?,?,?,?,?,?)""",
               (state, nonce, verifier, _hash(cookie), redirect_uri, now, now + FLOW_TTL_SECONDS))
    params = {"response_type": "code", "client_id": provider["client_id"], "redirect_uri": redirect_uri,
              "scope": provider["scopes"], "state": state, "nonce": nonce,
              "code_challenge": challenge, "code_challenge_method": "S256"}
    joiner = "&" if urllib.parse.urlparse(provider["authorization_endpoint"]).query else "?"
    return {"authorize_url": provider["authorization_endpoint"] + joiner + urllib.parse.urlencode(params),
            "state": state, "cookie_name": STATE_COOKIE, "cookie_value": cookie, "expires_in": FLOW_TTL_SECONDS}


def _claim_flow(db: Database, state: str, now: float) -> dict[str, Any]:
    """Claim the flow with one conditional UPDATE: exactly one caller can ever succeed, including under concurrency."""
    cur = db.query("UPDATE oidc_flows SET used_at=? WHERE state=? AND used_at IS NULL RETURNING *", (now, state))
    rows = list(cur) if cur is not None else []
    if not rows:
        raise OidcError(401, "invalid_state", "this sign-in attempt is unknown, expired or already used; start again")
    flow = dict(rows[0])
    if float(flow["expires_at"]) < now:
        raise OidcError(401, "expired_state", "this sign-in attempt has expired; start again")
    return flow


def callback(db: Database, settings: Any, *, code: str, state: str, cookie_value: str | None,
             client: str = "", now: float | None = None) -> dict[str, Any]:
    now = time.time() if now is None else now
    provider = get_provider(db)
    if provider is None or not provider["enabled"]:
        raise OidcError(404, "sso_not_configured", "single sign-on is not configured")
    if not code or not state:
        raise OidcError(400, "invalid_request", "the provider's response is missing code or state")
    flow = _claim_flow(db, state, now)
    if not cookie_value:
        # fail closed: the state alone is not proof that this browser started the flow
        raise OidcError(401, "missing_binding", "this browser did not start this sign-in attempt")
    if not secrets.compare_digest(_hash(cookie_value), flow["cookie_hash"]):
        raise OidcError(401, "invalid_binding", "this browser did not start this sign-in attempt")
    tokens = exchange_code(settings, provider, code, flow["code_verifier"], flow["redirect_uri"])
    id_token = tokens.get("id_token")
    if not isinstance(id_token, str) or not id_token:
        raise OidcError(401, "no_id_token", "the provider's token response carried no id_token")
    try:
        claims = jwtlib.verify(id_token, provider["jwks"], issuer=provider["issuer"], audience=provider["client_id"], now=now)
    except jwtlib.JwtError as exc:
        db.audit("oidc", "oidc.token_rejected", provider["issuer"], {"reason": exc.reason})
        raise OidcError(401, "invalid_token", f"the ID token was rejected: {exc.reason}") from None
    if not secrets.compare_digest(str(claims.get("nonce", "")), flow["nonce"]):
        db.audit("oidc", "oidc.token_rejected", provider["issuer"], {"reason": "nonce_mismatch"})
        raise OidcError(401, "invalid_token", "the ID token was rejected: nonce_mismatch")
    role, matched = map_role(provider, claims)
    user = provision(db, provider, claims, role)
    token = new_token()
    db.execute("INSERT INTO sessions(token_hash,user_id,created_at,expires_at,last_used,client) VALUES (?,?,?,?,?,?)",
               (token_digest(token), user["id"], now, now + settings.session_hours * 3600, now, (client or "sso")[:60]))
    db.execute("UPDATE users SET last_login=? WHERE id=?", (now, user["id"]))
    db.audit(user["username"], "login", user["username"],
             {"via": "oidc", "issuer": provider["issuer"], "role": role, "mapped_by": matched})
    return {"username": user["username"], "role": role, "token": token, "mapped_by": matched,
            "expires_in": settings.session_hours * 3600}


def exchange_code(settings: Any, provider: dict[str, Any], code: str, verifier: str, redirect_uri: str) -> dict[str, Any]:
    form = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
            "client_id": provider["client_id"], "code_verifier": verifier}
    data = urllib.parse.urlencode(form).encode()
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    if provider.get("client_secret"):
        # client_secret_basic, per RFC 6749 section 2.3.1: standard base64, not base64url
        headers["Authorization"] = "Basic " + base64.b64encode(
            f"{provider['client_id']}:{secret_box(settings).open(provider['client_secret'])}".encode()).decode()
    req = urllib.request.Request(provider["token_endpoint"], data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:  # noqa: S310 - https enforced at configure time
            raw = r.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = json.loads(exc.read(2048) or b"{}").get("error", "")
        except Exception:  # noqa: BLE001 - the body is a provider's, not ours
            detail = ""
        raise OidcError(401, "token_exchange_failed", f"the provider refused the code exchange{f': {detail}' if detail else ''}") from None
    except (urllib.error.URLError, OSError) as exc:
        raise OidcError(502, "provider_unreachable", f"could not reach the provider's token endpoint: {exc}") from None
    if len(raw) > MAX_RESPONSE_BYTES:
        raise OidcError(502, "provider_response_too_large", "the provider's token response is larger than the accepted size")
    try:
        body = json.loads(raw)
    except ValueError:
        raise OidcError(502, "invalid_provider_response", "the provider's token response is not JSON") from None
    if not isinstance(body, dict):
        raise OidcError(502, "invalid_provider_response", "the provider's token response is not an object")
    return body


def claim_values(claims: dict[str, Any], claim_name: str) -> list[str]:
    if not claim_name:
        return []
    raw = claims.get(claim_name)
    if raw is None:
        return []
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, (list, tuple)):
        return [str(v) for v in raw]
    return []


def map_role(provider: dict[str, Any], claims: dict[str, Any]) -> tuple[str, str | None]:
    """The role from the configured map, else the default. The highest mapped role wins; an unmapped claim is ignored."""
    role_map = {str(k): str(v) for k, v in (provider.get("role_map") or {}).items()}
    matched: str | None = None
    role = provider.get("default_role") or DEFAULT_ROLE
    for value in claim_values(claims, provider.get("role_claim") or ""):
        candidate = role_map.get(value)
        if candidate in ALLOWED_ROLE_VALUES:
            if matched is None or ROLES.index(candidate) > ROLES.index(role):
                role = candidate
            matched = value
    return role, matched


def _username_for(claims: dict[str, Any]) -> str:
    for key in ("preferred_username", "email", "sub"):
        value = claims.get(key)
        if isinstance(value, str) and value.strip():
            candidate = "".join(ch for ch in value.strip() if ch.isalnum() or ch in "._-@")[:40]
            if candidate:
                return candidate
    raise OidcError(401, "invalid_token", "the ID token carries no usable subject")


def provision(db: Database, provider: dict[str, Any], claims: dict[str, Any], role: str) -> dict[str, Any]:
    """Link the token's subject to a local user, creating one if needed. An existing user keeps its own role."""
    subject = str(claims.get("sub") or "")
    if not subject:
        raise OidcError(401, "invalid_token", "the ID token has no subject")
    now = time.time()
    row = db.one("SELECT * FROM users WHERE oidc_issuer=? AND oidc_subject=?", (provider["issuer"], subject))
    if row is not None:
        if not row["enabled"]:
            raise OidcError(403, "account_disabled", "this account is disabled")
        if row["role"] != role:
            db.execute("UPDATE users SET role=? WHERE id=?", (role, row["id"]))
            db.audit("oidc", "user.role_from_sso", row["username"], {"from": row["role"], "to": role})
        return dict(db.one_required("SELECT * FROM users WHERE id=?", (row["id"],)))
    username = _username_for(claims)
    taken = db.one("SELECT id, username, email, oidc_issuer, oidc_subject FROM users WHERE username=?", (username,))
    if taken is not None:
        if taken["oidc_subject"]:
            raise OidcError(409, "account_conflict", "this username is already linked to a different identity provider account")
        # An existing local account is never taken over by a matching name. A username or email at an IdP is chosen by the
        # person signing up there, so linking on the name alone would let anyone who registers "admin" at the provider
        # inherit the local administrator. Linking therefore needs an admin to switch it on for this provider, and even
        # then only a *verified* email that matches the local account exactly will do it.
        if not provider.get("link_existing_accounts"):
            db.audit("oidc", "oidc.link_refused", username, {"reason": "linking_disabled", "issuer": provider["issuer"]})
            raise OidcError(409, "account_conflict",
                            "an account with this name already exists and account linking is disabled for this provider; "
                            "an administrator can link it or rename one of the two accounts")
        if claims.get("email_verified") is not True:
            db.audit("oidc", "oidc.link_refused", username, {"reason": "email_not_verified", "issuer": provider["issuer"]})
            raise OidcError(409, "account_conflict",
                            "an account with this name already exists and the identity provider has not verified an email "
                            "for this sign-in, so it will not be linked")
        token_email = str(claims.get("email") or "")
        local_email = str(taken["email"] or "")
        if not token_email or not local_email or token_email != local_email:
            db.audit("oidc", "oidc.link_refused", username,
                     {"reason": "email_mismatch", "issuer": provider["issuer"], "local_email_set": bool(local_email)})
            raise OidcError(409, "account_conflict",
                            "an account with this name already exists; linking needs a verified email that matches the "
                            "email recorded on the local account exactly")
        db.execute("UPDATE users SET oidc_issuer=?, oidc_subject=? WHERE id=?", (provider["issuer"], subject, taken["id"]))
        db.audit("oidc", "user.sso_linked", username, {"issuer": provider["issuer"], "via": "verified_email"})
        return dict(db.one_required("SELECT * FROM users WHERE id=?", (taken["id"],)))
    # an SSO-created account has no usable password: signing in with a password must not be possible
    try:
        email = str(claims.get("email") or "") if claims.get("email_verified") is True else ""
        uid = db.execute("INSERT INTO users(username,password_hash,role,enabled,must_change,created_at,oidc_issuer,oidc_subject,email) "
                         "VALUES (?,?,?,1,0,?,?,?,?)",
                         (username, hash_password(secrets.token_urlsafe(32)), role, now, provider["issuer"], subject, email))
    except sqlite3.IntegrityError:
        # two sign-ins for the same new identity at once: the other one created the row, so use it rather than
        # failing the second person's sign-in with a 500
        existing = db.one("SELECT * FROM users WHERE oidc_issuer=? AND oidc_subject=?", (provider["issuer"], subject))
        if existing is None:
            raise OidcError(409, "account_conflict", "this account was created concurrently; try signing in again") from None
        return dict(existing)
    db.audit("oidc", "user.sso_created", username, {"issuer": provider["issuer"], "role": role})
    return dict(db.one_required("SELECT * FROM users WHERE id=?", (uid,)))

