"""Sign-in, sessions and user administration."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import JSONResponse

from ....core.security import ROLES
from ....services.auth import AuthError
from ..common import SESSION_COOKIE, ApiError, route, services


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=200)
    otp: str = Field(default="", max_length=20)  # authenticator code or recovery code, required once MFA is enabled


class CodeBody(BaseModel):
    code: str = Field(min_length=1, max_length=20)


class MfaDisableBody(BaseModel):
    password: str = Field(min_length=1, max_length=200)
    code: str = Field(min_length=1, max_length=20)


class PasswordBody(BaseModel):
    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=1, max_length=200)


class UserCreate(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=200)
    role: str = "analyst"


class UserPatch(BaseModel):
    role: str | None = None
    enabled: bool | None = None
    password: str | None = Field(default=None, max_length=200)
    email: str | None = Field(default=None, max_length=200)


def _check_role(role: str | None) -> None:
    if role is not None and role not in ROLES:
        raise ApiError(422, "validation_error", f"role must be one of {', '.join(ROLES)}")


def _client(request: Request) -> str:
    """Address used for the per-IP login throttle. Behind a trusted reverse proxy (NETSHIELD_TRUST_PROXY=on) every request would
    otherwise appear to come from the proxy, so five bad logins from anyone would lock everybody out. The proxy appends the address
    it saw as the LAST X-Forwarded-For entry; earlier entries are client-supplied and ignored. Never enable this unless the backend
    is reachable only through that proxy."""
    if services(request).settings.trust_proxy:
        fwd = request.headers.get("x-forwarded-for", "")
        last = fwd.split(",")[-1].strip() if fwd else ""
        if last:
            return last[:64]
    return request.client.host if request.client else "unknown"


def _me(request: Request) -> dict[str, Any]:
    u = request.state.user
    svc = services(request)
    out = {"username": u.username, "role": u.role, "must_change": u.must_change, "auth_enabled": svc.settings.auth_enabled}
    if svc.settings.auth_enabled:
        out["mfa_enabled"] = svc.auth.mfa_status(u)["enabled"]
    return out


@route("POST", "/auth/login", "Sign in (sets an HttpOnly session cookie and returns a bearer token for API clients)", "Auth", LoginBody, public=True)
def login(request: Request, body: LoginBody) -> JSONResponse:
    svc = services(request)
    if not svc.settings.auth_enabled:
        raise ApiError(409, "auth_disabled", "authentication is disabled on this server")
    try:
        user, token = svc.auth.login(body.username, body.password, _client(request), body.otp)
    except AuthError as e:
        r = JSONResponse({"error": {"code": e.code, "message": e.message, "details": None}}, status_code=e.status)
        if e.retry_after:
            r.headers["Retry-After"] = str(e.retry_after)
        return r
    r = JSONResponse({"username": user.username, "role": user.role, "must_change": user.must_change, "auth_enabled": True, "token": token, "expires_in": svc.settings.session_hours * 3600})
    r.set_cookie(SESSION_COOKIE, token, max_age=svc.settings.session_hours * 3600, httponly=True, samesite="strict", secure=svc.settings.secure_cookies, path="/")
    return r


@route("POST", "/auth/logout", "Sign out (invalidates the session)", "Auth", role="viewer")
def logout(request: Request) -> JSONResponse:
    services(request).auth.logout(request.state.token)
    r = JSONResponse({"signed_out": True})
    r.delete_cookie(SESSION_COOKIE, path="/")
    return r


@route("GET", "/auth/me", "Current user (401 when signed out; auth_enabled=false in single-user local mode)", "Auth", role="viewer")
def me(request: Request) -> dict[str, Any]:
    return _me(request)


@route("POST", "/auth/change-password", "Change your own password (other sessions are signed out)", "Auth", PasswordBody, role="viewer")
def change_password(request: Request, body: PasswordBody) -> dict[str, Any]:
    svc = services(request)
    if not svc.settings.auth_enabled:
        raise ApiError(409, "auth_disabled", "authentication is disabled on this server")
    try:
        svc.auth.change_password(request.state.user, body.current_password, body.new_password, request.state.token)
    except AuthError as e:
        raise ApiError(e.status, e.code, e.message) from None
    return {"changed": True}


@route("GET", "/users", "List users (admin)", "Users", role="admin")
def list_users(request: Request) -> dict[str, Any]:
    items = services(request).auth.list_users()
    return {"items": items, "total": len(items), "roles": list(ROLES)}


@route("POST", "/users", "Create a user; they must change the password at first sign-in (admin)", "Users", UserCreate, 201, role="admin")
def create_user(request: Request, body: UserCreate) -> dict[str, Any]:
    _check_role(body.role)
    try:
        return services(request).auth.create_user(body.username, body.password, body.role)
    except AuthError as e:
        raise ApiError(e.status, e.code, e.message) from None


@route("PATCH", "/users/{id:int}", "Change role, enable/disable or reset the password of a user (admin)", "Users", UserPatch, role="admin")
def patch_user(request: Request, body: UserPatch) -> dict[str, Any]:
    _check_role(body.role)
    try:
        return services(request).auth.update_user(int(request.path_params["id"]), body.role, body.enabled, body.password,
                                                  body.email)
    except AuthError as e:
        raise ApiError(e.status, e.code, e.message) from None


@route("DELETE", "/users/{id:int}", "Delete a user (admin)", "Users", role="admin")
def delete_user(request: Request) -> dict[str, Any]:
    uid = int(request.path_params["id"])
    if request.state.user.id == uid:
        raise ApiError(409, "conflict", "you cannot delete your own account")
    try:
        services(request).auth.delete_user(uid)
    except AuthError as e:
        raise ApiError(e.status, e.code, e.message) from None
    return {"deleted": True}


def _mfa(request: Request, fn: Any, *a: Any) -> Any:
    svc = services(request)
    if not svc.settings.auth_enabled:
        raise ApiError(409, "auth_disabled", "authentication is disabled on this server")
    try:
        return fn(request.state.user, *a)
    except AuthError as e:
        raise ApiError(e.status, e.code, e.message) from None


@route("GET", "/auth/mfa", "Whether MFA is enabled for the current user and how many recovery codes remain", "Auth", role="viewer")
def mfa_status(request: Request) -> dict[str, Any]:
    return _mfa(request, services(request).auth.mfa_status)  # type: ignore[no-any-return]


@route("POST", "/auth/mfa/setup", "Start TOTP enrolment: returns the secret and an otpauth:// URI (not active until confirmed)", "Auth", role="viewer")
def mfa_setup(request: Request) -> dict[str, Any]:
    return _mfa(request, services(request).auth.mfa_setup)  # type: ignore[no-any-return]


@route("POST", "/auth/mfa/enable", "Confirm enrolment with a code; returns single-use recovery codes (shown once)", "Auth", CodeBody, role="viewer")
def mfa_enable(request: Request, body: CodeBody) -> dict[str, Any]:
    return {"enabled": True, "recovery_codes": _mfa(request, services(request).auth.mfa_enable, body.code)}


@route("POST", "/auth/mfa/disable", "Disable MFA (needs the password and a current code or recovery code)", "Auth", MfaDisableBody, role="viewer")
def mfa_disable(request: Request, body: MfaDisableBody) -> dict[str, Any]:
    _mfa(request, services(request).auth.mfa_disable, body.password, body.code)
    return {"enabled": False}


@route("POST", "/users/{id:int}/mfa/reset", "Remove a user's MFA (lost device) and sign them out (admin)", "Users", role="admin")
def reset_user_mfa(request: Request) -> dict[str, Any]:
    try:
        services(request).auth.mfa_reset(int(request.path_params["id"]))
    except AuthError as e:
        raise ApiError(e.status, e.code, e.message) from None
    return {"reset": True}


class LogoutAllBody(BaseModel):
    keep_current: bool = True


@route("POST", "/auth/logout-all", "Sign out everywhere: revoke every session of this account (optionally keeping this one)", "Auth", LogoutAllBody, role="viewer")
def logout_all(request: Request, body: LogoutAllBody) -> Any:
    svc = services(request)
    n = svc.auth.logout_all(request.state.user, request.state.token if body.keep_current else None)
    r = JSONResponse({"revoked": n, "kept_current": body.keep_current})
    if not body.keep_current:
        r.delete_cookie(SESSION_COOKIE, path="/")
    return r


@route("GET", "/auth/sessions", "Active sessions of this account: address, creation, last use, and which one is current", "Auth", role="viewer")
def list_sessions(request: Request) -> dict[str, Any]:
    items = services(request).auth.list_sessions(request.state.user, request.state.token)
    return {"items": items, "total": len(items)}


@route("DELETE", "/auth/sessions/{session_id}", "Revoke one of this account's sessions by its short id", "Auth", role="viewer")
def revoke_session(request: Request) -> dict[str, Any]:
    try:
        n = services(request).auth.revoke_session(request.state.user, request.path_params["session_id"])
    except AuthError as e:
        raise ApiError(e.status, e.code, e.message) from None
    return {"revoked": n}


@route("POST", "/users/{id:int}/sign-out", "End every session of another user (admin)", "Users", role="admin")
def admin_sign_out(request: Request) -> dict[str, Any]:
    try:
        n = services(request).auth.sign_out_user(int(request.path_params["id"]), request.state.user.username)
    except AuthError as e:
        raise ApiError(e.status, e.code, e.message) from None
    return {"revoked": n}


@route("POST", "/users/{id:int}/unlock", "Clear a lockout caused by repeated failed sign-ins (admin)", "Users", role="admin")
def unlock_user(request: Request) -> dict[str, Any]:
    try:
        return services(request).auth.unlock(int(request.path_params["id"]), request.state.user.username)
    except AuthError as e:
        raise ApiError(e.status, e.code, e.message) from None
