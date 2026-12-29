"""Single sign-on: OpenID Connect provider configuration, the authorization-code flow, and the callback."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse

from ....services import oidc as oidcsvc
from ..common import ApiError, SESSION_COOKIE, route, services


class ProviderIn(BaseModel):
    issuer: str = Field(max_length=300)
    client_id: str = Field(max_length=200)
    authorization_endpoint: str = Field(max_length=500)
    token_endpoint: str = Field(max_length=500)
    jwks_uri: str = Field(max_length=500)
    client_secret: str = ""
    name: str = "SSO"
    scopes: str = "openid email profile"
    role_claim: str = ""
    role_map: dict[str, str] = Field(default_factory=dict)
    default_role: str = "viewer"
    link_existing_accounts: bool = False
    jwks: dict[str, Any] | None = None
    enabled: bool = True


class StartIn(BaseModel):
    redirect_uri: str = Field(max_length=500)


def _err(exc: oidcsvc.OidcError) -> ApiError:
    return ApiError(exc.status, exc.code, exc.message)


@route("GET", "/auth/oidc/provider", "Whether single sign-on is configured, and what a sign-in page needs to start it (no secret)", "Auth", public=True)
def get_provider(request: Request) -> dict[str, Any]:
    return oidcsvc.public_provider(services(request).db)


@route("PUT", "/auth/oidc/provider", "Configure the OpenID Connect provider (fetches and stores its JWKS)", "Auth", ProviderIn, 200, role="admin")
def put_provider(request: Request, body: ProviderIn) -> dict[str, Any]:
    svc = services(request)
    try:
        return oidcsvc.configure(svc.db, svc.settings, body.model_dump(), request.state.user.username)
    except oidcsvc.OidcError as exc:
        raise _err(exc) from None


@route("DELETE", "/auth/oidc/provider", "Remove the OpenID Connect provider and any pending sign-in attempts", "Auth", status=200, role="admin")
def delete_provider(request: Request) -> dict[str, Any]:
    svc = services(request)
    oidcsvc.disable(svc.db, request.state.user.username)
    return {"enabled": False}


@route("POST", "/auth/oidc/start", "Start a single sign-on attempt: returns the provider URL and sets the browser binding cookie", "Auth", StartIn, 200, public=True)
def start(request: Request, body: StartIn) -> Any:
    svc = services(request)
    try:
        out = oidcsvc.start(svc.db, body.redirect_uri)
    except oidcsvc.OidcError as exc:
        raise _err(exc) from None
    cookie_value = out.pop("cookie_value")
    response = JSONResponse(out)
    response.set_cookie(out["cookie_name"], cookie_value, max_age=oidcsvc.FLOW_TTL_SECONDS, httponly=True,
                        samesite="lax", secure=svc.settings.secure_cookies, path="/api/v1/auth/oidc")
    return response


@route("GET", "/auth/oidc/callback", "Finish a single sign-on attempt: exchanges the code, verifies the ID token, starts a session", "Auth", public=True)
def callback(request: Request) -> Any:
    svc = services(request)
    params = request.query_params
    cookie_name = oidcsvc.STATE_COOKIE
    try:
        out = oidcsvc.callback(svc.db, svc.settings, code=params.get("code", ""), state=params.get("state", ""),
                               cookie_value=request.cookies.get(cookie_name),
                               client=request.client.host if request.client else "")
    except oidcsvc.OidcError as exc:
        if "text/html" in (request.headers.get("accept") or ""):
            # a person reaches this URL in a browser: tell them what happened and what to do, in a page that needs no
            # script (the app's CSP allows none) and leaks nothing about the account or the provider
            return HTMLResponse(_refusal_page(exc), status_code=exc.status)
        return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=exc.status)
    response = JSONResponse({"username": out["username"], "role": out["role"], "token": out["token"],
                             "expires_in": out["expires_in"], "mapped_by": out["mapped_by"]})
    response.set_cookie(SESSION_COOKIE, out["token"], max_age=out["expires_in"], httponly=True, samesite="strict",
                        secure=svc.settings.secure_cookies, path="/")
    response.delete_cookie(cookie_name, path="/api/v1/auth/oidc")
    return response


def _refusal_page(exc: oidcsvc.OidcError) -> str:
    """A plain refusal page: no script, no inline style beyond the app's own look, nothing about the account."""
    import html

    message = html.escape(exc.message)
    code = html.escape(exc.code)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign-in refused - NetShield</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="font-family: system-ui, sans-serif; max-width: 34rem; margin: 4rem auto; padding: 0 1rem; line-height: 1.5">
<h1 style="font-size: 1.25rem">Sign-in refused</h1>
<p>{message}</p>
<p>If you expected this to work, contact your NetShield administrator and quote this reference:
<code>{code}</code>.</p>
<p><a href="/">Back to NetShield</a></p>
</body></html>"""
