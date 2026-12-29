"""SAML 2.0 sign-in: the identity provider's configuration, our metadata, the AuthnRequest and the consumer service."""
from __future__ import annotations

import html
from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from ....services import saml as samlsvc
from ..common import ApiError, SESSION_COOKIE, route, services


class ProviderIn(BaseModel):
    idp_entity_id: str = Field(max_length=300)
    sso_url: str = Field(max_length=500)
    sp_entity_id: str = Field(max_length=300)
    acs_url: str = Field(max_length=500)
    certificate: str = ""
    name: str = "SAML"
    attribute: str = "memberOf"
    role_map: dict[str, str] = Field(default_factory=dict)
    default_role: str = "viewer"
    enabled: bool = True


def _err(exc: samlsvc.SamlError) -> ApiError:
    return ApiError(exc.status, exc.code, exc.message)


@route("GET", "/saml/provider", "Whether SAML single sign-on is configured, for a sign-in page (no configuration detail)", "Auth", public=True)
def get_provider(request: Request) -> dict[str, Any]:
    return samlsvc.public_provider(services(request).db)


@route("GET", "/saml/config", "The SAML identity provider's configuration, as an administrator sees it", "Auth", role="admin")
def get_config(request: Request) -> dict[str, Any]:
    return samlsvc.admin_view(services(request).db)


@route("PUT", "/saml/config", "Configure the SAML identity provider, its attribute and the role map", "Auth", ProviderIn, 200, role="admin")
def put_config(request: Request, body: ProviderIn) -> dict[str, Any]:
    svc = services(request)
    try:
        return samlsvc.configure(svc.db, body.model_dump(), request.state.user.username)
    except samlsvc.SamlError as exc:
        raise _err(exc) from None


@route("DELETE", "/saml/config", "Remove the SAML identity provider and every pending sign-in attempt", "Auth", status=200, role="admin")
def delete_config(request: Request) -> dict[str, Any]:
    samlsvc.disable(services(request).db, request.state.user.username)
    return {"enabled": False}


@route("GET", "/saml/metadata", "The service provider metadata to hand to the identity provider", "Auth", public=True)
def get_metadata(request: Request) -> Any:
    try:
        xml = samlsvc.metadata(services(request).db)
    except samlsvc.SamlError as exc:
        raise _err(exc) from None
    return Response(xml, media_type="application/samlmetadata+xml")


@route("GET", "/saml/login", "Start a SAML sign-in: redirects to the identity provider and sets the browser binding cookie", "Auth", public=True)
def login(request: Request) -> Any:
    svc = services(request)
    try:
        out = samlsvc.start(svc.db)
    except samlsvc.SamlError as exc:
        raise _err(exc) from None
    cookie_value = out.pop("cookie_value")
    response = RedirectResponse(out["authorize_url"], status_code=302)
    response.set_cookie(out["cookie_name"], cookie_value, max_age=out["expires_in"], httponly=True,
                        samesite="lax", secure=svc.settings.secure_cookies, path="/api/v1/saml")
    return response


@route("POST", "/saml/acs", "Consume an assertion posted by the identity provider: verify it, spend its request id, start a session", "Auth", public=True)
async def acs(request: Request) -> Any:
    """The IdP posts a form here, so the body is read as a form rather than JSON, and a person may land on the result."""
    svc = services(request)
    form = await request.form()
    try:
        out = samlsvc.consume(svc.db, svc.settings, saml_response=str(form.get("SAMLResponse") or ""),
                              cookie_value=request.cookies.get(samlsvc.REQUEST_COOKIE),
                              client=request.client.host if request.client else "")
    except samlsvc.SamlError as exc:
        if "text/html" in (request.headers.get("accept") or ""):
            return HTMLResponse(_refusal_page(exc), status_code=exc.status)
        return JSONResponse({"error": {"code": exc.code, "message": exc.message}}, status_code=exc.status)
    response = RedirectResponse("/", status_code=303)
    response.set_cookie(SESSION_COOKIE, out["token"], max_age=out["expires_in"], httponly=True, samesite="strict",
                        secure=svc.settings.secure_cookies, path="/")
    response.delete_cookie(samlsvc.REQUEST_COOKIE, path="/api/v1/saml")
    return response


def _refusal_page(exc: samlsvc.SamlError) -> str:
    """A plain refusal page: no script, nothing about the account, and a reference an administrator can search for."""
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
