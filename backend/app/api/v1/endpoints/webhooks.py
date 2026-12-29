"""Webhook endpoints: administration, plus the public inbound receiver that other tools call."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import JSONResponse

from ....services import webhooks as hook_svc
from ..common import ApiError, path_id, route, services


class EndpointIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)


@route("GET", "/webhooks", "List inbound webhook endpoints with their delivery counts (admin)", "Integrations", status=200, role="admin")
def list_endpoints(request: Request) -> dict[str, Any]:
    return {"items": hook_svc.list_endpoints(services(request).db)}


@route("POST", "/webhooks", "Create an inbound webhook endpoint; the signing secret is returned once (admin)", "Integrations", EndpointIn, 201, role="admin")
def create_endpoint(request: Request, body: EndpointIn) -> dict[str, Any]:
    svc = services(request)
    try:
        return hook_svc.create_endpoint(svc.db, svc.settings, body.name, request.state.user.username)
    except hook_svc.WebhookError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from None


@route("DELETE", "/webhooks/{id:int}", "Delete a webhook endpoint and its delivery record (admin)", "Integrations", status=200, role="admin")
def delete_endpoint(request: Request) -> dict[str, Any]:
    svc = services(request)
    try:
        return hook_svc.delete_endpoint(svc.db, path_id(request, "id"), request.state.user.username)
    except hook_svc.WebhookError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from None


@route("POST", "/webhooks/{id:int}/receive", "Receive one signed webhook delivery (HMAC over timestamp and body, replay-protected)", "Integrations", public=True, status=202)
async def receive(request: Request) -> JSONResponse:
    """Public by design: the caller authenticates with an HMAC, not a session. The body is read as raw bytes and
    verified before it is parsed."""
    svc = services(request)
    body = await request.body()
    headers = dict(request.headers)
    try:
        out = hook_svc.receive(svc.db, svc.settings, path_id(request, "id"), headers, body)
    except hook_svc.WebhookError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from None
    return JSONResponse(out, status_code=202)
