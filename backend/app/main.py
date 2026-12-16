"""NetShield application factory (Starlette ASGI app)."""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .api.v1 import common
from .api.v1.endpoints import auth_users, export, external_alerts, incidents_reports, notifications, iocs, projects_captures, system, traffic_detection  # noqa: F401  (register routes)
from .core.config import Settings, get_settings
from .services.container import Services

log = logging.getLogger("netshield")
FRONTEND_DIR = Path(os.environ.get("NETSHIELD_FRONTEND_DIR", Path(__file__).resolve().parents[2] / "frontend"))

CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, hsts: bool = False):
        self.hsts = hsts
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def wrapped(message: Message) -> None:
            if message["type"] == "http.response.start":
                h = dict((k.lower(), v) for k, v in message.get("headers", []))
                for k, v in ((b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"DENY"), (b"referrer-policy", b"no-referrer"), (b"cache-control", b"no-store")):
                    h.setdefault(k, v)
                if b"content-security-policy" not in h:
                    h[b"content-security-policy"] = CSP.encode()
                if self.hsts:
                    h.setdefault(b"strict-transport-security", b"max-age=31536000")
                message["headers"] = list(h.items())
            await send(message)

        await self.app(scope, receive, wrapped)


class BodyLimitMiddleware:
    """Rejects request bodies larger than the limit while streaming (works without Content-Length)."""

    def __init__(self, app: ASGIApp, upload_limit: int, default_limit: int = 1_000_000):
        self.app, self.upload_limit, self.default_limit = app, upload_limit, default_limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS"):
            await self.app(scope, receive, send)
            return
        is_upload = scope["path"].endswith(("/captures/upload", "/external-alerts", "/iocs/feeds"))
        limit = self.upload_limit + 1_000_000 if is_upload else self.default_limit
        for k, v in scope.get("headers", []):
            if k == b"content-length":
                try:
                    if int(v) > limit:
                        await JSONResponse(common.error_body("payload_too_large", f"request body exceeds {limit // 1024} KiB limit"), status_code=413)(scope, receive, send)
                        return
                except ValueError:
                    await JSONResponse(common.error_body("bad_request", "invalid Content-Length"), status_code=400)(scope, receive, send)
                    return
        seen = 0

        async def limited() -> Message:
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > limit:
                    raise common.ApiError(413, "payload_too_large", f"request body exceeds {limit // 1024} KiB limit")
            return msg

        await self.app(scope, limited, send)


async def api_error_handler(request: Request, exc: Exception) -> Response:
    assert isinstance(exc, common.ApiError)
    return JSONResponse(common.error_body(exc.code, exc.message, exc.details), status_code=exc.status)


async def http_exception_handler(request: Request, exc: Exception) -> Response:
    from starlette.exceptions import HTTPException

    assert isinstance(exc, HTTPException)
    code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
    return JSONResponse(common.error_body(code, str(exc.detail)), status_code=exc.status_code)


async def unhandled_handler(request: Request, exc: Exception) -> Response:
    log.exception("unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(common.error_body("internal_error", "an internal error occurred; see server logs"), status_code=500)


def create_app(settings: Settings | None = None) -> Starlette:
    settings = settings or get_settings()
    if not settings.auth_enabled and settings.host not in ("127.0.0.1", "::1", "localhost") and not settings.allow_insecure_bind:
        raise RuntimeError(f"refusing to start: authentication is off (NETSHIELD_AUTH=off) but the server would listen on {settings.host!r}. Bind to 127.0.0.1, turn authentication on, or set NETSHIELD_ALLOW_INSECURE_BIND=on if you accept the risk.")
    problem = settings.tls_problem()
    if problem:
        raise RuntimeError(f"refusing to start: {problem}")
    svc = Services(settings)

    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        yield
        svc.shutdown()  # graceful: stops live captures (flushes PCAPs), cancels jobs

    routes: list[Any] = common.build_routes()
    routes += [Route("/api/v1/openapi.json", system.openapi_json), Route("/api/v1/docs", system.docs_page)]
    if FRONTEND_DIR.is_dir():
        routes.append(Mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend"))
    app = Starlette(
        routes=routes, lifespan=lifespan,
        middleware=[
            Middleware(SecurityHeadersMiddleware, hsts=settings.tls_enabled),
            Middleware(CORSMiddleware, allow_origins=list(settings.cors_origins), allow_methods=["GET", "POST", "PATCH", "DELETE"], allow_headers=["Content-Type", "Authorization", "X-NetShield-CSRF"], allow_credentials=False),
            Middleware(BodyLimitMiddleware, upload_limit=settings.max_upload_bytes),
        ],
        exception_handlers={common.ApiError: api_error_handler, 404: http_exception_handler, 405: http_exception_handler, Exception: unhandled_handler},
    )
    app.state.svc = svc
    return app


def app_factory() -> Starlette:  # uvicorn --factory app.main:app_factory
    logging.basicConfig(level=os.environ.get("NETSHIELD_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    return create_app()


if __name__ == "__main__":
    import uvicorn

    s = get_settings()
    uvicorn.run("app.main:app_factory", factory=True, host=s.host, port=s.port, log_level="info", proxy_headers=False,
                ssl_certfile=s.tls_cert or None, ssl_keyfile=s.tls_key or None)  # X-Forwarded-For is read only through NETSHIELD_TRUST_PROXY (see _client in auth_users.py)
