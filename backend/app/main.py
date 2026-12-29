"""NetShield application factory (Starlette ASGI app)."""
from __future__ import annotations

import hashlib
import logging
import time
import threading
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
from .api.v1.endpoints import setup, api_tokens, auth_users, bulk, dryrun, escalation, finding_marks, oidc, profiles, sla, suppressions, webhooks, export, interop, external_alerts, incidents_reports, notifications, iocs, cases, projects_captures, soc, studio, system, traffic_detection, integrations, regression, evidence, evaluation, membership, security, project_io, observability, audit, search, investigations, incident_merge, netflow, hunts, sensor_health, timeline, directory, saml, syslog  # noqa: F401  (register routes)
from .core.config import Settings, get_settings
from .core.ratelimit import SqliteRateLimiter
from .core.observability import METRICS, REQUEST_ID, install_logging, new_request_id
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


class RateLimitMiddleware:
    """A per-caller request budget for every API route.

    Two buckets per caller: reads (GET/HEAD) and writes (everything else), counted in a sliding minute. The caller is
    identified by the bearer token when there is one, otherwise by the client address, so one busy integration cannot
    exhaust the budget of the humans using the UI. Authentication has its own, stricter limiter inside the auth
    service (per account and per address), which is where a password-guessing attempt is stopped.

    Limits come from NETSHIELD_RATE_LIMIT_READ / NETSHIELD_RATE_LIMIT_WRITE (requests per minute; 0 disables a
    bucket). Exceeding a bucket answers 429 with Retry-After and the standard error body.
    """

    def __init__(self, app: ASGIApp, read_limit: int = 600, write_limit: int = 120, window: float = 60.0,
                 store: Any = None):
        self.app, self.read_limit, self.write_limit, self.window = app, read_limit, write_limit, window
        self._hits: dict[tuple[str, str], list[float]] = {}
        self._lock = threading.Lock()
        # a shared store when one is given, so every process enforces one budget instead of one per process
        self.store = store

    def _caller(self, scope: Scope) -> str:
        for k, v in scope.get("headers", []):
            if k == b"authorization":
                return "tok:" + hashlib.sha256(v).hexdigest()[:16]
        client = scope.get("client")
        return "ip:" + (client[0] if client else "unknown")

    def _allowed(self, key: tuple[str, str]) -> tuple[bool, int]:
        limit = self.read_limit if key[1] == "read" else self.write_limit
        if limit <= 0:
            return True, 0
        now = time.time()
        if self.store is not None:
            return self.store.allow(f"{key[0]}|{key[1]}", limit, now)
        with self._lock:
            hits = [t for t in self._hits.get(key, []) if now - t < self.window]
            if len(hits) >= limit:
                self._hits[key] = hits
                return False, max(1, int(self.window - (now - hits[0])) + 1)
            hits.append(now)
            self._hits[key] = hits
            if len(self._hits) > 10_000:
                for k in [k for k, v in self._hits.items() if not v or now - v[-1] > self.window]:
                    self._hits.pop(k, None)
        return True, 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope.get("path", "").startswith("/api/"):
            await self.app(scope, receive, send)
            return
        bucket = "read" if scope["method"] in ("GET", "HEAD", "OPTIONS") else "write"
        ok, retry = self._allowed((self._caller(scope), bucket))
        if not ok:
            limit = self.read_limit if bucket == "read" else self.write_limit
            body = common.error_body("rate_limited", f"too many requests: the {bucket} budget is {limit} per {int(self.window)} s; retry in {retry} s")
            await JSONResponse(body, status_code=429, headers={"Retry-After": str(retry)})(scope, receive, send)
            return
        await self.app(scope, receive, send)


class RequestContextMiddleware:
    """Gives every API request an id, times it, records metrics and writes one structured log line."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        supplied = None
        for k, v in scope.get("headers", []):
            if k == b"x-request-id":
                supplied = v.decode("latin-1")
                break
        rid = new_request_id(supplied)
        token = REQUEST_ID.set(rid)
        started = time.perf_counter()
        status_holder = {"status": 500}

        async def wrapped(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", rid.encode()))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, wrapped)
        finally:
            took = (time.perf_counter() - started) * 1000.0
            path = scope.get("path", "")
            route = _route_label(path)
            status = status_holder["status"]
            METRICS.inc("netshield_http_requests_total", {"method": scope.get("method", "?"), "route": route, "status": str(status)})
            METRICS.observe("netshield_http_request_duration_seconds", took / 1000.0, {"route": route})
            log.info("request", extra={"method": scope.get("method"), "path": path, "route": route, "status": status, "duration_ms": round(took, 1)})
            REQUEST_ID.reset(token)


def _route_label(path: str) -> str:
    """Collapse ids so metrics do not explode: /api/v1/findings/123 -> /api/v1/findings/{id}."""
    parts = [p for p in path.split("/") if p]
    return "/" + "/".join("{id}" if p.isdigit() else p for p in parts[:5])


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
    problems = settings.problems()
    if problems:
        # every problem at once, so an operator fixes the configuration in one pass instead of one restart per typo
        raise RuntimeError("refusing to start:\n  - " + "\n  - ".join(problems))
    for warning in settings.warnings():
        log.warning("configuration: %s", warning)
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
            Middleware(RequestContextMiddleware),
            Middleware(SecurityHeadersMiddleware, hsts=settings.tls_enabled),
            Middleware(CORSMiddleware, allow_origins=list(settings.cors_origins), allow_methods=["GET", "POST", "PATCH", "DELETE"], allow_headers=["Content-Type", "Authorization", "X-NetShield-CSRF"], allow_credentials=False),
            Middleware(BodyLimitMiddleware, upload_limit=settings.max_upload_bytes),
            Middleware(RateLimitMiddleware, read_limit=settings.rate_limit_read, write_limit=settings.rate_limit_write,
                       store=SqliteRateLimiter(settings.db_path)),
        ],
        exception_handlers={common.ApiError: api_error_handler, 404: http_exception_handler, 405: http_exception_handler, Exception: unhandled_handler},
    )
    app.state.svc = svc
    return app


def app_factory() -> Starlette:  # uvicorn --factory app.main:app_factory
    install_logging(os.environ.get("NETSHIELD_LOG_FORMAT", "json"), os.environ.get("NETSHIELD_LOG_LEVEL", "INFO"))
    return create_app()


if __name__ == "__main__":
    import uvicorn

    s = get_settings()
    uvicorn.run("app.main:app_factory", factory=True, host=s.host, port=s.port, log_level="info", proxy_headers=False,
                ssl_certfile=s.tls_cert or None, ssl_keyfile=s.tls_key or None)  # X-Forwarded-For is read only through NETSHIELD_TRUST_PROXY (see _client in auth_users.py)
