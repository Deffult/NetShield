"""Shared API plumbing: error schema, validation, pagination, route registry (feeds OpenAPI)."""
from __future__ import annotations

import inspect
import json
import logging
from dataclasses import dataclass
from typing import Any, Callable

from pydantic import BaseModel, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from ...core.observability import current_request_id

log = logging.getLogger("netshield.api")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, details: Any = None):
        super().__init__(message)
        self.status, self.code, self.message, self.details = status, code, message, details


def error_body(code: str, message: str, details: Any = None) -> dict[str, Any]:
    """The error shape every failure returns.

    The request id goes in the body as well as the response header: the header is gone once the page shows an error, and
    the body is what the browser still has. Read from the contextvar here so every path - an ApiError, a 404, a rate
    limit, the unhandled-500 handler - gets it without threading a parameter through every call site. Outside a request
    there is no id, and the field is omitted rather than invented.
    """
    body: dict[str, Any] = {"error": {"code": code, "message": message, "details": details}}
    rid = current_request_id()
    if rid:
        body["error"]["request_id"] = rid
    return body


def not_found(what: str) -> ApiError:
    return ApiError(404, "not_found", f"{what} not found")


@dataclass
class RouteDef:
    method: str
    path: str
    summary: str
    tag: str
    body: type[BaseModel] | None
    handler: Callable[..., Any]
    status: int = 200
    role: str | None = None  # minimum role; default: viewer for GET, analyst for everything else
    public: bool = False  # no sign-in needed (health checks, login)


REGISTRY: list[RouteDef] = []


def route(method: str, path: str, summary: str, tag: str, body: type[BaseModel] | None = None, status: int = 200, *, role: str | None = None, public: bool = False) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        REGISTRY.append(RouteDef(method, path, summary, tag, body, fn, status, role, public))
        return fn

    return deco


def services(request: Request) -> Any:
    return request.app.state.svc


SESSION_COOKIE = "ns_session"
CSRF_HEADER = "x-netshield-csrf"
PASSWORD_CHANGE_ALLOWED = {"/api/v1/auth/me", "/api/v1/auth/logout", "/api/v1/auth/change-password"}


def request_token(request: Request) -> tuple[str | None, bool]:
    """Bearer token (API clients) or session cookie (browser). Returns (token, via_cookie)."""
    h = request.headers.get("authorization", "")
    if h.lower().startswith("bearer "):
        return h[7:].strip() or None, False
    c = request.cookies.get(SESSION_COOKIE)
    return (c, True) if c else (None, False)


def authorize(request: Request, rd: RouteDef) -> None:
    """Authenticate and authorise the request; sets request.state.user and the audit identity."""
    from ...core.security import CURRENT_ACTOR, ROLE_RANK
    from ...services.auth import AuthError, User

    svc = services(request)
    if not svc.settings.auth_enabled:
        request.state.user = User(0, "local", "admin")  # single-user local mode (loopback only, enforced at startup)
        request.state.token = None
        return
    if rd.public:
        request.state.user, request.state.token = None, None
        return
    token, via_cookie = request_token(request)
    if token and not via_cookie:
        from ...services import tokens as token_svc

        tok = token_svc.resolve(svc.db, token)
        if tok is not None:
            owner = svc.db.one("SELECT id, username, role, must_change, enabled FROM users WHERE id=?", (tok["user_id"],))
            if owner is None or not owner["enabled"]:
                raise ApiError(401, "invalid_token", "this API token's owner no longer exists or is disabled")
            role = token_svc.effective_role(owner["role"], tok["scopes"])
            if role == "none":
                raise ApiError(403, "forbidden", "this API token has no usable scope")
            # a project-bound token may only touch its own project
            if tok["project_id"] is not None:
                candidates = []
                if request.url.path.startswith("/api/v1/projects/"):
                    first = request.url.path.split("/api/v1/projects/", 1)[1].split("/")[0]
                    if first.isdigit():
                        candidates.append(int(first))
                q = request.query_params.get("project_id")
                if q and q.isdigit():
                    candidates.append(int(q))
                if any(c != tok["project_id"] for c in candidates):
                    raise ApiError(403, "forbidden", f"this API token is limited to project {tok['project_id']}")
            need = rd.role or ("viewer" if rd.method == "GET" else "analyst")
            if ROLE_RANK[role] < ROLE_RANK[need]:
                raise ApiError(403, "forbidden", f"this API token is limited to the {role} role, but this action requires {need}")
            request.state.user = User(owner["id"], owner["username"], role, False)
            request.state.token = token
            request.state.api_token_id = tok["id"]
            CURRENT_ACTOR.set(f"{owner['username']} (token {tok['id']})")
            return
    try:
        user = svc.auth.authenticate(token, via_cookie)
    except AuthError as e:
        raise ApiError(e.status, e.code, e.message) from None
    if via_cookie and request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get(CSRF_HEADER) != "1":
        raise ApiError(403, "csrf_check_failed", f"state-changing requests authenticated by cookie must send the {CSRF_HEADER}: 1 header")
    if user.must_change and request.url.path not in PASSWORD_CHANGE_ALLOWED:
        raise ApiError(403, "password_change_required", "you must change your password before using NetShield")
    need = rd.role or ("viewer" if rd.method == "GET" else "analyst")
    if ROLE_RANK[user.role] < ROLE_RANK[need]:
        raise ApiError(403, "forbidden", f"this action requires the {need} role (you are {user.role})")
    request.state.user, request.state.token = user, token
    CURRENT_ACTOR.set(user.username)


def enforce_named_scope(request: Request) -> None:
    """A request may only name a project, or a capture's project, that the caller is a member of.

    Every endpoint that takes ``project_id`` or ``capture_id`` used to filter by it without checking that the caller
    may see that project, so a signed-in viewer could read another project's devices, flows, findings and incidents by
    guessing an id. The check lives here, next to the role check, so a route cannot forget it; a route that then also
    needs the *unscoped* view restricted still has to add ``membership.scope_clause`` to its own query.
    """
    user = getattr(request.state, "user", None)
    if user is None:
        return
    from ...services import membership

    svc = services(request)
    project_id: int | None = None
    raw = (request.query_params.get("project_id") or "").strip()
    if raw:
        if not raw.isdigit():
            return  # not a project reference; the handler's own parser answers with a 422
        project_id = int(raw)
    else:
        raw = (request.query_params.get("capture_id") or "").strip()
        if not raw or not raw.isdigit():
            return
        row = svc.db.one("SELECT project_id FROM capture_sessions WHERE id=?", (int(raw),))
        if row is None:
            return  # nothing to leak: the handler answers 404, or an empty list
        project_id = int(row["project_id"])
    try:
        membership.require(svc.db, user, project_id, "viewer")
    except membership.MembershipError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from None


def require_object_project(request: Request, project_id: Any) -> None:
    """Refuse an object that belongs to a project the caller is not a member of.

    The id in the path is a claim, not a permission: without this, any signed-in user could read another project's
    incident, finding, flow or device by guessing its id. Answered as 404, not 403, so the reply does not confirm that
    the object exists in a project the caller cannot see.
    """
    if project_id is None:
        return
    from ...services import membership

    try:
        membership.require(services(request).db, request.state.user, int(project_id), "viewer")
    except membership.MembershipError as exc:
        raise ApiError(404, "not_found", "not found") from None


def make_endpoint(rd: RouteDef) -> Callable[[Request], Any]:
    if inspect.iscoroutinefunction(rd.handler):  # natively async handlers (multipart upload)
        async def guarded(request: Request) -> Response:
            authorize(request, rd)
            enforce_named_scope(request)
            return await rd.handler(request)  # type: ignore[no-any-return]

        return guarded

    async def endpoint(request: Request) -> Response:
        authorize(request, rd)
        enforce_named_scope(request)
        body = None
        if rd.body is not None:
            raw = await request.body()
            try:
                data = json.loads(raw or b"{}")
            except ValueError:
                raise ApiError(400, "invalid_json", "request body is not valid JSON") from None
            try:
                body = rd.body.model_validate(data)
            except ValidationError as exc:
                raise ApiError(422, "validation_error", "request validation failed", json.loads(exc.json(include_url=False, include_context=False))) from None
        result = await run_in_threadpool(rd.handler, request, body) if rd.body is not None else await run_in_threadpool(rd.handler, request)
        if isinstance(result, Response):
            return result
        return JSONResponse(result, status_code=rd.status)

    return endpoint


def build_routes() -> list[Route]:
    return [Route("/api/v1" + rd.path, make_endpoint(rd), methods=[rd.method]) for rd in REGISTRY]


# -- query helpers ---------------------------------------------------------
def qint(request: Request, name: str, default: int | None = None, lo: int = 0, hi: int = 10**9) -> int | None:
    v = request.query_params.get(name)
    if v is None or v == "":
        return default
    try:
        i = int(v)
    except ValueError:
        raise ApiError(422, "validation_error", f"query parameter '{name}' must be an integer") from None
    if not lo <= i <= hi:
        raise ApiError(422, "validation_error", f"query parameter '{name}' must be between {lo} and {hi}")
    return i


def qfloat(request: Request, name: str) -> float | None:
    v = request.query_params.get(name)
    if v is None or v == "":
        return None
    try:
        return float(v)
    except ValueError:
        raise ApiError(422, "validation_error", f"query parameter '{name}' must be a number") from None


def qstr(request: Request, name: str, allowed: set[str] | None = None, maxlen: int = 200) -> str | None:
    v = request.query_params.get(name)
    if v is None or v == "":
        return None
    if len(v) > maxlen:
        raise ApiError(422, "validation_error", f"query parameter '{name}' too long")
    if allowed is not None and v not in allowed:
        raise ApiError(422, "validation_error", f"query parameter '{name}' must be one of {sorted(allowed)}")
    return v


class Query:
    """Builds a parameterised WHERE/ORDER/LIMIT clause. Column names come only from code, never from input."""

    def __init__(self, request: Request, sortable: dict[str, str], default_sort: str, default_order: str = "desc"):
        self.request = request
        self.conds: list[str] = []
        self.params: list[Any] = []
        sort = qstr(request, "sort", set(sortable)) or default_sort
        order = qstr(request, "order", {"asc", "desc"}) or default_order
        self.order_sql = f"ORDER BY {sortable[sort]} {order.upper()}, id DESC"
        self.page = qint(request, "page", 1, 1, 10**6) or 1
        self.size = qint(request, "page_size", 50, 1, 200) or 50

    def eq(self, col: str, name: str, allowed: set[str] | None = None, cast: Callable[[str], Any] | None = None) -> None:
        v = qstr(self.request, name, allowed)
        if v is not None:
            try:
                self.conds.append(f"{col} = ?")
                self.params.append(cast(v) if cast else v)
            except ValueError:
                raise ApiError(422, "validation_error", f"query parameter '{name}' has an invalid value") from None

    def add(self, cond: str, *params: Any) -> None:
        self.conds.append(cond)
        self.params.extend(params)

    @property
    def where(self) -> str:
        return ("WHERE " + " AND ".join(self.conds)) if self.conds else ""

    def page_sql(self) -> tuple[str, list[Any]]:
        return f"{self.order_sql} LIMIT ? OFFSET ?", [self.size, (self.page - 1) * self.size]


def paged(items: list[Any], total: int, q: Query) -> dict[str, Any]:
    return {"items": items, "total": total, "page": q.page, "page_size": q.size, "pages": max(1, -(-total // q.size))}


def path_id(request: Request, name: str = "id") -> int:
    return int(request.path_params[name])
