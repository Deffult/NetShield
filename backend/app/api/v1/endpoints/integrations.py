"""Intel and ticketing integrations: TAXII 2.1 feed pulls, and pushing findings to Jira, Slack or a webhook."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....core.secrets import box as secret_box
from ....services import taxii, ticketing
from ..common import ApiError, not_found, qint, require_object_project, route, services

MASK = "********"


class TaxiiSourceBody(BaseModel):
    name: str = Field(min_length=1, max_length=60, pattern=r"^[\w .-]+$")
    api_root: str = Field(min_length=8, max_length=400, pattern=r"^https?://")
    collection_id: str = Field(min_length=1, max_length=200)
    username: str = Field(default="", max_length=120)
    secret: str = Field(default="", max_length=400)
    enabled: bool = True
    ttl_days: int = Field(default=30, ge=0, le=3650)


class TaxiiDiscover(BaseModel):
    api_root: str = Field(min_length=8, max_length=400, pattern=r"^https?://")
    username: str = Field(default="", max_length=120)
    secret: str = Field(default="", max_length=400)


class TicketTargetBody(BaseModel):
    name: str = Field(min_length=1, max_length=60, pattern=r"^[\w .@:/-]+$")
    kind: str = Field(pattern="^(jira|slack|webhook)$")
    url: str = Field(min_length=8, max_length=500, pattern=r"^https?://")
    project_key: str = Field(default="", max_length=40, pattern=r"^[A-Za-z][A-Za-z0-9_]*$")
    username: str = Field(default="", max_length=120)
    secret: str = Field(default="", max_length=400)
    enabled: bool = True


class TicketPush(BaseModel):
    target: str = Field(min_length=1, max_length=60)
    finding_id: int | None = Field(default=None, ge=1)
    incident_id: int | None = Field(default=None, ge=1)


def _source_row(r: Any) -> dict[str, Any]:
    return {"name": r["name"], "api_root": r["api_root"], "collection_id": r["collection_id"], "username": r["username"],
            "has_secret": bool(r["secret"]), "secret": MASK if r["secret"] else "", "enabled": bool(r["enabled"]),
            "ttl_days": r["ttl_days"], "last_poll": r["last_poll"], "last_status": r["last_status"], "last_error": r["last_error"]}


def _target_row(r: Any) -> dict[str, Any]:
    return {"name": r["name"], "kind": r["kind"], "url": r["url"], "project_key": r["project_key"], "username": r["username"],
            "has_secret": bool(r["secret"]), "secret": MASK if r["secret"] else "", "enabled": bool(r["enabled"])}


@route("GET", "/integrations/taxii", "Configured TAXII 2.1 intel sources and their last pull result", "Integrations")
def list_taxii(request: Request) -> dict[str, Any]:
    db = services(request).db
    taxii.ensure_schema(db)
    rows = db.query("SELECT * FROM taxii_sources ORDER BY name")
    return {"sources": [_source_row(r) for r in rows], "count": len(rows)}


@route("POST", "/integrations/taxii", "Add or replace a TAXII 2.1 intel source", "Integrations", body=TaxiiSourceBody, status=201, role="admin")
def add_taxii(request: Request, body: TaxiiSourceBody) -> dict[str, Any]:
    svc = services(request)
    db = svc.db
    taxii.ensure_schema(db)
    taxii.save_source(db, body.name, body.api_root, body.collection_id, body.username, body.secret, body.enabled, body.ttl_days,
                      box=secret_box(svc.settings))
    db.audit("user", "taxii.source.save", body.name, {"api_root": body.api_root, "collection": body.collection_id})
    return _source_row(db.one("SELECT * FROM taxii_sources WHERE name=?", (body.name,)))


@route("DELETE", "/integrations/taxii", "Remove a TAXII intel source (indicators it imported stay until they expire)", "Integrations", role="admin")
def delete_taxii(request: Request) -> dict[str, Any]:
    db = services(request).db
    taxii.ensure_schema(db)
    name = request.query_params.get("name", "")
    if db.one("SELECT 1 FROM taxii_sources WHERE name=?", (name,)) is None:
        raise not_found("taxii source")
    db.execute("DELETE FROM taxii_sources WHERE name=?", (name,))
    db.audit("user", "taxii.source.delete", name, {})
    return {"deleted": name}


@route("POST", "/integrations/taxii/discover", "Read a TAXII server's discovery document and collection list", "Integrations", body=TaxiiDiscover, role="admin")
def taxii_discover(request: Request, body: TaxiiDiscover) -> dict[str, Any]:
    try:
        return taxii.discover(body.api_root, taxii._auth({"username": body.username, "secret": body.secret}))
    except taxii.TaxiiError as exc:
        raise ApiError(502, "bad_gateway", str(exc)) from None


@route("POST", "/integrations/taxii/poll", "Pull one source into the indicator list now", "Integrations", role="admin")
def taxii_poll(request: Request) -> dict[str, Any]:
    svc = services(request)
    db = svc.db
    taxii.ensure_schema(db)
    name = request.query_params.get("name", "")
    r = db.one("SELECT * FROM taxii_sources WHERE name=?", (name,))
    if r is None:
        raise not_found("taxii source")
    try:
        result = taxii.poll(db, dict(r), box=secret_box(svc.settings))
    except taxii.TaxiiError as exc:
        taxii.record_failure(db, name, str(exc))
        raise ApiError(502, "bad_gateway", f"pull failed: {exc}") from None
    db.audit("user", "taxii.poll", name, {"added": result["added"], "objects": result["fetched"]["objects"]})
    return result


@route("GET", "/integrations/tickets", "Configured ticketing targets (Jira, Slack, webhook) and recent pushes", "Integrations")
def list_tickets(request: Request) -> dict[str, Any]:
    db = services(request).db
    ticketing.ensure_schema(db)
    rows = db.query("SELECT * FROM ticket_targets ORDER BY name")
    links = db.query("SELECT id, target, finding_id, incident_id, external_key, status, detail, created_by, created_at FROM ticket_links ORDER BY id DESC LIMIT ?",
                     (qint(request, "limit", 25, 1, 200) or 25,))
    return {"targets": [_target_row(r) for r in rows], "count": len(rows), "recent": [dict(r) for r in links]}


@route("POST", "/integrations/tickets", "Add or replace a ticketing target", "Integrations", body=TicketTargetBody, status=201, role="admin")
def add_ticket_target(request: Request, body: TicketTargetBody) -> dict[str, Any]:
    svc = services(request)
    db = svc.db
    ticketing.ensure_schema(db)
    if body.kind == "jira" and not body.project_key:
        raise ApiError(422, "validation_error", "Jira needs a project_key")
    sealed = secret_box(svc.settings).seal(body.secret) if body.secret else ""
    db.execute("""INSERT INTO ticket_targets(name,kind,url,project_key,username,secret,enabled,created_at) VALUES (?,?,?,?,?,?,?,?)
                  ON CONFLICT(name) DO UPDATE SET kind=excluded.kind, url=excluded.url, project_key=excluded.project_key,
                  username=excluded.username, secret=excluded.secret, enabled=excluded.enabled""",
               (body.name, body.kind, body.url, body.project_key, body.username, sealed, 1 if body.enabled else 0, __import__("time").time()))
    db.audit("user", "ticket.target.save", body.name, {"kind": body.kind, "url": body.url})
    return _target_row(db.one("SELECT * FROM ticket_targets WHERE name=?", (body.name,)))


@route("DELETE", "/integrations/tickets", "Remove a ticketing target", "Integrations", role="admin")
def delete_ticket_target(request: Request) -> dict[str, Any]:
    db = services(request).db
    ticketing.ensure_schema(db)
    name = request.query_params.get("name", "")
    if db.one("SELECT 1 FROM ticket_targets WHERE name=?", (name,)) is None:
        raise not_found("ticket target")
    db.execute("DELETE FROM ticket_targets WHERE name=?", (name,))
    db.audit("user", "ticket.target.delete", name, {})
    return {"deleted": name}


@route("POST", "/integrations/tickets/push", "Push a finding or incident to a ticketing target", "Integrations", body=TicketPush)
def ticket_push(request: Request, body: TicketPush) -> dict[str, Any]:
    svc = services(request)
    db = svc.db
    ticketing.ensure_schema(db)
    if body.finding_id is None and body.incident_id is None:
        raise ApiError(422, "validation_error", "give finding_id or incident_id")
    target = db.one("SELECT project_id FROM findings WHERE id=?", (body.finding_id,)) if body.finding_id is not None \
        else db.one("SELECT project_id FROM incidents WHERE id=?", (body.incident_id,))
    require_object_project(request, target["project_id"] if target else None)
    base = str(request.base_url).rstrip("/")
    try:
        out = ticketing.push(db, body.target, body.finding_id, body.incident_id, base_url=base, box=secret_box(svc.settings))
    except ticketing.TicketError as exc:
        raise ApiError(422, "unprocessable", str(exc)) from None
    db.audit("user", "ticket.push", body.target, {"finding_id": body.finding_id, "incident_id": body.incident_id, "status": out["status"]})
    return out
