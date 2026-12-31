"""Pagination everywhere: a list route either pages, or is one of the few that returns a single row or an aggregate.

The gate is over the route registry rather than a hand-kept list of endpoints, so a new list route cannot be added without
appearing in it. What it reads is the endpoint's own SQL: a handler that runs a SELECT must page it (LIMIT, or the shared
Query.page_sql helper) or be named below with the reason it does not.

It does not see a query a handler delegates to a service. That is a real limit of the gate, not a thing it checks: it
covers SQL written in the endpoint layer, which is where the lists are.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

from conftest import ADMIN_PASSWORD

pytestmark = pytest.mark.auth
ROOT = Path(__file__).resolve().parents[2]

# Handlers that run a SELECT without paging, and why each is not a list that can grow without bound.
SINGLE_ROW_OR_AGGREGATE = {
    "audit_actions": "distinct action names for a filter menu: one row per action, and actions come from code",
    "merged": "the merges of one incident, selected by its id: bounded by that incident",
    "get_incident": "one incident by id",
    "get_report": "one report by id",
    "download_report": "one report by id, rendered to a file",
    "get_capture": "one capture by id",
    "analysis_get": "one analysis job by id",
    "get_flow": "one flow by id",
    "capture_stats": "aggregates over one capture",
    "metrics": "counters and sums, one value per metric",
    "list_taxii": "the TAXII collections in the local configuration, one per configured collection",
    # these four read one row to find out which project the object belongs to before answering; the lookup is by
    # primary key, so it is bounded by the id it was given (the object itself is then built by its service)
    "get_case": "one incident's project, by id",
    "export_case": "one incident's project, by id",
    "evidence_pack": "one finding's project, by id",
    "incident_escalation": "one incident's project, by id",
}


def _get_handlers() -> dict[str, str]:
    """Every GET handler in the endpoint layer, with its source, keyed by function name."""
    out: dict[str, str] = {}
    for path in sorted((ROOT / "backend" / "app" / "api" / "v1" / "endpoints").glob("*.py")):
        src = path.read_text()
        for node in ast.parse(src).body:
            if not isinstance(node, ast.FunctionDef):
                continue
            routes = [d for d in node.decorator_list
                      if isinstance(d, ast.Call) and getattr(d.func, "id", "") == "route"]
            if not routes:
                continue
            method = getattr(routes[0].args[0] if routes[0].args else None, "value", None)
            if method == "GET":
                out[node.name] = ast.get_source_segment(src, node) or ""
    return out


def test_no_list_route_returns_an_unbounded_query():
    handlers = _get_handlers()
    assert len(handlers) > 80, "the audit must see the route layer, not an empty directory"
    unbounded = []
    for name, body in handlers.items():
        upper = body.upper()
        if "SELECT" not in upper:
            continue
        if "LIMIT" in upper or "PAGE_SQL(" in upper:
            continue
        if name in SINGLE_ROW_OR_AGGREGATE:
            continue
        unbounded.append(name)
    assert unbounded == [], (
        "these GET handlers read rows without a LIMIT and are not declared single-row or aggregate: " + ", ".join(unbounded))


def test_the_allowlist_does_not_rot():
    """An entry for a handler that no longer exists, or now pages, is a stale reason: it hides the next real one."""
    handlers = _get_handlers()
    stale = []
    for name in SINGLE_ROW_OR_AGGREGATE:
        body = handlers.get(name)
        if body is None:
            stale.append(f"{name} (no such handler)")
        elif "LIMIT" in body.upper() or "PAGE_SQL(" in body.upper():
            stale.append(f"{name} (pages now)")
    assert stale == [], "remove these from SINGLE_ROW_OR_AGGREGATE: " + ", ".join(stale)


def _qint_limits() -> dict[str, tuple[int, int]]:
    """The page_size bounds every route declares, read from the shared helper rather than trusted."""
    common = (ROOT / "backend" / "app" / "api" / "v1" / "common.py").read_text()
    m = re.search(r'self\.size = qint\(request, "page_size", (\d+), (\d+), (\d+)\)', common)
    assert m, "the shared Query helper must declare a default, a minimum and a maximum page size"
    return {"page_size": (int(m.group(1)), int(m.group(2)), int(m.group(3)))}


def test_the_shared_page_size_is_bounded_and_refuses_rather_than_clamps():
    default, low, high = _qint_limits()["page_size"]
    assert 1 <= low <= default <= high, (low, default, high)
    assert high <= 500, f"a page of {high} is not a page: it is a list with a fig leaf"


LIST_ROUTES = ["/iocs/feeds", "/detection-rules", "/incidents", "/findings", "/flows", "/devices", "/projects",
               "/captures", "/audit-logs", "/iocs", "/reports"]


def test_a_page_size_above_the_cap_is_refused_rather_than_silently_capped(server):
    """Silently clamping is the failure this checks for: the caller asks for 100000 and believes they got it."""
    server.login("admin", ADMIN_PASSWORD)
    for path in LIST_ROUTES:
        st, body, _ = server.get(f"/api/v1{path}?page_size=100000")
        assert st == 422, f"{path} accepted page_size=100000 instead of refusing it: {st} {body}"
        assert body["error"]["code"] == "validation_error", (path, body)


def test_every_list_route_says_what_the_page_is_out_of(server):
    server.login("admin", ADMIN_PASSWORD)
    # seed more rows than one page of the smallest list, so "a page is a page" is not proved against an empty table
    with server.app.state.svc.db.transaction() as c:
        c.executemany("INSERT INTO ioc_feeds(name, format, ttl_days, imported_at) VALUES (?,?,?,?)",
                      [(f"feed-{i}", "csv", 30, 1_700_000_000 + i) for i in range(12)])
    full_page = 0
    for path in LIST_ROUTES:
        st, body, _ = server.get(f"/api/v1{path}?page_size=5")
        assert st == 200, (path, st, body)
        assert "items" in body and "total" in body, (path, body)
        assert len(body["items"]) <= 5, (path, len(body["items"]))
        if len(body["items"]) == 5:
            full_page += 1
        for key in ("page", "page_size"):
            assert key in body, f"{path} does not say which page this is: {sorted(body)}"
    assert full_page >= 1, "no list returned a full page, so this proves nothing about paging"
    # the seeded feeds come back five at a time, and the total says how many there are
    st, body, _ = server.get("/api/v1/iocs/feeds?page_size=5")
    assert st == 200 and len(body["items"]) == 5 and body["total"] == 12, body
    st, second, _ = server.get("/api/v1/iocs/feeds?page_size=5&page=2")
    assert len(second["items"]) == 5 and second["items"][0]["name"] != body["items"][0]["name"]


def test_the_fingerprint_inventory_says_when_it_is_partial(server):
    """It aggregates in Python, so the row count is the memory cost: the cap is stated, not hidden."""
    server.login("admin", ADMIN_PASSWORD)
    st, body, _ = server.get("/api/v1/tls/fingerprints")
    assert st == 200 and "truncated" in body and body["rows_read_cap"] > 0, body
    assert body["truncated"] is False
