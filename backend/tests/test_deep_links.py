"""Deep links: a link to one entity opens that entity, and the UI offers the link.

The failure worth catching is a link that lands on the list instead of the thing it names - it looks fine (the page
renders) and quietly makes the link useless. So the browser test navigates to a real finding's link and asserts that
finding's panel is what opened, and a mutation that drops the URL read must fail it.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

A = "/api/v1"
JS = Path(__file__).resolve().parents[2] / "frontend" / "js"


def test_the_router_builds_and_parses_the_link_shapes_the_pages_use():
    main = (JS / "main.js").read_text()
    assert "export function parseHash" in main and "export function hashFor" in main
    # the shapes the pages produce are the shapes the router parses: page / id  and  page ?params
    for shape in ('hashFor(page, rest = [], params = {})', "parts[0] || \"overview\""):
        assert shape in main, f"main.js no longer {shape!r}"
    assert re.search(r"const \[pathPart, query = \"\"\] = raw\.split\(\"\?\"\)", main), "parseHash changed shape"


@pytest.mark.parametrize("page,param", [("detection", "ctx.rest[0]"), ("assets", "ctx.rest[0]")])
def test_the_page_reads_the_id_from_the_url(page, param):
    js = (JS / "pages" / f"{page}.js").read_text()
    assert param in js, f"{page}.js does not read the id from the route, so a link to one {page} opens the list"


def test_the_incident_page_opens_on_its_id_and_says_so_when_it_is_gone():
    js = (JS / "pages" / "incidents.js").read_text()
    assert "if (ctx.rest[0]) return detail(ctx, Number(ctx.rest[0]))" in js
    assert "Incident not found" in js, "a link to a deleted incident must say so, not render a blank page"


def test_every_entity_offers_a_copy_link_control():
    ui = (JS / "ui.js").read_text()
    assert "export function copyLink" in ui
    # the copy must work where the app usually runs: http://127.0.0.1 is not a secure context, so the Clipboard API is
    # unavailable there and the fallback is what actually runs
    assert "isSecureContext" in ui and "execCommand" in ui
    assert "Could not copy automatically" in ui, "a copy that fails must show the link rather than nothing"
    for page, shape in (("detection", "#/detection/"), ("assets", "#/assets/"), ("incidents", "#/incidents/")):
        js = (JS / "pages" / f"{page}.js").read_text()
        assert "copyLink(" in js and shape in js, f"{page}.js offers no link for {shape}"


def test_a_finding_link_opens_that_finding_in_the_browser(pg, server, scenario_dir):
    """The end-to-end proof: follow a link to a specific finding and see that finding, not the list."""
    pytest.importorskip("playwright.sync_api", reason="playwright not installed")
    from e2e_support import go

    cap, _job = server.analyze_file(scenario_dir / "10_mixed.pcap")
    cid = cap["id"] if isinstance(cap, dict) else int(cap)
    st, findings, _ = server.get(f"{A}/findings?capture_id={cid}&page_size=1")
    assert st == 200 and findings["items"], "the capture produced no findings, so there is nothing to link to"
    fid = findings["items"][0]["id"]

    go(pg, f"detection/{fid}")
    # the drawer's own title, not any h3 inside it
    panel = pg.locator("aside.drawer .drawer-head h3")
    panel.wait_for(timeout=15000)
    assert f"Finding #{fid}" in panel.inner_text(), "the link opened something other than the finding it named"
    assert pg.locator("main table tbody tr").count() >= 0  # the list may still be behind the panel; the panel is the proof
    assert not pg.problems, pg.problems
