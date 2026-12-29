"""TAXII 2.1 pulls and ticketing pushes, against real local HTTP servers.

Nothing here is mocked at the client level: a real ``http.server`` answers, so URL building, headers, pagination,
auth and error handling are all exercised as they will be in the field.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app.services import taxii, ticketing

A = "/api/v1"


class _Handler(BaseHTTPRequestHandler):
    routes: dict = {}
    seen: list = []

    def log_message(self, *a):  # keep pytest output clean
        pass

    def _send(self, status, payload, ctype="application/taxii+json;version=2.1"):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        type(self).seen.append(("GET", self.path, dict(self.headers)))
        for needle, (status, payload) in type(self).routes.items():
            if needle in self.path:
                return self._send(status, payload)
        self._send(404, {"title": "not found"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        type(self).seen.append(("POST", self.path, dict(self.headers), body))
        for needle, (status, payload) in type(self).routes.items():
            if needle in self.path:
                return self._send(status, payload, "application/json")
        self._send(404, {"error": "not found"})


class Srv:
    def __init__(self, routes):
        handler = type("H", (_Handler,), {"routes": routes, "seen": []})
        self.httpd = HTTPServer(("127.0.0.1", 0), handler)
        self.handler = handler
        self.url = f"http://127.0.0.1:{self.httpd.server_port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


TAXII_DOC = {"title": "Test TAXII", "description": "unit test server", "api_roots": ["http://x/api1"],
             "collections": [{"id": "c-1", "title": "IOCs", "can_read": True}, {"id": "c-2", "title": "No read", "can_read": False}]}

PAGE1 = {"objects": [
    {"type": "indicator", "id": "indicator--1", "name": "bad host", "pattern": "[ipv4-addr:value = '203.0.113.9']"},
    {"type": "indicator", "id": "indicator--2", "name": "bad domain", "pattern": "[domain-name:value = 'Evil.Example']"},
    {"type": "malware", "id": "malware--1", "name": "not an indicator"},
], "more": False}

PAGE2 = {"objects": [
    {"type": "indicator", "id": "indicator--3", "name": "range", "pattern": "[ipv4-addr:value IN ('198.51.100.7','198.51.100.8')]"},
    {"type": "indicator", "id": "indicator--4", "name": "complex", "pattern": "[ipv4-addr:value = '192.0.2.1' AND domain-name:value = 'x.example']"},
    {"type": "indicator", "id": "indicator--5", "name": "dup", "pattern": "[ipv4-addr:value = '203.0.113.9']"},
]}


def test_discover_reads_collections(server):
    with Srv({"/api1/": (200, TAXII_DOC)}) as s:
        st, body, _ = server.request("POST", f"{A}/integrations/taxii/discover", {"api_root": f"{s.url}/api1"})
    assert st == 200, body
    assert [c["id"] for c in body["collections"]] == ["c-1", "c-2"]
    assert body["title"] == "Test TAXII"
    assert body["api_roots"] == ["http://x/api1"]


def test_discover_reports_an_unreachable_server_as_bad_gateway(server):
    st, body, _ = server.request("POST", f"{A}/integrations/taxii/discover", {"api_root": "http://127.0.0.1:1/api1"})
    assert st == 502
    assert "cannot reach" in json.dumps(body)


def test_poll_pages_through_the_collection_and_stores_indicators(server):
    with Srv({"/api1/collections/c-1/objects/": (200, PAGE1)}) as s:
        st, body, _ = server.request("POST", f"{A}/integrations/taxii",
                                     {"name": "unitfeed", "api_root": f"{s.url}/api1", "collection_id": "c-1",
                                      "username": "u", "secret": "p", "ttl_days": 7})
        assert st == 201, body
        assert body["has_secret"] is True and body["secret"] == "********"
        st, res, _ = server.request("POST", f"{A}/integrations/taxii/poll?name=unitfeed")
        assert st == 200, res
        assert res["fetched"]["pages"] == 1
        assert res["parsed"]["indicators"] == 2 and res["parsed"]["not_indicator"] == 1
        assert res["added"] == 2
        auth = [r for r in s.handler.seen if r[0] == "GET"][0][2].get("Authorization", "")
        assert auth.startswith("Basic ")
        st, iocs, _ = server.request("GET", f"{A}/iocs?feed=unitfeed")
    values = {r["value"] for r in iocs["items"]}
    assert values == {"203.0.113.9", "evil.example"}


def test_poll_follows_the_more_link_and_skips_unsupported_patterns(server):
    page1 = {**PAGE1, "more": True, "next": "p2"}
    routes = {"next=p2": (200, PAGE2), "/api1/collections/c-1/objects/": (200, page1)}
    with Srv(routes) as s:
        st, body, _ = server.request("POST", f"{A}/integrations/taxii",
                                     {"name": "pagefeed", "api_root": f"{s.url}/api1", "collection_id": "c-1"})
        assert st == 201, body
        st, res, _ = server.request("POST", f"{A}/integrations/taxii/poll?name=pagefeed")
    assert st == 200, res
    assert res["fetched"]["pages"] == 2
    assert res["parsed"]["unsupported_pattern"] == 1  # the boolean pattern, counted not guessed
    assert res["added"] == 4  # 203.0.113.9, evil.example, 198.51.100.7, 198.51.100.8 (dup skipped)


def test_a_server_that_never_stops_paging_is_cut_off(server):
    """A broken or hostile server that always says "more" must not hang the poller."""
    routes = {"/api1/collections/c-1/objects/": (200, {**PAGE1, "more": True, "next": "again"})}
    with Srv(routes) as s:
        server.request("POST", f"{A}/integrations/taxii", {"name": "loopy", "api_root": f"{s.url}/api1", "collection_id": "c-1"})
        st, res, _ = server.request("POST", f"{A}/integrations/taxii/poll?name=loopy")
    assert st == 200, res
    assert res["fetched"]["pages"] == taxii.MAX_PAGES and res["fetched"]["truncated"] is True


def test_poll_again_is_idempotent_and_extends_nothing(server):
    with Srv({"/api1/collections/c-1/objects/": (200, PAGE1)}) as s:
        server.request("POST", f"{A}/integrations/taxii", {"name": "idem", "api_root": f"{s.url}/api1", "collection_id": "c-1"})
        first = server.request("POST", f"{A}/integrations/taxii/poll?name=idem")[1]
        second = server.request("POST", f"{A}/integrations/taxii/poll?name=idem")[1]
    assert first["added"] == 2
    assert second["added"] == 0 and second["skipped_existing"] == 2


def test_poll_records_a_server_error_and_returns_502(server):
    with Srv({"/api1/collections/c-1/objects/": (500, {"error": "boom"})}) as s:
        server.request("POST", f"{A}/integrations/taxii", {"name": "broken", "api_root": f"{s.url}/api1", "collection_id": "c-1"})
        st, body, _ = server.request("POST", f"{A}/integrations/taxii/poll?name=broken")
        st2, listing, _ = server.request("GET", f"{A}/integrations/taxii")
    assert st == 502 and "HTTP 500" in json.dumps(body)
    row = [x for x in listing["sources"] if x["name"] == "broken"][0]
    assert row["last_status"] == "error" and "HTTP 500" in row["last_error"]


def test_unknown_source_is_404(server):
    st, _, _ = server.request("POST", f"{A}/integrations/taxii/poll?name=nope")
    assert st == 404


def test_indicator_parsing_is_pure_and_conservative():
    out, stats = taxii.indicators_from_objects([
        {"type": "indicator", "pattern": "[domain-name:value = 'A.Example']"},
        {"type": "indicator", "pattern": "[url:value = 'http://a.example/x']"},
        {"type": "observed-data"},
    ])
    assert out == [{"kind": "domain", "value": "a.example", "note": ""}]
    assert stats["unsupported_pattern"] == 1 and stats["not_indicator"] == 1


def _finding(server, scenario_dir):
    server.analyze_file(scenario_dir / "10_mixed.pcap")
    st, body, _ = server.request("GET", f"{A}/findings?limit=1")
    assert st == 200 and body["items"], "analysing 10_mixed.pcap should produce findings"
    return body["items"][0]


def test_jira_push_builds_a_real_issue_and_records_the_key(server, scenario_dir):
    with Srv({"/rest/api/3/issue": (201, {"key": "SEC-42"})}) as s:
        st, tgt, _ = server.request("POST", f"{A}/integrations/tickets",
                                    {"name": "jira1", "kind": "jira", "url": s.url, "project_key": "SEC",
                                     "username": "bot", "secret": "tok"})
        assert st == 201, tgt
        assert tgt["secret"] == "********" and tgt["has_secret"] is True
        f = _finding(server, scenario_dir)
        st, out, _ = server.request("POST", f"{A}/integrations/tickets/push", {"target": "jira1", "finding_id": f["id"]})
        post = [r for r in s.handler.seen if r[0] == "POST"][0]
    assert st == 200, out
    assert out["status"] == "created" and out["external_key"] == "SEC-42"
    doc = json.loads(post[3])
    assert doc["fields"]["project"]["key"] == "SEC"
    assert doc["fields"]["summary"].startswith("[") and f["rule_id"] in doc["fields"]["summary"]
    assert f["rule_id"].lower() in doc["fields"]["labels"]
    assert "NetShield" in doc["fields"]["description"] or "netshield" in doc["fields"]["description"].lower()
    assert post[2]["Authorization"].startswith("Basic ")


def test_slack_push_sends_blocks_with_the_rule_and_capture(server, scenario_dir):
    with Srv({"/hook": (200, {"ok": True})}) as s:
        server.request("POST", f"{A}/integrations/tickets", {"name": "slack1", "kind": "slack", "url": f"{s.url}/hook"})
        f = _finding(server, scenario_dir)
        st, out, _ = server.request("POST", f"{A}/integrations/tickets/push", {"target": "slack1", "finding_id": f["id"]})
        post = [r for r in s.handler.seen if r[0] == "POST"][0]
    assert st == 200 and out["status"] == "created"
    doc = json.loads(post[3])
    assert f["rule_id"] in doc["text"]
    assert doc["blocks"][0]["type"] == "section"


def test_webhook_push_is_plain_json_with_a_link(server, scenario_dir):
    with Srv({"/ns": (200, {})}) as s:
        server.request("POST", f"{A}/integrations/tickets", {"name": "hook1", "kind": "webhook", "url": f"{s.url}/ns"})
        f = _finding(server, scenario_dir)
        st, out, _ = server.request("POST", f"{A}/integrations/tickets/push", {"target": "hook1", "finding_id": f["id"]})
        post = [r for r in s.handler.seen if r[0] == "POST"][0]
    assert st == 200 and out["status"] == "created"
    doc = json.loads(post[3])
    assert doc["source"] == "netshield" and doc["finding"]["rule_id"] == f["rule_id"]
    assert doc["link"].endswith(f"/#/findings/{f['id']}")


def test_a_failing_target_is_recorded_as_failed_not_raised(server, scenario_dir):
    with Srv({"/bad": (500, {"error": "nope"})}) as s:
        server.request("POST", f"{A}/integrations/tickets", {"name": "bad1", "kind": "webhook", "url": f"{s.url}/bad"})
        f = _finding(server, scenario_dir)
        st, out, _ = server.request("POST", f"{A}/integrations/tickets/push", {"target": "bad1", "finding_id": f["id"]})
        st2, listing, _ = server.request("GET", f"{A}/integrations/tickets")
    assert st == 200 and out["status"] == "failed" and "HTTP 500" in out["detail"]
    assert listing["recent"][0]["status"] == "failed"


def test_push_needs_a_target_and_an_entity(server, scenario_dir):
    f = _finding(server, scenario_dir)
    st, body, _ = server.request("POST", f"{A}/integrations/tickets/push", {"target": "missing", "finding_id": f["id"]})
    assert st == 422 and "no ticket target" in json.dumps(body)
    st, body, _ = server.request("POST", f"{A}/integrations/tickets/push", {"target": "missing"})
    assert st == 422


def test_jira_target_requires_a_project_key(server):
    st, body, _ = server.request("POST", f"{A}/integrations/tickets", {"name": "j2", "kind": "jira", "url": "http://127.0.0.1:9/x"})
    assert st == 422
