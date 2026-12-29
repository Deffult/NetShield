"""Every error carries the id of the request that produced it, in the body as well as the header.

The header is gone the moment a page renders an error; the body is what the browser still holds. So the thing worth
testing is that a user looking at a failure has something to quote, and that an admin can find the same request in the
log with it - not that a field exists.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

A = "/api/v1"
ROOT = Path(__file__).resolve().parents[2]


def test_a_not_found_carries_the_id_of_its_own_request(server):
    st, body, headers = server.get(f"{A}/incidents/999999")
    assert st == 404
    rid = body["error"]["request_id"]
    assert rid and rid == headers.get("x-request-id")
    # and it is the id the log line for this request used, so grepping the log finds it
    assert server.get(f"{A}/incidents/999999")[1]["error"]["request_id"] != rid, "each request must get its own id"


def test_a_wrong_method_carries_it_too(server):
    """A 405 comes from Starlette's exception handler, not from ApiError, so it takes a different path to the same body."""
    st, body, headers = server.request("DELETE", f"{A}/health")
    assert st == 405, body
    assert body["error"]["request_id"] == headers.get("x-request-id")


def test_an_unhandled_error_carries_it_and_does_not_leak_the_exception():
    """The 500 handler is exercised directly: routing a real exception through the app would need a route that raises on
    demand, and what matters is the body it builds, not the route that reached it."""
    import asyncio

    from app.core.observability import REQUEST_ID
    from app.main import unhandled_handler

    class Req:
        method = "GET"

        class url:  # noqa: N801 - mimics starlette's request.url.path
            path = "/api/v1/anything"

    token = REQUEST_ID.set("rid-unhandled-123")
    try:
        resp = asyncio.run(unhandled_handler(Req(), RuntimeError("the secret internal detail")))
    finally:
        REQUEST_ID.reset(token)
    body = json.loads(resp.body)
    assert resp.status_code == 500
    assert body["error"]["request_id"] == "rid-unhandled-123"
    assert "secret internal detail" not in json.dumps(body), "the 500 body must not carry the exception text"


def test_the_id_in_the_body_is_the_one_in_the_json_log_line(server):
    """The request line is written in the middleware's finally, after the response is sent, and the tests never install
    the app's logging, so the root level is WARNING here. Both have to be handled or the assertion races the server
    thread and reads an empty list - which is exactly how the older observability test failed intermittently."""
    import logging
    import time

    from app.core.observability import JsonFormatter

    rendered: list[str] = []

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            rendered.append(self.format(record))

    handler = Capture()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    old_level = root.level
    root.setLevel(logging.INFO)
    root.addHandler(handler)
    try:
        st, body, _headers = server.get(f"{A}/incidents/999999")
        rid = body["error"]["request_id"]
        deadline = time.time() + 5
        lines: list[dict] = []
        while time.time() < deadline:
            lines = []
            for line in list(rendered):
                try:
                    lines.append(json.loads(line))
                except ValueError:
                    continue
            if any(ln.get("request_id") == rid for ln in lines):
                break
            time.sleep(0.02)
    finally:
        root.removeHandler(handler)
        root.setLevel(old_level)

    matching = [ln for ln in lines if ln.get("request_id") == rid]
    assert matching, f"no JSON log line carries the request id {rid}; an admin could not find this request"
    assert any(ln.get("status") == 404 for ln in matching)


def test_an_error_outside_a_request_omits_the_field_rather_than_inventing_one():
    from app.api.v1.common import error_body

    body = error_body("internal_error", "not in a request")
    assert "request_id" not in body["error"], "an error with no request must not carry a made-up reference"
    assert set(body["error"]) == {"code", "message", "details"}


def test_the_frontend_keeps_the_id_and_shows_it():
    """The browser half: the id must survive the trip from the response body into the rendered error, or the server-side
    field is decoration. Checked here as source assertions because the JS has no unit harness of its own."""
    api = (ROOT / "frontend" / "js" / "api.js").read_text()
    assert "request_id" in api and "this.requestId = requestId" in api, "api.js drops the request id from the error body"
    ui = (ROOT / "frontend" / "js" / "ui.js").read_text()
    assert "Reference: " in ui and "err.requestId" in ui, "ui.js never renders the reference"
    main = (ROOT / "frontend" / "js" / "main.js").read_text()
    assert "errText(" in main, "the error toasts do not include the reference"
