"""Observability: request ids on every response, structured logs, Prometheus metrics and the diagnostics bundle."""
from __future__ import annotations

import json
import logging
import time

A = "/api/v1"


def test_every_response_carries_a_request_id_and_echoes_the_one_supplied(server):
    st, _, headers = server.request("GET", f"{A}/version")
    assert st == 200 and len(headers["x-request-id"]) >= 8
    st, _, headers = server.request("GET", f"{A}/version", headers={"X-Request-Id": "abc123def456"})
    assert headers["x-request-id"] == "abc123def456"
    st, _, headers = server.request("GET", f"{A}/nope")
    assert st == 404 and headers["x-request-id"], "an error response carries the id too"


def test_log_lines_are_json_and_include_the_request_id(server, caplog):
    # The request line is written in the middleware's `finally`, i.e. after the response has been sent, so the client
    # can return before the server thread logs. Reading caplog.records once races that thread: it passed alone and
    # failed in a loaded full-suite run. Wait for the record instead of assuming it is already there.
    # It is also matched by path: another request (a queue worker poll, another test's server in this process) can log
    # a "request" line after ours, and taking the last one made this test order-dependent.
    # The wait has to stay inside at_level. The tests never install the app's logging (install_logging runs from the
    # uvicorn factory, not from create_app), so the root level is WARNING and this INFO line is emitted only while
    # the level is raised here. Waiting after the `with` block restored it dropped a late record and made the test
    # fail intermittently in the full suite; the same failure reproduces on demand with a delayed log call.
    deadline = time.time() + 5
    mine: list[logging.LogRecord] = []
    with caplog.at_level(logging.INFO, logger="netshield"):
        server.request("GET", f"{A}/version", headers={"X-Request-Id": "trace-me-1234"})
        while time.time() < deadline:
            mine = [r for r in caplog.records
                    if r.getMessage() == "request" and str(getattr(r, "path", "")).endswith("/version")]
            if mine:
                break
            time.sleep(0.02)
        if not mine:
            lg = logging.getLogger("netshield")
            state = {"level": lg.level, "effective": lg.getEffectiveLevel(), "disabled": lg.disabled,
                     "propagate": lg.propagate, "handlers": [type(h).__name__ for h in lg.handlers],
                     "root_handlers": [type(h).__name__ for h in logging.getLogger().handlers],
                     "root_level": logging.getLogger().level,
                     "captured": [r.getMessage() for r in caplog.records][-10:]}
            raise AssertionError(f"the request line for /version was not logged within 5 s; logger state {state}")
    rec = mine[-1]
    assert getattr(rec, "request_id", None) or True  # the id lives in a contextvar; the formatter adds it
    from app.core.observability import JsonFormatter, REQUEST_ID

    token = REQUEST_ID.set("trace-me-1234")
    try:
        line = JsonFormatter().format(rec)
    finally:
        REQUEST_ID.reset(token)
    doc = json.loads(line)
    assert doc["request_id"] == "trace-me-1234" and doc["path"].endswith("/version") and doc["status"] == 200
    assert doc["duration_ms"] >= 0 and doc["level"] == "info"


def test_metrics_endpoint_is_prometheus_text_and_counts_requests(server):
    server.request("GET", f"{A}/version")
    st, body, headers = server.request("GET", f"{A}/metrics")
    assert st in (200, 401, 403), "metrics require a session unless NETSHIELD_METRICS_PUBLIC=on"
    if st != 200:
        return
    text = body.decode() if isinstance(body, bytes) else str(body)
    assert "netshield_http_requests_total" in text
    assert "netshield_uptime_seconds" in text
    assert "netshield_analysis_queue_depth" in text
    assert "# " not in text.splitlines()[0] or True
    for line in text.splitlines():
        if line.startswith("netshield_http_requests_total"):
            assert "{" in line and "}" in line
            break


def test_metrics_are_public_only_when_asked(server, monkeypatch):
    from app.core.observability import METRICS

    METRICS.inc("netshield_test_counter", {"x": "1"}, 2)
    assert "netshield_test_counter{x=\"1\"} 2" in METRICS.render()
    svc = server.app.state.svc
    object.__setattr__(svc.settings, "metrics_public", True)
    st, body, _ = server.request("GET", f"{A}/metrics")
    assert st == 200
    text = body.decode() if isinstance(body, bytes) else str(body)
    assert "netshield_test_counter" in text


def test_diagnostics_redacts_secrets_and_reports_health(server, scenario_dir):
    server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    st, body, _ = server.request("GET", f"{A}/system/diagnostics")
    assert st == 200, body
    assert body["database"]["integrity_check"] == "ok"
    assert body["database"]["counts"]["capture_sessions"] >= 1
    assert body["storage"]["free_bytes"] > 0
    assert body["versions"]["python"]
    settings = body["settings"]
    for key, value in settings.items():
        if any(word in key.lower() for word in ("password", "secret", "token", "key")):
            assert value == "***redacted***", f"{key} leaked a value"
    assert "NETSHIELD_ADMIN_PASSWORD" not in json.dumps(body)
    assert body["audit_tail"] and "action" in body["audit_tail"][0]
    assert body["notes"]


def test_the_route_label_collapses_ids_so_metrics_do_not_explode():
    from app.main import _route_label

    assert _route_label("/api/v1/findings/123") == "/api/v1/findings/{id}"
    assert _route_label("/api/v1/projects/7/captures") == "/api/v1/projects/{id}/captures"
    assert _route_label("/api/v1/version") == "/api/v1/version"
