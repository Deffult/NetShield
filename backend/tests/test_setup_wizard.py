"""First-run setup: the app says what is still unconfigured, and the last step really analyses a capture.

The failure to avoid is a wizard that claims a step is done. So the tests check the state against the database it
describes, and the sample step is asserted by waiting for the capture to reach 'analyzed' with flows - not by trusting
the 202 the endpoint returns.
"""
from __future__ import annotations

import time

import pytest

A = "/api/v1"


def state(server):
    st, body, _ = server.get(f"{A}/setup")
    assert st == 200, body
    return body


def step(body, key):
    return next(s for s in body["steps"] if s["key"] == key)


def wait_analyzed(server, cid, timeout=60.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        st, cap, _ = server.get(f"{A}/captures/{cid}")
        if st == 200 and cap["status"] in ("analyzed", "error"):
            return cap
        time.sleep(0.05)
    raise AssertionError(f"capture {cid} did not finish analysing in {timeout}s")


def test_setup_reports_each_step_against_the_database(server):
    body = state(server)
    assert {s["key"] for s in body["steps"]} == {"admin_password", "retention", "sample"}
    assert body["complete"] is False, "a fresh install with no analysed capture is not set up"

    svc = server.app.state.svc
    must_change = svc.db.scalar("SELECT COUNT(*) FROM users WHERE role='admin' AND must_change=1")
    assert step(body, "admin_password")["done"] is (int(must_change) == 0), "the password step must mirror the users table"
    saved = svc.db.scalar("SELECT 1 FROM settings WHERE key='app'") is not None
    assert step(body, "retention")["done"] is bool(saved)
    analysed = int(svc.db.scalar("SELECT COUNT(*) FROM capture_sessions WHERE status='analyzed'") or 0)
    assert step(body, "sample")["done"] is (analysed > 0)


def test_the_data_directory_is_reported_and_says_it_cannot_be_changed_here(server):
    body = state(server)
    assert body["data_dir"]["changeable_here"] is False
    assert "NETSHIELD_DATA_DIR" in body["data_dir"]["note"]
    assert body["data_dir"]["path"] == str(server.app.state.svc.settings.data_dir)


def test_the_sample_step_analyses_a_real_capture_and_flips_the_state(server):
    before = state(server)
    assert step(before, "sample")["done"] is False

    st, out, _ = server.request("POST", f"{A}/setup/sample")
    assert st == 202, out
    assert out["status"] == "queued", "the endpoint must report the job as queued, not as analysed"
    cap = wait_analyzed(server, out["capture_id"])
    assert cap["status"] == "analyzed", cap
    assert cap["packets_total"] > 0, "an analysed capture with no packets would make the wizard a lie"
    svc = server.app.state.svc
    assert svc.db.scalar("SELECT COUNT(*) FROM flows WHERE capture_id=?", (out["capture_id"],)) > 0

    after = state(server)
    assert step(after, "sample")["done"] is True
    assert after["complete"] is False or all(s["done"] for s in after["steps"])


def test_saving_retention_flips_the_retention_step(server):
    assert step(state(server), "retention")["done"] is False
    st, body, _ = server.request("PATCH", f"{A}/settings", {"retention_days": 90})
    assert st == 200, body
    assert body["retention_days"] == 90
    assert step(state(server), "retention")["done"] is True


def test_an_unknown_sample_is_refused_with_the_list_of_ones_that_exist(server):
    st, body, _ = server.request("POST", f"{A}/setup/sample?name=../etc/passwd")
    assert st == 404, body
    assert "no bundled sample named" in body["error"]["message"]


def test_the_wizard_reports_a_second_run_as_complete(server):
    server.request("PATCH", f"{A}/settings", {"retention_days": 30})
    st, out, _ = server.request("POST", f"{A}/setup/sample")
    assert st == 202, out
    wait_analyzed(server, out["capture_id"])
    svc = server.app.state.svc
    svc.db.execute("UPDATE users SET must_change=0")
    body = state(server)
    assert body["complete"] is True, body
    assert all(s["done"] for s in body["steps"])


def test_only_an_admin_may_read_or_run_the_wizard(server):
    from app.api.v1.common import REGISTRY

    routes = {r.path: r for r in REGISTRY if r.path.startswith("/setup")}
    assert routes["/setup"].role == "admin" and routes["/setup/sample"].role == "admin", (
        "the wizard exposes the data directory path and can queue work: admin only"
    )
