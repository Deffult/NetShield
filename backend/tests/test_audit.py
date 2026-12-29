"""The audit log: append-only, before/after, filterable, and exposed to the UI."""
from __future__ import annotations

import json

import pytest

from conftest import ADMIN_PASSWORD

A = "/api/v1"


def test_the_database_refuses_to_edit_or_delete_an_audit_row(server):
    db = server.app.state.svc.db
    db.audit("tester", "test.append_only", "target", {"a": 1})
    for stmt in ("UPDATE audit_logs SET action='changed'", "DELETE FROM audit_logs"):
        with pytest.raises(Exception) as exc:
            db.execute(stmt)
        assert "append-only" in str(exc.value)


def test_a_state_change_records_the_prior_value(server):
    server.request("POST", f"{A}/projects", {"name": "Before", "description": "original"})
    st, proj, _ = server.request("GET", f"{A}/projects")
    pid = next(x["id"] for x in proj["items"] if x["name"] == "Before")
    st, _, _ = server.request("PATCH", f"{A}/projects/{pid}", {"description": "changed"})
    assert st == 200
    st, log, _ = server.request("GET", f"{A}/audit?action=project.update")
    assert st == 200 and log["total"] >= 1
    entry = log["items"][0]
    assert entry["before"]["description"] == "original"
    assert entry["detail"]["description"] == "changed"
    assert entry["actor"] and entry["ts"]


def test_the_audit_api_filters_and_reports_actions(server):
    server.request("POST", f"{A}/projects", {"name": "One"})
    st, body, _ = server.request("GET", f"{A}/audit?page_size=5")
    assert st == 200 and body["items"] and body["total"] >= 1
    assert isinstance(body["items"][0]["detail"], dict)
    st, acts, _ = server.request("GET", f"{A}/audit/actions")
    assert st == 200
    names = {a["action"] for a in acts["items"]}
    assert "project.create" in names
    assert all("n" in a and "last" in a for a in acts["items"])
    assert "append-only" in acts["note"]


@pytest.mark.auth
def test_audit_requires_a_signed_in_reader(server):
    server.headers.clear()
    st, _, _ = server.request("GET", f"{A}/audit")
    assert st == 401
    server.login("admin", ADMIN_PASSWORD)
    st, body, _ = server.request("GET", f"{A}/audit")
    assert st == 200 and body["total"] >= 1


def test_a_user_role_change_records_before_and_after(server):
    st, user, _ = server.request("POST", f"{A}/users", {"username": "audituser", "password": "correct-horse-battery-9", "role": "analyst"})
    assert st == 201, user
    st, _, _ = server.request("PATCH", f"{A}/users/{user['id']}", {"role": "viewer"})
    assert st == 200
    st, log, _ = server.request("GET", f"{A}/audit?action=user.update")
    entry = [x for x in log["items"] if x["target"] == "audituser"][0]
    assert entry["before"]["role"] == "analyst" and entry["detail"]["role"] == "viewer"
