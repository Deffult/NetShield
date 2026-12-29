"""Retro-hunts: an indicator walked across stored captures, with progress that survives a restart and hits that are hits."""
from __future__ import annotations

import time

import pytest

from conftest import ADMIN_PASSWORD

A = "/api/v1"


def _analysed(server, scenario_dir, project_id: int | None = None):
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap", project_id=project_id)
    assert job["status"] == "completed"
    return int(cap["id"])


def _an_ip_in(server, capture_id: int) -> str:
    row = server.app.state.svc.db.one("SELECT src_ip FROM flows WHERE capture_id=? AND src_ip NOT LIKE '0.%' LIMIT 1",
                                      (capture_id,))
    assert row is not None
    return str(row["src_ip"])


def _wait_hunt(server, hid: int, timeout: float = 20.0) -> dict:
    end = time.time() + timeout
    while time.time() < end:
        st, out, _ = server.request("GET", f"{A}/hunts/{hid}")
        assert st == 200, out
        if out["hunt"]["status"] in ("completed", "failed"):
            return out
        time.sleep(0.1)
    raise AssertionError(f"the hunt never finished: {out}")


def test_a_hunt_finds_the_indicator_in_a_stored_capture_and_reports_its_coverage(server, scenario_dir):
    cid = _analysed(server, scenario_dir)
    ip = _an_ip_in(server, cid)
    st, hunt, _ = server.request("POST", f"{A}/hunts", {"value": ip, "note": "new C2 address"})
    assert st == 201, hunt
    assert hunt["status"] in ("pending", "running")
    out = _wait_hunt(server, hunt["id"])
    assert out["hunt"]["status"] == "completed", out["hunt"]
    assert out["hunt"]["captures_done"] >= 1 and out["hunt"]["captures_total"] >= 1
    assert out["hunt"]["hits"] >= 1
    assert out["hits"] and out["hits"][0]["matched"] == ip
    assert out["hits"][0]["capture_id"] == cid and out["hits"][0]["flow_id"]
    assert "flow" in out["hits"][0]["detail"]


def test_a_hunt_for_something_absent_finishes_with_no_hits(server, scenario_dir):
    _analysed(server, scenario_dir)
    st, hunt, _ = server.request("POST", f"{A}/hunts", {"value": "198.51.100.7"})
    assert st == 201, hunt
    out = _wait_hunt(server, hunt["id"])
    assert out["hunt"]["status"] == "completed" and out["hunt"]["hits"] == 0
    assert out["hits"] == []
    assert out["hunt"]["captures_done"] >= 1, "no hits is a result, not a hunt that never ran"


def test_a_network_is_matched_exactly_and_a_range_that_cannot_be_is_refused(server, scenario_dir):
    cid = _analysed(server, scenario_dir)
    ip = _an_ip_in(server, cid)
    net = ".".join(ip.split(".")[:2]) + ".0.0/16"
    st, hunt, _ = server.request("POST", f"{A}/hunts", {"value": net})
    assert st == 201, hunt
    out = _wait_hunt(server, hunt["id"])
    assert out["hunt"]["hits"] >= 1, f"{net} should match {ip}"
    st, bad, _ = server.request("POST", f"{A}/hunts", {"value": "10.0.0.0/12"})
    assert st == 422 and "octet boundary" in bad["error"]["message"], bad
    st, bad, _ = server.request("POST", f"{A}/hunts", {"value": "example.com"})
    assert st == 422 and "cannot be hunted" in bad["error"]["message"], bad


def test_progress_is_stored_so_a_hunt_continues_instead_of_starting_over(server, scenario_dir):
    """Two batches, called directly: the second must continue from where the first stopped and re-walk nothing."""
    from app.services import hunts as hunt_svc

    first = _analysed(server, scenario_dir)
    second = _analysed(server, scenario_dir)
    db = server.app.state.svc.db
    ip = _an_ip_in(server, first)
    hunt = hunt_svc.create(db, server.app.state.svc.auth.admin_user() if hasattr(server.app.state.svc.auth, "admin_user") else _user(server),
                           value=ip)
    hid = hunt["id"]
    one = hunt_svc.run_hunt(db, hid, batch=1)
    assert one["captures_done"] == 1 and one["last_capture_id"] == first
    assert one["status"] in ("pending", "running"), "one batch of one is not the end"
    two = hunt_svc.run_hunt(db, hid, batch=1)
    assert two["captures_done"] == 2 and two["last_capture_id"] == second, "it continued, it did not re-walk"
    # one more batch finds no candidates, which is how it knows it is done
    three = hunt_svc.run_hunt(db, hid, batch=1)
    assert three["status"] == "completed" and three["captures_done"] == 2, "nothing was walked twice"
    assert db.scalar("SELECT COUNT(*) FROM hunt_hits WHERE hunt_id=? AND capture_id=?", (hid, first)) >= 1


def _user(server):
    """A user object for the service-level calls: the same admin the API uses."""
    class U:
        username = "admin"
        role = "admin"
    return U()


def test_a_hunt_is_visible_to_its_creator_and_an_admin_only(server, scenario_dir):
    _analysed(server, scenario_dir)
    st, hunt, _ = server.request("POST", f"{A}/hunts", {"value": "203.0.113.9"})
    assert st == 201
    st, out, _ = server.request("GET", f"{A}/hunts")
    assert st == 200 and any(h["id"] == hunt["id"] for h in out["items"])


@pytest.mark.auth
def test_another_analyst_cannot_open_or_scope_around_a_hunt(server, scenario_dir):
    from test_auth import make_user

    server.login("admin", ADMIN_PASSWORD)
    st, proj, _ = server.request("POST", f"{A}/projects", {"name": "hidden"})
    assert st == 201, proj
    cid = _analysed(server, scenario_dir, project_id=proj["id"])
    ip = _an_ip_in(server, cid)
    st, hunt, _ = server.request("POST", f"{A}/hunts", {"value": ip})
    assert st == 201, hunt
    outsider = make_user(server, "outsider", "analyst")
    st, out, _ = outsider.request("GET", f"{A}/hunts/{hunt['id']}")
    assert st == 403, out
    st, out, _ = outsider.request("POST", f"{A}/hunts", {"value": ip, "project_id": proj["id"]})
    assert st == 403, "a hunt cannot be pointed at a project the caller may not read"
    # a hunt the outsider creates is scoped to what they can read, so it cannot see the hidden project's flows
    st, own, _ = outsider.request("POST", f"{A}/hunts", {"value": ip})
    assert st == 201, own
    out = _wait_hunt(outsider, own["id"])
    assert out["hunt"]["hits"] == 0, "the hidden project's flows must not be reachable through a hunt"
