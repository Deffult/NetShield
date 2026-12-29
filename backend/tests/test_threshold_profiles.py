"""Threshold profiles: an explicit default, per-project selection, and a profile that actually changes detection."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import ADMIN_PASSWORD

pytestmark = pytest.mark.auth
A = "/api/v1"


def _admin(server):
    server.login("admin", ADMIN_PASSWORD)
    return server


def _findings(server, cid: int) -> list[dict]:
    st, out, _ = server.request("GET", f"{A}/findings?capture_id={cid}&page_size=200")
    assert st == 200, out
    return out["items"]


def test_the_default_profile_is_a_real_named_row(server):
    admin = _admin(server)
    st, listing, _ = admin.request("GET", f"{A}/threshold-profiles")
    assert st == 200, listing
    defaults = [p for p in listing["items"] if p["is_default"]]
    assert len(defaults) == 1, listing["items"]
    d = defaults[0]
    assert d["name"] == "default" and d["params"] == {}
    assert "no rule parameter is overridden" in d["description"]
    # it is listed first, it cannot be deleted, and it cannot carry overrides
    assert listing["items"][0]["id"] == d["id"]
    assert admin.request("DELETE", f"{A}/threshold-profiles/{d['id']}")[0] == 422
    assert admin.request("PATCH", f"{A}/threshold-profiles/{d['id']}", {"params": {"NS-R001": {"min_unique_ports": 5}}})[0] == 422


def test_a_project_uses_the_default_until_it_selects_another(server):
    admin = _admin(server)
    st, proj, _ = admin.request("POST", f"{A}/projects", {"name": "OT network"})
    assert st == 201, proj
    st, current, _ = admin.request("GET", f"{A}/projects/{proj['id']}/threshold-profile")
    assert st == 200 and current["is_default"] is True, current
    st, created, _ = admin.request("POST", f"{A}/threshold-profiles", {"name": "ot", "description": "OT: fewer, slower events",
                                                                      "params": {"NS-R001": {"min_unique_ports": 5000, "slow_min_unique_ports": 5000}}})
    assert st == 201, created
    st, out, _ = admin.request("PUT", f"{A}/projects/{proj['id']}/threshold-profile", {"profile_id": created["id"]})
    assert st == 200, out
    st, now, _ = admin.request("GET", f"{A}/projects/{proj['id']}/threshold-profile")
    assert now["id"] == created["id"] and now["is_default"] is False
    assert now["projects"] == [proj["id"]]
    # a profile a project uses cannot be deleted, and null restores the default
    assert admin.request("DELETE", f"{A}/threshold-profiles/{created['id']}")[0] == 409
    assert admin.request("PUT", f"{A}/projects/{proj['id']}/threshold-profile", {"profile_id": None})[0] == 200
    assert admin.request("GET", f"{A}/projects/{proj['id']}/threshold-profile")[1]["is_default"] is True


def test_a_profile_changes_what_analysis_finds(server, scenario_dir: Path):
    """End to end: the same capture analysed under a profile that raises the scan thresholds yields no NS-R001."""
    admin = _admin(server)
    st, proj, _ = admin.request("POST", f"{A}/projects", {"name": "Strict"})
    st, profile, _ = admin.request("POST", f"{A}/threshold-profiles", {"name": "strict", "params": {
        "NS-R001": {"min_unique_ports": 100000, "slow_min_unique_ports": 100000}}})
    assert st == 201
    st, _, _ = admin.request("PUT", f"{A}/projects/{proj['id']}/threshold-profile", {"profile_id": profile["id"]})
    assert st == 200
    st, cap, _ = admin.request("POST", f"{A}/captures/upload", None)  # placeholder, replaced below
    # upload the scan capture into the strict project and analyse it
    st, cap, _ = admin.upload(f"{A}/captures/upload", (scenario_dir / "02_port_scan.pcap").read_bytes(), "scan.pcap",
                              {"project_id": str(proj["id"]), "auto_analyze": "true"})
    assert st == 201, cap
    job = admin.wait_job(cap["job_id"])
    assert job["status"] == "completed", job
    assert not [f for f in _findings(admin, cap["id"]) if f["rule_id"] == "NS-R001"], "the profile's threshold should have silenced the scan rule"
    # the same capture in a project on the default profile does raise it
    st, default_proj, _ = admin.request("POST", f"{A}/projects", {"name": "Default thresholds"})
    st, cap2, _ = admin.upload(f"{A}/captures/upload", (scenario_dir / "02_port_scan.pcap").read_bytes(), "scan.pcap",
                               {"project_id": str(default_proj["id"]), "auto_analyze": "true"})
    job2 = admin.wait_job(cap2["job_id"])
    assert job2["status"] == "completed"
    assert [f for f in _findings(admin, cap2["id"]) if f["rule_id"] == "NS-R001"], "the default profile should still raise it"


def test_a_stored_rule_edit_wins_over_a_profile(server):
    """An explicit per-rule change on the Detection page is more specific than a profile, and stays in charge."""
    admin = _admin(server)
    db = admin.app.state.svc.db
    st, profile, _ = admin.request("POST", f"{A}/threshold-profiles", {"name": "loose", "params": {"NS-R001": {"min_unique_ports": 10}}})
    assert st == 201
    st, out, _ = admin.request("PATCH", f"{A}/detection-rules/NS-R001", {"params": {"min_unique_ports": 777}})
    assert st == 200, out
    assert db.scalar("SELECT edited_at FROM detection_rules WHERE id='NS-R001'") is not None, "an edit must be marked as one"
    from app.services.analysis import profile_config

    cfg = profile_config(db, None)
    assert cfg["NS-R001"]["params"]["min_unique_ports"] == 777
    st, proj, _ = admin.request("POST", f"{A}/projects", {"name": "Loose"})
    admin.request("PUT", f"{A}/projects/{proj['id']}/threshold-profile", {"profile_id": profile["id"]})
    cfg2 = profile_config(db, proj["id"])
    assert cfg2["NS-R001"]["params"]["min_unique_ports"] == 777, "the stored rule edit must win over the profile"
