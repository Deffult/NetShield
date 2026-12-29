"""Per-device behaviour profiles and drift alerts (NS-R020).

The point of these tests is the cross-capture claim: a device that does something new in a *later* capture is
reported once, and the same behaviour in a further capture is not reported again because it is now learned.
"""
from __future__ import annotations

import time
from pathlib import Path

from app.core.config import Settings
from app.database.db import Database
from app.detection.profiles import compare, device_features, load_profiles, update_profiles
from app.services.pipeline import process_capture

A = "/api/v1"


def test_compare_reports_only_unseen_values():
    profile = {"protocols": ["TCP"], "ports": ["80", "443"], "peers": ["203.0.113.9"]}
    current = {"protocols": ["TCP", "UDP"], "ports": ["80", "443", "22"], "peers": ["203.0.113.9"]}
    assert compare(profile, current) == {"protocols": ["UDP"], "ports": ["22"]}
    assert compare(profile, {"protocols": ["TCP"], "ports": ["80"], "peers": ["203.0.113.9"]}) == {}
    assert compare(None, current) == {}  # no profile: cold start asserts nothing


def test_device_features_describe_what_a_device_did(tmp_path: Path, scenario_dir: Path):
    ctx = process_capture(str(scenario_dir / "02_port_scan.pcap"), Settings(data_dir=tmp_path / "d")).ctx
    feats = device_features(ctx)
    assert "192.168.1.14" in feats
    assert "TCP" in feats["192.168.1.14"]["protocols"]
    assert len(feats["192.168.1.14"]["ports"]) >= 50  # the scan touched a thousand ports; the set is capped but populated
    assert feats["192.168.1.14"]["hours"]


def test_profiles_persist_and_merge(tmp_path: Path, scenario_dir: Path):
    db = Database(tmp_path / "t.db")
    db.init_schema()
    db.execute("INSERT INTO projects(name,description,created_at,updated_at) VALUES ('P','',?,?)", (time.time(), time.time()))
    ctx = process_capture(str(scenario_dir / "01_normal_browsing.pcap"), Settings(data_dir=tmp_path / "d")).ctx
    assert update_profiles(db, 1, 1, ctx) > 0
    first = load_profiles(db, 1)
    assert first and all(v["captures"] == [1] for v in first.values())
    update_profiles(db, 1, 2, ctx)
    again = load_profiles(db, 1)
    assert all(v["captures"] == [1, 2] for v in again.values())
    assert all(set(again[ip]["features"]["ports"]) == set(first[ip]["features"]["ports"]) for ip in first)


def test_second_capture_with_new_behaviour_reports_drift_and_the_third_does_not(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    cap2, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, drift_findings, _ = server.get(f"{A}/findings?capture_id={cap2['id']}&rule_id=NS-R020")
    assert drift_findings["total"] >= 1, drift_findings
    f = drift_findings["items"][0]
    assert f["src_ip"] == "192.168.1.14"
    _, detail, _ = server.get(f"{A}/findings/{f['id']}")
    new = detail["evidence"]["metrics"]["new"]
    assert "ports" in new and len(new["ports"]) > 0
    assert detail["evidence"]["metrics"]["history_captures"] == [1]
    # the same capture analysed again: the behaviour is now part of the profile, so it is not "new" any more
    cap3, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, again, _ = server.get(f"{A}/findings?capture_id={cap3['id']}&rule_id=NS-R020")
    assert again["total"] == 0


def test_first_capture_never_reports_drift(server, scenario_dir: Path):
    cap, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, drift_findings, _ = server.get(f"{A}/findings?capture_id={cap['id']}&rule_id=NS-R020")
    assert drift_findings["total"] == 0


def test_profiles_and_drift_endpoints(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    st, d, _ = server.get(f"{A}/profiles")
    assert st == 200 and d["count"] > 0
    ips = {i["device_ip"] for i in d["items"]}
    assert "192.168.1.14" in ips
    assert any(i["drift_events"] for i in d["items"])
    st, one, _ = server.get(f"{A}/profiles/192.168.1.14")
    assert st == 200 and one["features"]["ports"] and one["captures"]
    assert one["drift"] and one["drift"][0]["feature"]
    st, drift, _ = server.get(f"{A}/drift")
    assert st == 200 and drift["count"] >= 1
    st, none, _ = server.get(f"{A}/profiles/10.99.99.99")
    assert st == 404


def test_reset_forgets_a_profile_and_drift_starts_over(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    st, r, _ = server.request("DELETE", f"{A}/profiles?device_ip=192.168.1.14", {})
    assert st == 200 and r["reset_rows"] == 1
    _, d, _ = server.get(f"{A}/profiles")
    assert "192.168.1.14" not in {i["device_ip"] for i in d["items"]}
    cap, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, drift_findings, _ = server.get(f"{A}/findings?capture_id={cap['id']}&rule_id=NS-R020")
    assert drift_findings["total"] == 0  # no history, no claim
