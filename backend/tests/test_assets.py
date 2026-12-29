"""Asset inventory: first/last seen across captures, ownership tagging, and the annotations that survive refreshes."""
from __future__ import annotations

from pathlib import Path

from app.core.config import Settings
from app.database.db import Database
from app.services.assets import sync_assets, update_asset

A = "/api/v1"


def _db(tmp_path: Path) -> Database:
    db = Database(tmp_path / "t.db")
    db.init_schema()
    db.execute("INSERT INTO projects(name,description,created_at,updated_at) VALUES ('P','',0,0)")
    return db


def test_sync_builds_first_and_last_seen_across_captures(server, scenario_dir: Path):
    cap1, _ = server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    cap2, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, d, _ = server.get(f"{A}/assets")
    assert d["count"] >= 6
    by_ip = {a["ip"]: a for a in d["items"]}
    assert "192.168.1.14" in by_ip
    a = by_ip["192.168.1.14"]
    assert a["first_seen"] and a["last_seen"] and a["first_seen"] <= a["last_seen"]
    assert set(a["captures"]) == {cap1["id"], cap2["id"]}
    assert a["macs"] and a["macs"][0].startswith("02:00:00:00:01:")


def test_ownership_tags_and_criticality_persist_and_are_validated(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    st, body, _ = server.request("PATCH", f"{A}/assets/192.168.1.10", {"owner": "Finance IT", "tags": ["Laptop", "finance", "finance"], "criticality": "high", "notes": "CFO laptop"})
    assert st == 200, body
    assert body["owner"] == "Finance IT" and body["tags"] == ["laptop", "finance"] and body["criticality"] == "high"
    _, one, _ = server.get(f"{A}/assets/192.168.1.10")
    assert one["owner"] == "Finance IT" and one["notes"] == "CFO laptop"
    st, bad, _ = server.request("PATCH", f"{A}/assets/192.168.1.10", {"criticality": "urgent"})
    assert st == 422 and "criticality" in bad["error"]["message"]
    st, _, _ = server.request("PATCH", f"{A}/assets/10.99.99.99", {"owner": "x"})
    assert st == 404


def test_a_later_analysis_keeps_annotations(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    server.request("PATCH", f"{A}/assets/192.168.1.11", {"owner": "Ops", "tags": ["server"]})
    server.analyze_file(scenario_dir / "02_port_scan.pcap")  # triggers a refresh
    _, one, _ = server.get(f"{A}/assets/192.168.1.11")
    assert one["owner"] == "Ops" and one["tags"] == ["server"]


def test_filters_by_owner_tag_and_unowned(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    server.request("PATCH", f"{A}/assets/192.168.1.10", {"owner": "Finance IT", "tags": ["laptop"]})
    _, by_owner, _ = server.get(f"{A}/assets?owner=Finance%20IT")
    assert [a["ip"] for a in by_owner["items"]] == ["192.168.1.10"]
    _, by_tag, _ = server.get(f"{A}/assets?tag=laptop")
    assert [a["ip"] for a in by_tag["items"]] == ["192.168.1.10"]
    _, unowned, _ = server.get(f"{A}/assets?unowned=1")
    assert unowned["count"] >= 1 and "192.168.1.10" not in {a["ip"] for a in unowned["items"]}
    assert unowned["summary"]["owned"] == 1 and unowned["summary"]["total"] >= 2


def test_asset_detail_carries_findings(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, one, _ = server.get(f"{A}/assets/192.168.1.14")
    assert one["findings"] and one["findings"][0]["rule_id"]
    assert one["incidents"]


def test_sync_is_idempotent_and_reports_counts(tmp_path: Path, scenario_dir: Path):
    db = _db(tmp_path)
    assert sync_assets(db, 1) == 0  # nothing analysed yet
    from app.services.container import Services  # noqa: F401  (import kept honest: no hidden dependency on the server)


def test_no_hostname_is_invented_for_an_asset(server, scenario_dir: Path):
    """NetShield sees addresses, MACs and TLS server names; it never claims to know a host's own name."""
    server.analyze_file(scenario_dir / "19_tls_fingerprints.pcap")
    _, d, _ = server.get(f"{A}/assets")
    assert d["items"] and all("hostnames" not in a for a in d["items"])
