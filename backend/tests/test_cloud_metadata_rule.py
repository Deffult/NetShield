"""NS-R022: cloud instance metadata access from an internal host."""
from __future__ import annotations

from pathlib import Path

A = "/api/v1"


def _findings(server, capture_id: int) -> list[dict]:
    return server.get(f"{A}/findings?capture_id={capture_id}&page_size=200")[1]["items"]


def test_the_metadata_scenario_raises_the_rule(server, scenario_dir: Path):
    cap, job = server.analyze_file(scenario_dir / "22_cloud_metadata.pcap")
    assert job["status"] == "completed"
    hits = [f for f in _findings(server, cap["id"]) if f["rule_id"] == "NS-R022"]
    assert len(hits) == 1, [f["rule_id"] for f in _findings(server, cap["id"])]
    hit = hits[0]
    assert hit["src_ip"] == "192.168.1.14" and "169.254.169.254" in hit["dst_ips"]
    assert hit["severity"] in ("medium", "high", "critical")
    assert "instance credentials" in hit["summary"]
    names = {i["name"]: i for i in hit["evidence"]["indicators"]}
    assert names["requests"]["value"] == 3 and names["requests"]["met"] is True
    assert hit["evidence"]["metrics"]["provider"].startswith("AWS")


def test_normal_browsing_does_not_raise_it(server, scenario_dir: Path):
    cap, job = server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    assert job["status"] == "completed"
    assert not [f for f in _findings(server, cap["id"]) if f["rule_id"] == "NS-R022"]


def test_an_allow_listed_source_is_ignored(server, scenario_dir: Path):
    """A monitoring agent on a known host can be silenced by address, and the rule says it was configured that way."""
    cap, job = server.analyze_file(scenario_dir / "22_cloud_metadata.pcap")
    assert job["status"] == "completed"
    st, out, _ = server.request("PATCH", f"{A}/detection-rules/NS-R022", {"params": {"allow_sources": ["192.168.1.14"]}})
    assert st in (200, 204), st
    cap2, job2 = server.analyze_file(scenario_dir / "22_cloud_metadata.pcap")
    assert job2["status"] == "completed"
    assert not [f for f in _findings(server, cap2["id"]) if f["rule_id"] == "NS-R022"]
