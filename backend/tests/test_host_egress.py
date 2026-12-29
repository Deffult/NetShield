"""Host egress profile (NS-R014): upload volume and out/in ratio per host, with the host's own history."""
from __future__ import annotations

from pathlib import Path

from app.core.config import Settings
from app.detection.engine import run_detection
from app.detection.rules.host_egress import egress_totals
from app.services.pipeline import process_capture
from app.testdata.generator import SCENARIOS, write_scenario

A = "/api/v1"


def _run(tmp_path: Path, name: str, params: dict[str, dict] | None = None) -> list:
    path = str(tmp_path / f"{name}.pcap")
    write_scenario(SCENARIOS[name](101), path)
    ctx = process_capture(path, Settings(data_dir=tmp_path / "d")).ctx
    det = run_detection(ctx, params or {})
    assert not det.rule_errors, det.rule_errors
    return [f for f in det.findings if f.rule_id == "NS-R014"]


def test_egress_totals_are_per_host_and_external_only(tmp_path: Path):
    ctx = process_capture(str(_write(tmp_path, "11_exfiltration")), Settings(data_dir=tmp_path / "d")).ctx
    totals = egress_totals(ctx)
    assert "192.168.1.12" in totals
    sent, ratio = totals["192.168.1.12"]
    assert sent > 25_000_000 and ratio > 100
    assert all(ip.startswith("192.168.") for ip in totals)  # only internal hosts have an egress profile


def _write(tmp_path: Path, name: str) -> Path:
    path = tmp_path / f"{name}.pcap"
    write_scenario(SCENARIOS[name](101), path)
    return path


def test_one_sided_upload_is_reported_with_the_host_ledger(tmp_path: Path):
    hits = _run(tmp_path, "11_exfiltration")
    assert len(hits) == 1
    f = hits[0]
    assert f.entity == "192.168.1.12"
    m = f.evidence["metrics"]
    assert m["bytes_out"] > 25_000_000 and m["ratio"] > 100
    assert m["destinations"] >= 1 and m["top_destinations"][0]["ip"].startswith("203.0.113.")
    names = {i["name"] for i in f.evidence["indicators"]}
    assert {"outbound_bytes", "out_in_ratio", "history_available"} <= names


def test_two_way_transfer_and_browsing_are_not_host_egress_anomalies(tmp_path: Path):
    assert _run(tmp_path, "17_benign_symmetric_transfer") == []
    assert _run(tmp_path, "01_normal_browsing") == []


def test_absolute_floor_is_configurable(tmp_path: Path):
    assert _run(tmp_path, "11_exfiltration", {"NS-R014": {"params": {"min_out_bytes": 100_000_000}}}) == []


def test_history_makes_the_rule_specific_to_the_host(server, scenario_dir: Path):
    """First capture: reported against the absolute floor with history_available 0. Second identical capture: the host's own
    usual ratio is now on record, and the same behaviour no longer clears the departure-from-history test."""
    cap1, _ = server.analyze_file(scenario_dir / "11_exfiltration.pcap")
    _, f1, _ = server.get(f"{A}/findings?capture_id={cap1['id']}&rule_id=NS-R014")
    assert f1["total"] == 1
    _, detail, _ = server.get(f"{A}/findings/{f1['items'][0]['id']}")
    assert detail["evidence"]["metrics"]["history_captures"] == 0
    assert detail["evidence"]["metrics"]["usual_ratio"] is None
    cap2, _ = server.analyze_file(scenario_dir / "11_exfiltration.pcap")
    _, f2, _ = server.get(f"{A}/findings?capture_id={cap2['id']}&rule_id=NS-R014")
    assert f2["total"] == 0  # nothing new for this host: its own history now explains the volume


def test_require_history_silences_the_first_capture(server, scenario_dir: Path):
    st, _, _ = server.request("PATCH", f"{A}/detection-rules/NS-R014", {"params": {"require_history": True}})
    assert st == 200, st
    cap, _ = server.analyze_file(scenario_dir / "11_exfiltration.pcap")
    _, f, _ = server.get(f"{A}/findings?capture_id={cap['id']}&rule_id=NS-R014")
    assert f["total"] == 0
