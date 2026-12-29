"""File transfer (NS-R018) and authentication-protocol anomalies (NS-R019).

Both rules read flow metadata only, so the tests check exactly that: the classification and the signals they claim,
and that the finding states what it could not see (no hashes, no success/failure).
"""
from __future__ import annotations

from pathlib import Path

from app.core.config import Settings
from app.detection.context import AnalysisContext
from app.detection.engine import RULES_BY_ID, run_detection
from app.detection.rules.auth_anomaly import AuthAnomaly
from app.detection.rules.file_transfer import FileTransfer, classify_flow
from app.processing.flow_extractor import Flow
from app.services.pipeline import process_capture
from app.testdata.generator import SCENARIOS, write_scenario


def ctx_with(flows: list[Flow]) -> AnalysisContext:
    c = AnalysisContext()
    c.flows = flows
    c.finalize()
    return c


def mkflow(src: str, dst: str, ts: float, sport: int = 40000, dport: int = 445, proto: str = "TCP",
           fwd: int = 1000, rev: int = 500) -> Flow:
    f = Flow(proto, src, dst, sport, dport, ts, ts + 1.0)
    f.bytes_fwd, f.bytes_rev = fwd, rev
    f.packets_fwd, f.packets_rev = 4, 4
    return f


def _run_rule(rule, flows: list[Flow], params: dict | None = None):
    c = ctx_with(flows)
    out = rule.evaluate(c, params or {})
    assert c.flows is not None
    return out


# ---------------------------------------------------------------- NS-R018 classification
def test_classify_flow_reads_protocol_and_direction():
    up = mkflow("10.0.0.5", "10.0.0.9", 1.0, 50000, 21, fwd=2_000_000, rev=1000)
    down = mkflow("10.0.0.9", "10.0.0.5", 1.0, 21, 50000, fwd=2_000_000, rev=1000)
    assert classify_flow(up) == ("FTP", "upload")
    assert classify_flow(down) == ("FTP", "download")
    assert classify_flow(mkflow("10.0.0.5", "10.0.0.9", 1.0, 50000, 443)) is None


def test_ftp_upload_over_the_floor_is_reported_with_its_direction():
    flows = [mkflow("10.0.0.5", "203.0.113.7", 1.0, 50000, 21, fwd=3_000_000, rev=2000)]
    hits = _run_rule(FileTransfer(), flows)
    assert len(hits) == 1
    f = hits[0]
    assert f.entity == "10.0.0.5" and "upload" in f.title and "FTP" in f.title
    names = {i["name"]: i for i in f.evidence["indicators"]}
    assert names["bytes_transferred"]["value"] == 3_000_000
    assert names["direction"]["value"] == "upload"
    assert names["peer_is_external"]["met"] is True


def test_a_small_transfer_across_the_perimeter_is_still_reported():
    flows = [mkflow("10.0.0.5", "203.0.113.7", 1.0, 50000, 445, fwd=900_000, rev=1000)]
    hits = _run_rule(FileTransfer(), flows)
    assert len(hits) == 1 and hits[0].evidence["metrics"]["external"] is True
    assert "No file names, counts or hashes" in hits[0].summary


def test_internal_small_transfer_is_below_the_floor():
    flows = [mkflow("10.0.0.5", "10.0.0.9", 1.0, 50000, 445, fwd=1000, rev=900)]
    assert _run_rule(FileTransfer(), flows) == []


def test_allow_hosts_silences_a_known_file_server():
    flows = [mkflow("10.0.0.5", "10.0.0.9", 1.0, 50000, 445, fwd=9_000_000, rev=1000)]
    assert _run_rule(FileTransfer(), flows)
    assert _run_rule(FileTransfer(), flows, {"allow_hosts": ["10.0.0.9"]}) == []


def test_evidence_states_that_no_hash_exists():
    hits = _run_rule(FileTransfer(), [mkflow("10.0.0.5", "10.0.0.9", 1.0, 50000, 445, fwd=9_000_000, rev=1000)])
    ev = hits[0].evidence
    assert ev["metrics"]["hashes"].startswith("not available")
    assert {i["name"]: i for i in ev["indicators"]}["hashes_available"]["met"] is False


def test_smb_and_ftp_to_the_same_peer_are_separate_findings():
    flows = [mkflow("10.0.0.5", "10.0.0.9", 1.0, 50000, 445, fwd=9_000_000, rev=1000),
             mkflow("10.0.0.5", "10.0.0.9", 2.0, 50001, 21, fwd=9_000_000, rev=1000)]
    hits = _run_rule(FileTransfer(), flows)
    assert {h.evidence["metrics"]["protocol"] for h in hits} == {"SMB", "FTP"}


# ---------------------------------------------------------------- NS-R019 signals
def test_perimeter_authentication_is_flagged():
    flows = [mkflow("10.0.0.5", "203.0.113.20", 1.0, 50000, 88, fwd=800, rev=1200)]
    hits = _run_rule(AuthAnomaly(), flows)
    assert len(hits) == 1
    assert "authentication_across_the_perimeter" in hits[0].evidence["signals"]
    assert hits[0].evidence["metrics"]["external_servers"] == ["203.0.113.20"]


def test_ntlm_where_kerberos_was_also_used_is_a_downgrade_signal():
    flows = [mkflow("10.0.0.5", "10.0.0.2", 1.0, 50000, 88, fwd=800, rev=1200),
             mkflow("10.0.0.5", "10.0.0.2", 2.0, 50001, 445, fwd=900, rev=1500)]
    hits = _run_rule(AuthAnomaly(), flows)
    assert len(hits) == 1
    sig = hits[0].evidence["signals"]
    assert "ntlm_where_kerberos_was_available" in sig
    assert hits[0].evidence["metrics"]["downgrade_servers"] == ["10.0.0.2"]


def test_a_scan_that_touches_smb_ports_is_not_authentication():
    """A SYN to 445 with no bytes back is a probe: reading it as authentication would flood the analyst."""
    flows = [mkflow("10.0.0.13", f"10.0.1.{i}", 1.0, 50000 + i, 445, fwd=60, rev=0) for i in range(1, 60)]
    assert _run_rule(AuthAnomaly(), flows) == []


def test_plain_kerberos_to_one_internal_dc_is_not_a_finding():
    flows = [mkflow("10.0.0.5", "10.0.0.2", 1.0, 50000, 88, fwd=800, rev=1200),
             mkflow("10.0.0.6", "10.0.0.2", 1.0, 50000, 88, fwd=800, rev=1200)]
    assert _run_rule(AuthAnomaly(), flows) == []


def test_wide_fan_out_to_many_authentication_servers_is_reported():
    flows = [mkflow("10.0.0.5", f"10.0.1.{i}", 1.0 + i, 50000 + i, 445, fwd=700, rev=900) for i in range(1, 11)]
    hits = _run_rule(AuthAnomaly(), flows)
    assert len(hits) == 1, "one finding per client, not one per server"
    assert "wide_authentication_fan_out" in hits[0].evidence["signals"]
    assert hits[0].evidence["metrics"]["auth_servers"] == 10


def test_allow_destinations_silences_a_cloud_identity_provider():
    flows = [mkflow("10.0.0.5", "203.0.113.30", 1.0, 50000, 636, fwd=800, rev=1200)]
    assert _run_rule(AuthAnomaly(), flows)
    assert _run_rule(AuthAnomaly(), flows, {"allow_destinations": ["203.0.113.30"]}) == []


def test_the_rule_says_what_it_cannot_see():
    hits = _run_rule(AuthAnomaly(), [mkflow("10.0.0.5", "203.0.113.20", 1.0, 50000, 88, fwd=800, rev=1200)])
    assert "cannot say whether an attempt succeeded" in hits[0].summary
    assert "success" in RULES_BY_ID["NS-R019"].limitations


# ---------------------------------------------------------------- the rules are wired in and behave on a real capture
def test_both_rules_are_registered_and_do_not_crash_a_real_capture(tmp_path: Path):
    path = tmp_path / "13_lateral_movement.pcap"
    write_scenario(SCENARIOS["13_lateral_movement"](101), str(path))
    det = run_detection(process_capture(str(path), Settings(data_dir=tmp_path / "d")).ctx)
    assert det.rule_errors == {}
    assert {"NS-R018", "NS-R019"} <= set(RULES_BY_ID)
    for f in det.findings:
        if f.rule_id in ("NS-R018", "NS-R019"):
            assert f.evidence["indicators"] and f.summary
