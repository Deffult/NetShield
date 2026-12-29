"""Lateral movement paths (NS-R016): chains of admin hops, and fan-outs named as fan-outs."""
from __future__ import annotations

import random
from pathlib import Path

from app.core.config import Settings
from app.detection.engine import run_detection
from app.processing.pcapio import PcapWriter
from app.services.pipeline import process_capture
from app.testdata import generator as g
from app.testdata.generator import SCENARIOS, write_scenario

T0 = g.T0


def _run(tmp_path: Path, name: str, params: dict[str, dict] | None = None) -> list:
    path = str(tmp_path / f"{name}.pcap")
    write_scenario(SCENARIOS[name](101), path)
    ctx = process_capture(path, Settings(data_dir=tmp_path / "d")).ctx
    det = run_detection(ctx, params or {})
    assert not det.rule_errors, det.rule_errors
    return [f for f in det.findings if f.rule_id == "NS-R016"]


def _chain_capture(tmp_path: Path) -> str:
    """A real chain: .10 -> .30 (SMB), .30 -> .31 (RDP), .31 -> .32 (WinRM)."""
    b = g.Builder(321)
    b.arp_baseline(g.LAN + [53], T0)
    b.normal(g.LAN, T0 + 1, T0 + 120)
    t = T0 + 130
    b.tcp_session(t, 10, g.host_ip(30), 445, exchanges=4, req=600, resp=900, server_mac=g.host_mac(30))
    b.tcp_session(t + 30, 30, g.host_ip(31), 3389, exchanges=5, req=500, resp=800, server_mac=g.host_mac(31))
    b.tcp_session(t + 60, 31, g.host_ip(32), 5985, exchanges=4, req=400, resp=700, server_mac=g.host_mac(32))
    path = str(tmp_path / "chain.pcap")
    with PcapWriter(path) as w:
        for rec in b.sorted():
            w.write(rec[0], rec[1], rec[2] if len(rec) > 2 else None)
    return path


def test_a_chain_of_admin_hops_is_reported_as_a_path(tmp_path: Path):
    ctx = process_capture(_chain_capture(tmp_path), Settings(data_dir=tmp_path / "d")).ctx
    det = run_detection(ctx)
    assert not det.rule_errors, det.rule_errors
    hits = [f for f in det.findings if f.rule_id == "NS-R016"]
    assert hits, [f.rule_id for f in det.findings]
    full = [f for f in hits if f.evidence["metrics"]["path"] == ["192.168.1.10", "192.168.1.30", "192.168.1.31", "192.168.1.32"]]
    assert full, [f.evidence["metrics"]["path"] for f in hits]  # every prefix is also a path; the whole chain must be there
    m = full[0].evidence["metrics"]
    assert [h["services"] for h in m["hops"]] == [["SMB"], ["RDP"], ["WinRM"]]
    assert m["origin_reached_from_inside"] is False
    assert full[0].entity == "192.168.1.10"


def test_a_star_is_named_a_fan_out_not_a_path(tmp_path: Path):
    hits = _run(tmp_path, "13_lateral_movement")
    assert hits and hits[0].evidence["metrics"]["shape"] == "fan_out"
    assert len(hits[0].evidence["metrics"]["fanout_hosts"]) >= 5
    assert "fan-out" in hits[0].title.lower()


def test_ordinary_admin_work_is_not_a_lateral_path(tmp_path: Path):
    assert _run(tmp_path, "18_benign_admin_work") == []


def test_ssh_is_excluded_by_default_and_can_be_included(tmp_path: Path):
    b = g.Builder(11)
    b.arp_baseline(g.LAN + [53], T0)
    b.normal(g.LAN, T0 + 1, T0 + 100)
    t = T0 + 110
    for host in (30, 31, 32):
        b.tcp_session(t, 12, g.host_ip(host), 22, exchanges=4, req=90, resp=300, server_mac=g.host_mac(host))
        t += 20
    path = str(tmp_path / "ssh.pcap")
    with PcapWriter(path) as w:
        for rec in b.sorted():
            w.write(rec[0], rec[1], rec[2] if len(rec) > 2 else None)
    ctx = process_capture(path, Settings(data_dir=tmp_path / "d")).ctx
    assert not [f for f in run_detection(ctx).findings if f.rule_id == "NS-R016"]
    with_ssh = [f for f in run_detection(ctx, {"NS-R016": {"params": {"include_ssh": True}}}).findings if f.rule_id == "NS-R016"]
    assert with_ssh and with_ssh[0].evidence["metrics"]["services"] == ["SSH"]


def test_failed_sessions_break_the_chain(tmp_path: Path):
    b = g.Builder(12)
    b.arp_baseline(g.LAN + [53], T0)
    b.normal(g.LAN, T0 + 1, T0 + 100)
    t = T0 + 110
    for port, dst in ((445, 30), (445, 31), (445, 32)):  # SYNs that are reset: nothing completed
        b.ip_pkt(t, g.host_mac(10), g.host_mac(dst), g.host_ip(10), g.host_ip(dst), 6, g.tcp(41000 + dst, port, g.SYN))
        b.ip_pkt(t + 0.001, g.host_mac(dst), g.host_mac(10), g.host_ip(dst), g.host_ip(10), 6, g.tcp(port, 41000 + dst, g.RST | g.ACK))
        t += 5
    path = str(tmp_path / "failed.pcap")
    with PcapWriter(path) as w:
        for rec in b.sorted():
            w.write(rec[0], rec[1], rec[2] if len(rec) > 2 else None)
    ctx = process_capture(path, Settings(data_dir=tmp_path / "d")).ctx
    assert not [f for f in run_detection(ctx).findings if f.rule_id == "NS-R016"]
