"""Scan-type classification (NS-R017): which kind of scan, with the flag evidence behind the call."""
from __future__ import annotations

import random
from collections import Counter
from pathlib import Path

from app.core.config import Settings
from app.detection.engine import run_detection
from app.detection.rules.scan_class import classify
from app.processing.pcapio import PcapWriter
from app.services.pipeline import process_capture
from app.testdata import generator as g
from app.testdata.generator import SCENARIOS, write_scenario

T0 = g.T0


def _run(tmp_path: Path, name: str) -> list:
    path = str(tmp_path / f"{name}.pcap")
    write_scenario(SCENARIOS[name](101), path)
    ctx = process_capture(path, Settings(data_dir=tmp_path / "d")).ctx
    det = run_detection(ctx)
    assert not det.rule_errors, det.rule_errors
    return [f for f in det.findings if f.rule_id == "NS-R017"]


def test_classify_recognises_each_pattern():
    assert classify(Counter({0x02: 100}), 0, 100, 0, 0, 0)[0] == "syn"
    assert classify(Counter({0x02: 20}), 15, 5, 0, 0, 10)[0] == "service_discovery"
    assert classify(Counter({0x02: 10}), 8, 2, 0, 0, 1)[0] == "connect"
    assert classify(Counter({0x01: 50}), 0, 50, 0, 0, 0)[0] == "stealth"
    assert classify(Counter({0x00: 50}), 0, 50, 0, 0, 0)[0] == "stealth"
    assert classify(Counter({0x29: 50}), 0, 50, 0, 0, 0)[0] == "stealth"  # XMAS
    assert classify(Counter(), 0, 0, 0, 60, 0)[0] == "udp"


def test_port_scan_is_classified_as_a_syn_scan(tmp_path: Path):
    hits = _run(tmp_path, "02_port_scan")
    assert len(hits) == 1
    m = hits[0].evidence["metrics"]
    assert m["classification"] == "syn" and m["bare_syn"] > 500 and m["opened"] == 0
    assert m["ports_sampled"] and len(m["ports_sampled"]) <= 40


def test_host_scan_is_classified_as_a_sweep_of_one_service(tmp_path: Path):
    hits = _run(tmp_path, "03_host_scan")
    assert hits and hits[0].evidence["metrics"]["classification"] == "host_sweep"
    assert hits[0].evidence["metrics"]["top_port"] == 445


def test_browsing_is_not_classified_as_any_scan(tmp_path: Path):
    assert _run(tmp_path, "01_normal_browsing") == []


def test_a_fin_scan_is_classified_as_stealth(tmp_path: Path):
    b = g.Builder(77)
    b.arp_baseline(g.LAN + [53], T0)
    b.normal(g.LAN, T0 + 1, T0 + 120)
    rng = random.Random(3)
    t = T0 + 130
    for port in range(1, 120):
        sp = 40000 + port
        b.ip_pkt(t, g.host_mac(14), g.host_mac(20), g.host_ip(14), g.host_ip(20), 6, g.tcp(sp, port, g.FIN, 100 + port))
        b.ip_pkt(t + 0.001, g.host_mac(20), g.host_mac(14), g.host_ip(20), g.host_ip(14), 6, g.tcp(port, sp, g.RST | g.ACK, 0, 101 + port))
        t += 0.02 + rng.uniform(0, 0.01)
    path = str(tmp_path / "finscan.pcap")
    with PcapWriter(path) as w:
        for rec in b.sorted():
            w.write(rec[0], rec[1], rec[2] if len(rec) > 2 else None)
    ctx = process_capture(path, Settings(data_dir=tmp_path / "d")).ctx
    det = run_detection(ctx)
    hits = [f for f in det.findings if f.rule_id == "NS-R017"]
    assert hits and hits[0].evidence["metrics"]["classification"] == "stealth"
    assert hits[0].evidence["metrics"]["fin"] > 100
