"""NS-R023, ICMP tunnelling: fires on the shape of a covert channel and stays quiet on ordinary ping traffic.

The rule is only worth having if the quiet half is as true as the loud half, so every test here has a must-catch and a
must-not-flag side: a tunnelled capture must produce the finding with its measurements, and a benign ping (small
payloads, human cadence), a burst of large pings (no cadence) and a capture with no ICMP at all must produce nothing.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from app.core.config import Settings
from app.detection.context import AnalysisContext
from app.detection.engine import ALL_RULES, RULES_BY_ID, run_detection
from app.detection.rules.icmp_tunnel import IcmpTunnel
from app.processing.normalizer import Packet
from app.processing.pcapio import PcapWriter
from app.services.pipeline import process_capture
from app.testdata import generator as g

T0 = g.T0
RULE = "NS-R023"


def echo(ts: float, src_ip: str, dst_ip: str, payload: int, *, icmp_type: int = 8, version: int = 4) -> Packet:
    """One ICMP echo as the parser would hand it over: frame length is what carries the payload size."""
    overhead = 14 + (40 if version == 6 else 20) + 8
    return Packet(ts=ts, length=overhead + payload, proto="ICMP", ip_version=version, src_ip=src_ip, dst_ip=dst_ip,
                  icmp_type=icmp_type)


def context(events: list[Packet]) -> AnalysisContext:
    ctx = AnalysisContext(window_seconds=10)
    for p in events:
        ctx.add_packet(p)
    return ctx


def tunnel_events(count: int = 60, payload: int = 140, gap: float = 1.0) -> list[Packet]:
    return [echo(T0 + 10 + i * gap, "192.168.1.50", "203.0.113.9", payload) for i in range(count)]


def test_a_regular_large_payload_channel_is_reported_with_its_measurements():
    det = run_detection(context(tunnel_events()), {}, [])
    found = [f for f in det.findings if f.rule_id == RULE]
    assert len(found) == 1, f"the tunnel produced {len(found)} findings"
    f = found[0]
    assert f.src_ip == "192.168.1.50" and f.dst_ips == ["203.0.113.9"]
    ev = f.evidence
    assert ev["packets"] == 60
    assert ev["payload_bytes"]["median"] == 140 and ev["payload_bytes"]["max"] == 140
    assert ev["interval_seconds"]["mean"] == pytest.approx(1.0, abs=0.01)
    assert ev["interval_seconds"]["cv"] == pytest.approx(0.0, abs=0.01)
    assert all(i["met"] for i in ev["indicators"]), "every indicator must be met for the finding to stand"
    assert ev["not_checked"], "the finding must say what this rule cannot see"


def test_an_ordinary_ping_is_not_reported():
    """Small payloads, human cadence: the shape of every ping an admin ever ran."""
    rng = random.Random(7)
    events = [echo(T0 + 5, "192.168.1.20", "192.168.1.1", 56)]
    ts = T0 + 5
    for _ in range(30):
        ts += rng.uniform(0.4, 6.0)  # irregular, like a person or a monitor with jitter
        events.append(echo(ts, "192.168.1.20", "192.168.1.1", 56))
    det = run_detection(context(events), {}, [])
    assert not [f for f in det.findings if f.rule_id == RULE], "a normal ping was reported as a tunnel"


def test_a_burst_of_large_pings_without_cadence_is_not_reported():
    """Volume alone is not a tunnel: a monitoring burst has large packets but no regular rhythm."""
    rng = random.Random(11)
    ts = T0 + 10
    events = []
    for _ in range(40):
        ts += rng.uniform(0.01, 3.0)
        events.append(echo(ts, "192.168.1.30", "203.0.113.9", 200))
    det = run_detection(context(events), {}, [])
    assert not [f for f in det.findings if f.rule_id == RULE]


def test_a_regular_monitoring_ping_with_small_payloads_is_not_reported():
    """The other half of the shape: machine-regular, but carrying 56 bytes. A monitor pings like this all day."""
    events = [echo(T0 + 10 + i, "192.168.1.40", "192.168.1.1", 56) for i in range(60)]
    det = run_detection(context(events), {}, [])
    assert not [f for f in det.findings if f.rule_id == RULE], "a regular small ping was reported as a tunnel"


def test_a_short_run_of_large_regular_packets_is_not_reported():
    """Ten large, perfectly regular packets spread over half a minute is someone testing, not a channel: the volume is
    what separates a test from a tunnel, and the span and cadence alone would not."""
    events = [echo(T0 + 10 + i * 3.0, "192.168.1.41", "203.0.113.9", 200) for i in range(10)]
    det = run_detection(context(events), {}, [])
    assert not [f for f in det.findings if f.rule_id == RULE], "a ten-packet test was reported as a tunnel"


def test_a_capture_with_no_icmp_produces_nothing(server, scenario_dir):
    res = process_capture(str(scenario_dir / "01_normal_browsing.pcap"), Settings(data_dir=scenario_dir))
    det = run_detection(res.ctx, {}, [])
    assert not [f for f in det.findings if f.rule_id == RULE], "the rule fired on a capture with no ICMP at all"


def test_the_payload_derivation_matches_what_was_constructed():
    from app.processing.pcapio import ReaderStats, read_packets
    from app.processing.parser import ParseStats, parse_stream

    b = g.Builder(4242)
    b.arp_baseline(g.LAN + [53], T0)
    payload = b"\x08\x00\x00\x00\x00\x01\x00\x01" + b"A" * 120  # ICMP echo, 120 bytes of payload
    b.ip_pkt(T0 + 1, g.host_mac(14), g.host_mac(20), g.host_ip(14), g.host_ip(20), 1, payload)
    ctx = AnalysisContext(window_seconds=10)
    for pkt in parse_stream(read_packets(str(_write(tmp_path := Path("/tmp/icmp-derive"), b)), ReaderStats()), ParseStats()):
        ctx.add_packet(pkt)
    icmp = [e for e in ctx.icmp if e.icmp_type == 8]
    assert icmp, "the constructed echo request did not reach the context"
    assert icmp[0].payload_len == pytest.approx(120, abs=6), (
        f"derived {icmp[0].payload_len} bytes for a 120-byte payload; the header subtraction is off"
    )


def _write(tmp: Path, b: g.Builder) -> Path:
    tmp.mkdir(parents=True, exist_ok=True)
    path = tmp / "icmp.pcap"
    with PcapWriter(str(path)) as w:
        for r in b.sorted():
            w.write(r[0], r[1], r[2] if len(r) > 2 else None)
    return path


def test_the_rule_is_registered_and_runs_in_a_real_analysis(server, scenario_dir):
    assert RULE in RULES_BY_ID and any(r.id == RULE for r in ALL_RULES)
    assert isinstance(RULES_BY_ID[RULE], IcmpTunnel)

    # a real capture through the service: build it, analyse it, read the finding back
    b = g.Builder(99)
    b.arp_baseline(g.LAN + [53], T0)
    b.normal(g.LAN, T0 + 1, T0 + 60)
    for i in range(60):
        payload = b"\x08\x00\x00\x00\x00\x01\x00\x01" + b"B" * 160
        b.ip_pkt(T0 + 100 + i, g.host_mac(14), g.host_mac(20), g.host_ip(14), "203.0.113.9", 1, payload)
    path = _write(Path("/tmp/icmp-analysis"), b)
    cap, _job = server.analyze_file(path)
    cid = cap["id"] if isinstance(cap, dict) else int(cap)
    st, findings, _ = server.get(f"/api/v1/findings?capture_id={cid}&page_size=200")
    assert st == 200
    mine = [f for f in findings["items"] if f["rule_id"] == RULE]
    assert mine, f"the rule did not fire on a real tunnelled capture: {sorted({f['rule_id'] for f in findings['items']})}"
    assert mine[0]["evidence"]["packets"] == 60
    stats = json.loads(server.app.state.svc.db.scalar("SELECT stats FROM capture_sessions WHERE id=?", (cid,)))
    assert RULE in stats.get("rule_ms", {}), "the rule ran but was not timed"
