"""NS-R024, UDP reflection and amplification: both directions, and quiet on ordinary service traffic.

Two shapes are reported - a host inside being used as the amplifier, and a host inside being the victim - and each must
be told apart from the traffic that looks like it: an NTP sync, a big DNS answer, a resolver answering its own clients.
So every must-catch has a must-not-flag beside it, and each mutation has to fail a specific one.
"""
from __future__ import annotations

import pytest

from app.detection.context import AnalysisContext
from app.detection.engine import RULES_BY_ID, run_detection
from app.detection.rules.amplification import Amplification
from app.processing.flow_extractor import Flow

RULE = "NS-R024"
T0 = 1_700_000_000.0


def flow(src: str, dst: str, sport: int, dport: int, *, sent: int, recv: int, ts: float, packets: int = 1) -> Flow:
    f = Flow("UDP", src, dst, sport, dport, ts, ts + 0.01)
    f.bytes_fwd, f.bytes_rev = sent, recv
    f.packets_fwd, f.packets_rev = packets, packets
    return f


def context(flows: list[Flow]) -> AnalysisContext:
    ctx = AnalysisContext(window_seconds=10)
    for f in flows:
        ctx.add_flow(f)
    return ctx


def reflectors_abused(count: int = 40, sent: int = 3000, recv: int = 40, port: int = 123) -> list[Flow]:
    """An internal NTP server answering many distinct external hosts with far more than it received."""
    return [flow("192.168.1.53", f"203.0.113.{i}", port, 40000 + i, sent=sent, recv=recv, ts=T0 + i * 0.5) for i in range(count)]


def victims_targeted(count: int = 40, recv: int = 3000, sent: int = 40, port: int = 123) -> list[Flow]:
    """An internal host receiving many large replies from distinct external sources on one ephemeral port."""
    return [flow(f"198.51.100.{i}", "192.168.1.99", port, 51234, sent=sent, recv=recv, ts=T0 + i * 0.5) for i in range(count)]


def findings(flows: list[Flow]) -> list:
    det = run_detection(context(flows), {}, [])
    return [f for f in det.findings if f.rule_id == RULE]


def test_a_reflector_inside_the_network_is_reported_as_the_amplifier():
    found = findings(reflectors_abused())
    assert len(found) == 1, f"expected one finding, got {len(found)}"
    f = found[0]
    assert f.evidence["direction"] == "reflector_abused"
    assert f.evidence["service"] == "NTP" and f.evidence["peer_count"] == 40
    assert f.evidence["bytes"]["reply_direction"] == 40 * 3000
    assert all(i["met"] for i in f.evidence["indicators"])
    assert f.evidence["not_checked"], "the finding must say what flow metadata cannot tell us"


def test_a_victim_inside_the_network_is_reported_as_targeted():
    found = findings(victims_targeted())
    assert len(found) == 1, f"expected one finding, got {len(found)}"
    f = found[0]
    assert f.evidence["direction"] == "victim_targeted"
    assert f.evidence["peer_count"] == 40
    assert f.src_ip == "192.168.1.99"


def test_ordinary_ntp_synchronisation_is_not_reported():
    """One host syncing with two servers: tiny balanced exchanges."""
    flows = [flow("192.168.1.20", f"203.0.113.{i}", 40000 + i, 123, sent=76, recv=76, ts=T0 + i * 60) for i in range(2)]
    assert findings(flows) == []


def test_a_resolver_answering_its_own_clients_is_not_reported():
    """A busy internal resolver: many peers, but the replies are not far larger than the queries."""
    flows = [flow("192.168.1.53", f"192.168.1.{i % 200}", 53, 33000 + i, sent=180, recv=90, ts=T0 + i * 0.4) for i in range(60)]
    assert findings(flows) == [], "ordinary DNS responses were read as amplification"


def test_a_busy_service_with_balanced_traffic_is_not_reported():
    """Many peers and real volume, but what goes out is what comes in: a service doing its job, not amplifying."""
    flows = [flow("192.168.1.53", f"203.0.113.{i}", 123, 40000 + i, sent=3000, recv=3000, ts=T0 + i * 0.5) for i in range(60)]
    assert findings(flows) == [], "balanced traffic with many peers was read as amplification"


def test_a_few_peers_with_large_replies_are_not_reported():
    """Three peers receiving large NTP replies is a pool member, not an attack: the peer count is what separates them."""
    flows = [flow("192.168.1.53", f"203.0.113.{i % 3}", 123, 40000 + i, sent=3000, recv=40, ts=T0 + i * 0.5) for i in range(40)]
    assert findings(flows) == [], "a few peers with large replies were read as an attack"


def test_one_large_answer_from_one_peer_is_not_reported():
    """A single big reply is a legitimate answer, which is why distinct peers are required."""
    flows = [flow("203.0.113.5", "192.168.1.99", 53, 51234, sent=40, recv=300_000, ts=T0)]
    assert findings(flows) == []


def test_a_small_burst_below_the_volume_threshold_is_not_reported():
    flows = [flow("192.168.1.53", f"203.0.113.{i}", 123, 40000 + i, sent=300, recv=40, ts=T0 + i * 0.5) for i in range(30)]
    assert findings(flows) == [], "a small burst was reported as an attack"


def test_traffic_outside_the_burst_window_is_not_reported():
    flows = [flow("192.168.1.53", f"203.0.113.{i}", 123, 40000 + i, sent=3000, recv=40, ts=T0 + i * 600) for i in range(40)]
    assert findings(flows) == [], "replies spread over hours are not a burst"


def test_a_capture_with_no_udp_service_traffic_produces_nothing(server, scenario_dir):
    from app.core.config import Settings
    from app.services.pipeline import process_capture

    res = process_capture(str(scenario_dir / "01_normal_browsing.pcap"), Settings(data_dir=scenario_dir))
    det = run_detection(res.ctx, {}, [])
    assert not [f for f in det.findings if f.rule_id == RULE]


def test_the_rule_runs_on_flows_only_sources_and_says_what_it_cannot_see():
    """A flow-only import carries no packets; this rule reads flows, so it must still evaluate - and say the rest."""
    rule = RULES_BY_ID[RULE]
    assert isinstance(rule, Amplification)
    assert rule.needs == (), "this rule reads flows, so it must not be skipped on a flow-only source"
    ctx = context(reflectors_abused())
    ctx.capabilities = {"flows"}  # what a Suricata or Zeek import carries
    det = run_detection(ctx, {}, [])
    found = [f for f in det.findings if f.rule_id == RULE]
    assert found, "the rule must still evaluate on a flow-only source"
    assert found[0].evidence["not_checked"]
