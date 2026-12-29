"""Bounded flow retention: memory stops growing with the number of connections, and the result says what it lost.

The failure this file exists to prevent is a bounded analysis that reads like a complete one. So the tests check three
things: the bound actually holds, the aggregate that replaces the dropped flows conserves their packets and bytes, and a
bounded run reports what it folded away (on the capture, and on every finding's ``not_checked``), while an unbounded run
carries no such field at all.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.config import Settings
from app.detection.context import AnalysisContext
from app.processing.flow_extractor import Flow
from app.services.pipeline import process_capture

A = "/api/v1"


def flow(i: int, packets: int = 1, nbytes: int = 60) -> Flow:
    f = Flow("TCP", f"10.0.0.{i % 250}", "10.0.1.1", 1024 + i, 80, float(i), float(i) + 0.5)
    f.packets_fwd, f.bytes_fwd = packets, nbytes
    return f


def test_the_bound_holds_and_every_dropped_flow_is_folded_into_the_aggregate():
    ctx = AnalysisContext(window_seconds=10, max_retained_flows=100)
    added = [flow(i, packets=2, nbytes=120) for i in range(1000)]
    for f in added:
        ctx.add_flow(f)

    assert len(ctx.flows) <= 100, "the retained list must not grow past the bound"
    assert ctx.flows_dropped_by_retention > 0, "the test needs a bound that actually bit"
    assert ctx.flows_dropped_by_retention == 1000 - len(ctx.flows)
    # conservation: what was folded away plus what is retained is what was added
    kept_pkts = sum(f.packets_fwd + f.packets_rev for f in ctx.flows)
    assert ctx.dropped_packets + kept_pkts == sum(f.packets_fwd + f.packets_rev for f in added)
    kept_bytes = sum(f.bytes_fwd + f.bytes_rev for f in ctx.flows)
    assert ctx.dropped_bytes + kept_bytes == sum(f.bytes_fwd + f.bytes_rev for f in added)

    report = ctx.retention()
    assert report["limit"] == 100 and report["retained_flows"] == len(ctx.flows)
    assert report["dropped_flows"] == ctx.flows_dropped_by_retention
    assert report["dropped_packets"] == ctx.dropped_packets
    assert "policy" in report and "not available" in str(report["policy"])
    assert report["dropped_from_ts"] is not None and report["dropped_from_ts"] <= report["dropped_to_ts"]
    assert report["top_dropped_sources"], "the aggregate must name the sources whose detail was folded away"


def test_the_oldest_flows_go_first_so_recent_detail_survives():
    ctx = AnalysisContext(window_seconds=10, max_retained_flows=50)
    for i in range(500):
        ctx.add_flow(flow(i))
    kept = sorted(f.last_seen for f in ctx.flows)
    assert kept[len(kept) // 2] >= 400, "retention must keep the most recent flows, not an arbitrary slice"
    assert ctx.dropped_last_ts is not None and ctx.dropped_last_ts < kept[0]


def test_an_analysis_that_dropped_flows_says_so_on_the_capture_and_on_each_finding(server, scenario_dir):
    svc = server.app.state.svc
    cap, job = server.analyze_file(scenario_dir / "10_mixed.pcap")  # default bound: nothing dropped
    cid = cap["id"] if isinstance(cap, dict) else int(cap)
    stats = json.loads(svc.db.scalar("SELECT stats FROM capture_sessions WHERE id=?", (cid,)))
    assert "flow_retention" not in stats, "a complete analysis must not carry a retention report"
    assert not svc.db.one("SELECT 1 FROM findings WHERE capture_id=? AND evidence LIKE '%not_checked%' LIMIT 1", (cid,))

    # the same capture with a bound small enough to bite
    object.__setattr__(svc.settings, "max_retained_flows", 40)
    cap2, _job2 = server.analyze_file(scenario_dir / "10_mixed.pcap")
    cid2 = cap2["id"] if isinstance(cap2, dict) else int(cap2)
    stats2 = json.loads(svc.db.scalar("SELECT stats FROM capture_sessions WHERE id=?", (cid2,)))
    retention = stats2.get("flow_retention")
    assert retention, "a bounded analysis must record the bound on the capture"
    assert retention["limit"] == 40 and retention["dropped_flows"] > 0
    assert retention["dropped_packets"] > 0 and retention["dropped_from_ts"] is not None
    # the packets were all still read: bounding flow detail must not shorten the capture
    first = svc.db.one("SELECT packets_total FROM capture_sessions WHERE id=?", (cid,))
    second = svc.db.one("SELECT packets_total FROM capture_sessions WHERE id=?", (cid2,))
    assert second["packets_total"] == first["packets_total"]

    marked = svc.db.query("SELECT evidence FROM findings WHERE capture_id=?", (cid2,))
    assert marked, "the bounded run produced no findings, so the not_checked check below would prove nothing"
    assert all("NETSHIELD_MAX_RETAINED_FLOWS" in str(r["evidence"]) for r in marked), (
        "every finding from a bounded run must say that per-flow detail was folded away"
    )


def test_a_bounded_pipeline_run_still_counts_every_packet(server, scenario_dir, tmp_path):
    """Bounding flow retention must not bound the traffic count: the totals are aggregate and cheap."""
    unbounded = process_capture(str(scenario_dir / "10_mixed.pcap"), Settings(data_dir=tmp_path))
    bounded = process_capture(str(scenario_dir / "10_mixed.pcap"), Settings(data_dir=tmp_path, max_retained_flows=25))
    assert bounded.ctx.packets == unbounded.ctx.packets
    assert bounded.ctx.bytes == unbounded.ctx.bytes
    assert len(bounded.ctx.flows) < len(unbounded.ctx.flows)
    assert bounded.ctx.flows_dropped_by_retention > 0
    assert unbounded.ctx.retention() == {}
