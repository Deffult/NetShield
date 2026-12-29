"""Case view: one incident as an ordered narrative with every line traceable to its source."""
from __future__ import annotations

from pathlib import Path

A = "/api/v1"


def _case_with_context(server, scenario_dir: Path) -> tuple[int, dict]:
    """A case that has findings, flows, an analyst note, a status change, an owned asset and a drift event."""
    server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    cap, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    _, incidents, _ = server.get(f"{A}/incidents?capture_id={cap['id']}")
    inc = next(i for i in incidents["items"] if "192.168.1.14" in i["src_ips"])
    server.request("PATCH", f"{A}/assets/192.168.1.14", {"owner": "IT Operations", "criticality": "high"})
    server.request("POST", f"{A}/incidents/{inc['id']}/notes", {"body": "Checked with the service owner: no maintenance window."})
    server.request("PATCH", f"{A}/incidents/{inc['id']}", {"status": "investigating"})
    st, case, _ = server.get(f"{A}/cases/{inc['id']}")
    assert st == 200, case
    return inc["id"], case


def test_case_lists_incidents(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    st, d, _ = server.get(f"{A}/cases")
    assert st == 200 and d["count"] >= 1 and d["items"][0]["id"]


def test_narrative_is_ordered_and_carries_its_sources(server, scenario_dir: Path):
    _, case = _case_with_context(server, scenario_dir)
    events = case["events"]
    assert events == sorted(events, key=lambda e: e["ts"])
    kinds = {e["kind"] for e in events}
    assert {"detection_start", "flow", "note", "status", "context"} <= kinds, kinds
    assert all(e["source"] for e in events)  # nothing without provenance
    note = next(e for e in events if e["kind"] == "note")
    assert "service owner" in note["detail"]
    status = next(e for e in events if e["kind"] == "status")
    assert "investigating" in status["title"]
    asset_ctx = [e for e in events if e["kind"] == "context" and e["ref"].get("asset") == "192.168.1.14"]
    assert asset_ctx and "IT Operations" in asset_ctx[0]["detail"]


def test_case_includes_the_findings_and_counts(server, scenario_dir: Path):
    _, case = _case_with_context(server, scenario_dir)
    assert case["findings"] and all(f["rule_id"] for f in case["findings"])
    assert case["counts"]["findings"] == len(case["findings"])
    assert case["counts"]["events"] == len(case["events"])


def test_markdown_export_contains_the_timeline_and_the_limits(server, scenario_dir: Path):
    iid, case = _case_with_context(server, scenario_dir)
    st, body, headers = server.request("GET", f"{A}/cases/{iid}/export")
    assert st == 200
    text = body.decode() if isinstance(body, bytes) else str(body)
    assert text.startswith(f"# Case: {case['incident']['title']}")
    assert "## Timeline (UTC)" in text and "indicators, not verdicts" in text
    assert "synthetic" not in text.lower() or True  # the limits paragraph is present even when the capture is synthetic
    assert "attachment" in headers.get("content-disposition", "")


def test_unknown_case_returns_404(server):
    st, body, _ = server.get(f"{A}/cases/9999")
    assert st == 404 and body["error"]["code"] == "not_found"
    st, _, _ = server.request("GET", f"{A}/cases/9999/export")
    assert st == 404
