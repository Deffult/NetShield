"""Suricata EVE flow mapping: what becomes a flow, and what happens to what does not."""
from __future__ import annotations

import json

from app.collectors.eve_flows import parse_eve_flows

FLOW = {"timestamp": "2026-12-01T10:00:00.123456+0000", "event_type": "flow", "src_ip": "10.0.0.5", "src_port": 51000,
        "dest_ip": "10.0.0.9", "dest_port": 445, "proto": "TCP", "app_proto": "smb",
        "flow": {"pkts_toserver": 12, "pkts_toclient": 8, "bytes_toserver": 1200, "bytes_toclient": 400,
                 "start": "2026-12-01T10:00:00.123456+0000", "end": "2026-12-01T10:00:02.000000+0000", "state": "established"},
        "tcp": {"tcp_flags": "1b"}}


def _line(ev: dict) -> str:
    return json.dumps(ev)


def test_a_flow_event_becomes_a_flow_row():
    res = parse_eve_flows(_line(FLOW))
    assert res.lines == 1 and len(res.flows) == 1 and res.unmapped == []
    f = res.flows[0]
    assert (f["src_ip"], f["dst_ip"], f["src_port"], f["dst_port"]) == ("10.0.0.5", "10.0.0.9", 51000, 445)
    assert f["proto"] == "tcp" and f["app_proto"] == "smb" and f["state"] == "established"
    assert (f["packets_fwd"], f["packets_rev"], f["bytes_fwd"], f["bytes_rev"]) == (12, 8, 1200, 400)
    assert f["first_seen"] < f["last_seen"]
    assert f["origin"] == "suricata", "a flow a sensor told us about is not one we observed"
    assert res.counts == {"lines": 1, "flows": 1, "unmapped": 0, "unmapped_by_reason": {}, "flows_missing_counters": 0}


def test_an_alert_event_still_gives_the_flow_it_carries():
    alert = {**FLOW, "event_type": "alert", "alert": {"signature": "ET SCAN", "severity": 2}}
    res = parse_eve_flows(_line(alert))
    assert len(res.flows) == 1 and res.flows[0]["dst_port"] == 445


def test_events_that_are_not_flows_are_kept_and_counted_rather_than_dropped():
    """The decision this module makes: keep the event, count it by reason, let the caller store and report it."""
    text = "\n".join(_line(ev) for ev in (
        FLOW,
        {"timestamp": "2026-12-01T10:00:01+0000", "event_type": "dns", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.1"},
        {"timestamp": "2026-12-01T10:00:02+0000", "event_type": "tls", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.1"},
        {"timestamp": "2026-12-01T10:00:03+0000", "event_type": "stats"},
        {"event_type": "flow", "dest_ip": "10.0.0.9", "timestamp": "2026-12-01T10:00:04+0000"},  # no src_ip
        {"event_type": "flow", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.9"},  # no timestamp
        {"event_type": "flow", "src_ip": "not-an-ip", "dest_ip": "10.0.0.9", "timestamp": "2026-12-01T10:00:05+0000"},
    ))
    text += "\n{not json at all\n"
    res = parse_eve_flows(text)
    assert len(res.flows) == 1, "only the well-formed flow is a flow"
    assert res.lines == 8
    assert len(res.unmapped) == 7, "nothing is dropped: every line that could not be mapped is kept"
    assert res.counts["unmapped_by_reason"] == {
        "event_type:dns": 1, "event_type:tls": 1, "event_type:stats": 1,
        "no_source_or_destination_ip": 2,  # one with no src_ip, one with an unparseable one
        "no_timestamp": 1, "not_json": 1,
    }
    assert all(u["raw"] and u["line"] for u in res.unmapped), "each kept event can be looked at"
    assert res.counts["flows"] + res.counts["unmapped"] == res.counts["lines"], "the counts add up"


def test_a_flow_without_counters_is_mapped_and_counted_not_guessed():
    ev = {k: v for k, v in FLOW.items() if k != "flow"}
    ev["flow"] = {"state": "new"}
    res = parse_eve_flows(_line(ev))
    assert len(res.flows) == 1
    f = res.flows[0]
    assert (f["packets_fwd"], f["packets_rev"], f["bytes_fwd"], f["bytes_rev"]) == (0, 0, 0, 0)
    assert res.missing_counters == 1, "the ingest says how many flows carried no counters instead of pretending they did"


def test_values_are_reduced_to_printable_text_and_unknown_fields_are_dropped():
    ev = {**FLOW, "src_ip": "10.0.0.5", "app_proto": "sm\x00b", "flow": {**FLOW["flow"], "state": "est\x1b[31m"},
          "evil_field": "x" * 5000}
    res = parse_eve_flows(_line(ev))
    f = res.flows[0]
    assert "\x00" not in f["app_proto"] and "\x1b" not in f["state"]
    assert "evil_field" not in f
    assert all(isinstance(v, (str, int, float, type(None))) for v in f.values())


def test_a_huge_feed_is_cut_off_and_says_so():
    text = "\n".join(_line(FLOW) for _ in range(50))
    res = parse_eve_flows(text, max_events=10)
    assert res.truncated is True and res.lines == 10 and len(res.flows) == 10
