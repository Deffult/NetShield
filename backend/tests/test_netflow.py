"""NetFlow v5 records: the uptime clock, the counters, the flags, and what is refused rather than misread."""
from __future__ import annotations

import struct

from app.collectors.netflow import V5_HEADER, V5_RECORD, parse_v5


def _record(src="10.0.0.5", dst="10.0.0.9", sport=40001, dport=445, pkts=10, octets=1200, first=1000, last=4000,
            flags=0x1A, proto=6) -> bytes:
    def addr(ip: str) -> int:
        a, b, c, d = (int(x) for x in ip.split("."))
        return (a << 24) | (b << 16) | (c << 8) | d

    return V5_RECORD.pack(addr(src), addr(dst), 0, 0, 0, pkts, octets, first, last, sport, dport, 0, flags, proto, 0,
                          0, 0, 0, 0, 0)


def _datagram(records: list[bytes], *, sys_uptime=60_000, unix_secs=1_767_000_000, version=5, count=None) -> bytes:
    n = len(records) if count is None else count
    header = V5_HEADER.pack(version, n, sys_uptime, unix_secs, 0, 1, 0, 0, 0)
    return header + b"".join(records)


def test_a_v5_record_becomes_a_flow_with_an_absolute_time_from_the_exporter_clock():
    """First/Last are milliseconds since the exporter booted: read as epoch seconds they would put the flow in 1970."""
    res = parse_v5(_datagram([_record(first=58_000, last=59_500)], sys_uptime=60_000, unix_secs=1_767_000_000))
    assert len(res.flows) == 1 and res.unmapped == []
    f = res.flows[0]
    assert (f["src_ip"], f["dst_ip"], f["src_port"], f["dst_port"]) == ("10.0.0.5", "10.0.0.9", 40001, 445)
    assert f["first_seen"] == 1_767_000_000 - 2.0, "2 s before the export, because uptime is 2000 ms past First"
    assert f["last_seen"] == 1_767_000_000 - 0.5
    assert f["first_seen"] < f["last_seen"]
    assert (f["packets_fwd"], f["bytes_fwd"], f["proto"], f["origin"]) == (10, 1200, "tcp", "netflow")


def test_the_flags_say_what_can_honestly_be_said_about_the_connection():
    syn_only = parse_v5(_datagram([_record(flags=0x02)])).flows[0]
    assert syn_only["state"] == "attempt", "a bare SYN with no acknowledgement is an unanswered attempt"
    established = parse_v5(_datagram([_record(flags=0x12)])).flows[0]
    assert established["state"] == "established"
    reset = parse_v5(_datagram([_record(flags=0x14)])).flows[0]
    assert reset["state"] == "reset"
    udp = parse_v5(_datagram([_record(flags=0, proto=17)])).flows[0]
    assert udp["state"] == "" and udp["proto"] == "udp", "a UDP record has no connection state to report"


def test_parse_v5_refuses_another_version_rather_than_misreading_it():
    """v9 and IPFIX are read now, but not here: the v5 parser must still refuse them rather than misread them."""
    for version in (9, 10, 7):
        res = parse_v5(_datagram([_record()], version=version))
        assert res.flows == [], f"v{version} must not be parsed as v5"
        assert res.counts["unmapped_by_reason"] == {f"unsupported_version:{version}": 1}, res.counts
        assert "parse_any" in res.unmapped[0]["raw"], "the reason says where that version is read"


def test_a_truncated_datagram_is_read_as_far_as_it_goes_and_says_so():
    full = _datagram([_record(), _record()])
    res = parse_v5(full[:-20])
    assert res.counts["unmapped_by_reason"].get("truncated_datagram") == 1
    assert len(res.flows) == 1, "the records that are there are still read"


def test_a_record_with_no_address_is_kept_with_a_reason_and_the_others_still_parse():
    res = parse_v5(_datagram([_record(src="0.0.0.0"), _record(dport=80)]))
    assert len(res.flows) == 1 and res.flows[0]["dst_port"] == 80
    assert res.counts["unmapped_by_reason"] == {"no_source_or_destination_ip": 1}
    assert res.counts["flows"] + res.counts["unmapped"] == res.counts["lines"]


def test_a_short_datagram_is_not_guessed_at():
    res = parse_v5(b"\x00\x05\x00\x01")
    assert res.flows == [] and res.counts["unmapped_by_reason"] == {"short_datagram": 1}


def test_the_capture_source_list_accepts_a_collector_and_still_refuses_nonsense(server):
    """netflow/sflow are capture sources now; the CHECK still refuses anything that is not a source at all."""
    import sqlite3

    import pytest

    db = server.app.state.svc.db
    pid = db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
    db.execute("INSERT INTO capture_sessions(project_id,source,name,status,created_at) VALUES (?,?,?,?,?)",
               (pid, "netflow", "collector", "uploaded", 0))
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO capture_sessions(project_id,source,name,status,created_at) VALUES (?,?,?,?,?)",
                   (pid, "not_a_source", "x", "uploaded", 0))
