"""Zeek conn.log: the header declares the columns, and a file without one is refused rather than guessed at."""
from __future__ import annotations

import json
import time

from app.collectors.zeek_flows import parse_conn_log

A = "/api/v1"

HEADER = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tconn\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts\n#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tcount\tcount\n"


def _row(ts: float, sport: int, dport: int, state: str = "SF", ob: str = "100", rb: str = "200", op: str = "3", rp: str = "4",
         service: str = "http") -> str:
    return "\t".join([f"{ts:.6f}", "C1", "10.0.0.5", str(sport), "10.0.0.9", str(dport), "tcp", service, "0.5",
                      ob, rb, state, op, rp])


def test_the_column_order_comes_from_the_header_not_from_position():
    """Two logs with the same values in a different declared order must give the same flow."""
    normal = HEADER + _row(1000.0, 40001, 80) + "\n"
    swapped = ("#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\t"
               "conn_state\torig_bytes\tresp_bytes\torig_pkts\tresp_pkts\n"
               + "\t".join(["1000.000000", "C1", "10.0.0.5", "40001", "10.0.0.9", "80", "tcp", "http", "0.5", "SF",
                            "100", "200", "3", "4"]) + "\n")
    a, b = parse_conn_log(normal), parse_conn_log(swapped)
    assert a.flows and b.flows
    assert a.flows[0] == b.flows[0], "the same values in a different declared order are the same flow"
    assert a.flows[0]["bytes_fwd"] == 100 and a.flows[0]["bytes_rev"] == 200


def test_a_file_without_a_header_is_refused_rather_than_guessed():
    res = parse_conn_log(_row(1000.0, 40001, 80) + "\n")
    assert res.header_missing is True and res.flows == []
    assert "no #fields header" in res.header_note and "mislabel" in res.header_note


def test_the_fields_map_onto_the_flow_model_with_the_sensor_state_kept():
    res = parse_conn_log(HEADER + _row(1000.0, 40001, 445, state="SF", service="smb") + "\n")
    f = res.flows[0]
    assert (f["src_ip"], f["dst_ip"], f["src_port"], f["dst_port"]) == ("10.0.0.5", "10.0.0.9", 40001, 445)
    assert f["proto"] == "tcp" and f["app_proto"] == "smb" and f["origin"] == "zeek"
    assert f["first_seen"] == 1000.0 and f["last_seen"] == 1000.5, "duration is how long the connection lasted"
    assert (f["packets_fwd"], f["packets_rev"], f["bytes_fwd"], f["bytes_rev"]) == (3, 4, 100, 200)
    assert f["state"] == "established"


def test_an_unanswered_attempt_keeps_the_state_that_makes_it_a_scan():
    res = parse_conn_log(HEADER + _row(1000.0, 40001, 80, state="S0", ob="-", rb="-", op="1", rp="0") + "\n")
    f = res.flows[0]
    assert f["state"] == "new", "S0 is a connection attempt that got no reply"
    assert (f["packets_fwd"], f["packets_rev"], f["bytes_fwd"], f["bytes_rev"]) == (1, 0, 0, 0)
    assert res.missing_counters == 1, "a '-' counter is zero and counted, not invented"


def test_rows_that_cannot_be_mapped_are_kept_with_a_reason():
    text = (HEADER + _row(1000.0, 40001, 80) + "\n"
            + "1001.0\tC2\t10.0.0.5\t40002\t10.0.0.9\t81\ttcp\n"  # too few columns
            + "1002.0\tC3\t-\t40003\t10.0.0.9\t82\ttcp\thttp\t0.1\t1\t1\tSF\t1\t1\n"  # unset source address
            + "not-a-time\tC4\t10.0.0.5\t40004\t10.0.0.9\t83\ttcp\thttp\t0.1\t1\t1\tSF\t1\t1\n")
    res = parse_conn_log(text)
    assert len(res.flows) == 1
    assert res.counts["unmapped_by_reason"] == {"field_count_mismatch": 1, "no_source_or_destination_ip": 1,
                                                "no_timestamp": 1}, res.counts
    assert res.counts["flows"] + res.counts["unmapped"] == res.counts["lines"]


def test_a_zeek_import_through_the_api_is_a_capture_of_zeek_flows(server):
    """End to end: the same endpoint, the same analysis path, origin=zeek, and a scan the sensor saw is found."""
    now = time.time() - 60
    lines = [HEADER.rstrip("\n")]
    for i in range(40):
        lines.append(_row(now + i * 0.4, 40000 + i, 1000 + i, state="S0", ob="-", rb="-", op="1", rp="0", service="-"))
    lines.append("{not a conn.log row")
    st, out, _ = server.request("POST", f"{A}/captures/import-flows", {"source": "zeek", "text": "\n".join(lines)})
    assert st == 201, out
    assert out["source"] == "zeek" and out["counts"]["flows"] == 40
    assert out["counts"]["unmapped_by_reason"] == {"field_count_mismatch": 1}, out["counts"]
    job = server.wait_job(int(out["job_id"]))
    assert job["status"] == "completed", job
    db = server.app.state.svc.db
    cid = int(out["id"])
    assert {r["origin"] for r in db.query("SELECT origin FROM flows WHERE capture_id=?", (cid,))} == {"zeek"}
    assert db.scalar("SELECT COUNT(*) FROM findings WHERE capture_id=?", (cid,)) >= 1, "S0 probes on many ports are a scan"
    stats = json.loads(db.one("SELECT stats FROM capture_sessions WHERE id=?", (cid,))["stats"])
    assert "NS-R003" in stats["rule_coverage"]["skipped"]


def test_a_zeek_file_with_no_header_is_refused_by_the_api_with_the_reason(server):
    st, out, _ = server.request("POST", f"{A}/captures/import-flows",
                                {"source": "zeek", "text": _row(1000.0, 40001, 80) + "\n"})
    assert st == 422 and out["error"]["code"] == "missing_header", out
    assert "no #fields header" in out["error"]["message"]
