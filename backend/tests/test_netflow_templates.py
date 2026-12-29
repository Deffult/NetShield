"""NetFlow v9 and IPFIX: templates are state, so what is remembered, refused and forgotten is the whole test.

The datagrams here are built byte by byte with struct, because the point is the wire format: a template arrives in one
datagram and the records that use it arrive in another, and a parser that guesses instead of remembering gets it wrong
in ways that look like real traffic.
"""
from __future__ import annotations

import socket
import struct
import time

import pytest

from app.collectors.netflow import Template, TemplateCache, parse_any, parse_ipfix, parse_v9

from conftest import ADMIN_PASSWORD  # noqa: F401 - the shared fixture signs in as this administrator

pytestmark = pytest.mark.auth
A = "/api/v1"
UNIX = 1_767_000_000
UPTIME = 60_000
EXPORTER = "192.0.2.10"

# a v9 flow template: src, dst, sport, dport, proto, packets, bytes, first, last, tcp_flags
V9_FLOW_FIELDS = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (2, 4), (1, 4), (22, 4), (21, 4), (6, 1)]
V9_FLOW_LEN = sum(length for _t, length in V9_FLOW_FIELDS)


def _addr(ip: str) -> bytes:
    return bytes(int(x) for x in ip.split("."))


def v9_header(count: int, *, source_id: int = 7, uptime: int = UPTIME, unix_secs: int = UNIX) -> bytes:
    return struct.pack("!HHIIII", 9, count, uptime, unix_secs, 1, source_id)


def v9_template(template_id: int, fields: list[tuple[int, int]], *, options: bool = False,
                scope_len: int = 0, option_len: int = 0) -> bytes:
    body = struct.pack("!HH", template_id, len(fields)) if not options else \
        struct.pack("!HHH", template_id, scope_len, option_len)
    body += b"".join(struct.pack("!HH", t, length) for t, length in fields)
    return struct.pack("!HH", 1 if options else 0, 4 + len(body)) + body


def v9_data(template_id: int, records: list[bytes]) -> bytes:
    body = b"".join(records)
    return struct.pack("!HH", template_id, 4 + len(body)) + body


def v9_record(*, src="10.0.0.5", dst="10.0.0.9", sport=40001, dport=445, proto=6, packets=10, octets=1200,
              first=58_000, last=59_500, flags=0x1A) -> bytes:
    return (_addr(src) + _addr(dst) + struct.pack("!HH", sport, dport) + struct.pack("!B", proto)
            + struct.pack("!I", packets) + struct.pack("!I", octets) + struct.pack("!I", first)
            + struct.pack("!I", last) + struct.pack("!B", flags))


def test_a_v9_template_then_a_data_record_becomes_a_flow_on_the_exporters_clock():
    cache = TemplateCache()
    res = parse_v9(v9_header(1) + v9_template(256, V9_FLOW_FIELDS), cache, EXPORTER)
    assert res.flows == [] and res.unmapped == [] and cache.status()["templates"] == 1
    res = parse_v9(v9_header(1) + v9_data(256, [v9_record()]), cache, EXPORTER)
    assert res.unmapped == [] and len(res.flows) == 1
    f = res.flows[0]
    assert (f["src_ip"], f["dst_ip"], f["src_port"], f["dst_port"], f["proto"]) == ("10.0.0.5", "10.0.0.9", 40001, 445, "tcp")
    assert (f["packets_fwd"], f["bytes_fwd"], f["origin"]) == (10, 1200, "netflow")
    # First/Last are milliseconds since the exporter booted: 2000 ms and 500 ms before the export time
    assert f["first_seen"] == UNIX - 2.0 and f["last_seen"] == UNIX - 0.5


def test_data_that_arrives_before_its_template_is_refused_and_works_once_the_template_does():
    cache = TemplateCache()
    early = parse_v9(v9_header(1) + v9_data(256, [v9_record()]), cache, EXPORTER)
    assert early.flows == [] and early.unmapped[0]["reason"] == "unknown_template"
    assert "arrived before its template" in early.unmapped[0]["raw"]
    parse_v9(v9_header(1) + v9_template(256, V9_FLOW_FIELDS), cache, EXPORTER)
    late = parse_v9(v9_header(1) + v9_data(256, [v9_record()]), cache, EXPORTER)
    assert len(late.flows) == 1, "the same datagram decodes once the template is known"


def test_a_redefined_template_is_used_for_the_next_record_not_the_first_one():
    cache = TemplateCache()
    parse_v9(v9_header(1) + v9_template(300, [(8, 4), (12, 4), (2, 4), (1, 4), (22, 4), (21, 4)]), cache, EXPORTER)
    first = parse_v9(v9_header(1) + v9_data(300, [_addr("10.0.0.1") + _addr("10.0.0.2") + struct.pack("!I", 3)
                                                  + struct.pack("!I", 300) + struct.pack("!II", 58_000, 59_000)]),
                     cache, EXPORTER)
    assert first.flows[0]["packets_fwd"] == 3 and first.flows[0]["src_port"] is None
    parse_v9(v9_header(1) + v9_template(300, [(8, 4), (12, 4), (7, 2), (2, 4), (1, 4), (22, 4), (21, 4)]), cache, EXPORTER)
    second = parse_v9(v9_header(1) + v9_data(300, [_addr("10.0.0.1") + _addr("10.0.0.2") + struct.pack("!H", 1234)
                                                   + struct.pack("!I", 4) + struct.pack("!I", 400)
                                                   + struct.pack("!II", 58_000, 59_000)]), cache, EXPORTER)
    assert second.flows[0]["src_port"] == 1234 and cache.status()["redefined"] == 1


def test_an_unknown_field_is_skipped_by_its_declared_length_rather_than_misread():
    """A vendor field this build does not know must cost exactly its length, not shift every field after it."""
    cache = TemplateCache()
    fields = [(8, 4), (999, 8), (12, 4), (7, 2), (11, 2), (4, 1), (2, 4), (1, 4), (22, 4), (21, 4)]
    parse_v9(v9_header(1) + v9_template(400, fields), cache, EXPORTER)
    record = (_addr("10.0.0.5") + b"\xde\xad\xbe\xef" * 2 + _addr("10.0.0.9") + struct.pack("!HH", 40001, 445)
              + struct.pack("!B", 6) + struct.pack("!I", 10) + struct.pack("!I", 1200) + struct.pack("!II", 58_000, 59_500))
    res = parse_v9(v9_header(1) + v9_data(400, [record]), cache, EXPORTER)
    f = res.flows[0]
    assert (f["src_ip"], f["dst_ip"], f["src_port"], f["dst_port"], f["packets_fwd"]) == ("10.0.0.5", "10.0.0.9", 40001, 445, 10)


def test_a_truncated_set_is_counted_rather_than_read_past_its_end():
    cache = TemplateCache()
    parse_v9(v9_header(1) + v9_template(256, V9_FLOW_FIELDS), cache, EXPORTER)
    datagram = v9_header(1) + v9_data(256, [v9_record()])
    res = parse_v9(datagram[:-6], cache, EXPORTER)
    assert any(u["reason"] == "truncated_set" for u in res.unmapped), res.unmapped
    assert res.flows == []


def test_one_exporters_template_is_never_used_to_read_anothers_data():
    cache = TemplateCache()
    parse_v9(v9_header(1) + v9_template(256, V9_FLOW_FIELDS), cache, "192.0.2.10")
    res = parse_v9(v9_header(1) + v9_data(256, [v9_record()]), cache, "192.0.2.99")
    assert res.flows == [] and res.unmapped[0]["reason"] == "unknown_template"
    other_source = parse_v9(v9_header(1, source_id=99) + v9_data(256, [v9_record()]), cache, "192.0.2.10")
    assert other_source.flows == [] and other_source.unmapped[0]["reason"] == "unknown_template"


def test_the_sampling_interval_is_recorded_on_the_flow_and_never_multiplied_into_the_counters():
    cache = TemplateCache()
    # options template: one scope field (system) and one option field: SAMPLING_INTERVAL (34)
    parse_v9(v9_header(1) + v9_template(500, [(1, 4), (34, 4)], options=True, scope_len=4, option_len=4), cache, EXPORTER)
    parse_v9(v9_header(1) + v9_data(500, [struct.pack("!II", 0, 100)]), cache, EXPORTER)
    assert cache.sampling(EXPORTER, 7) == 100
    parse_v9(v9_header(1) + v9_template(256, V9_FLOW_FIELDS), cache, EXPORTER)
    flow = parse_v9(v9_header(1) + v9_data(256, [v9_record(packets=5, octets=500)]), cache, EXPORTER).flows[0]
    assert flow["sampling_interval"] == 100
    assert (flow["packets_fwd"], flow["bytes_fwd"]) == (5, 500), "a sampled count is recorded, not inflated"


def test_the_cache_is_bounded_and_forgets_a_template_after_its_ttl():
    cache = TemplateCache(max_templates=2, ttl_seconds=10)
    now = 1000.0
    for template_id in (256, 257, 258):
        cache.put(EXPORTER, 7, template_id, Template([(8, 4)]), now=now)
    assert cache.status()["templates"] == 2 and cache.status()["evicted"] >= 1
    cache.put(EXPORTER, 7, 259, Template([(8, 4)]), now=now)
    assert cache.get(EXPORTER, 7, 259, now=now + 11) is None, "a template older than the ttl is forgotten"
    assert cache.status()["expired"] == 1


# ------------------------------------------------------------------ IPFIX
def ipfix_header(length: int, *, domain: int = 42, export_time: int = UNIX) -> bytes:
    return struct.pack("!HHIII", 10, length, export_time, 1, domain)


def ipfix_set(set_id: int, body: bytes) -> bytes:
    return struct.pack("!HH", set_id, 4 + len(body)) + body


def ipfix_template(template_id: int, fields: list[tuple[int, int, int]]) -> bytes:
    """fields: (type, length, enterprise_number) - a non-zero enterprise sets the top bit and appends the number."""
    body = struct.pack("!HH", template_id, len(fields))
    for field_type, length, enterprise in fields:
        if enterprise:
            body += struct.pack("!HH", field_type | 0x8000, length) + struct.pack("!I", enterprise)
        else:
            body += struct.pack("!HH", field_type, length)
    return ipfix_set(2, body)


def ipfix_datagram(*sets: bytes, domain: int = 42) -> bytes:
    body = b"".join(sets)
    return ipfix_header(16 + len(body), domain=domain) + body


def test_ipfix_decodes_a_template_with_an_enterprise_field_and_absolute_milliseconds():
    cache = TemplateCache()
    fields = [(8, 4, 0), (12, 4, 0), (7, 2, 0), (11, 2, 0), (4, 1, 0), (2, 8, 0), (1, 8, 0),
              (152, 8, 0), (153, 8, 0), (6, 1, 0), (40000, 4, 29305)]  # a vendor field: skipped by its length
    parse_ipfix(ipfix_datagram(ipfix_template(256, fields)), cache, EXPORTER)
    record = (_addr("10.1.0.5") + _addr("10.1.0.9") + struct.pack("!HH", 50000, 443) + struct.pack("!B", 6)
              + struct.pack("!Q", 7) + struct.pack("!Q", 7000)
              + struct.pack("!Q", (UNIX + 1) * 1000) + struct.pack("!Q", (UNIX + 2) * 1000)
              + struct.pack("!B", 0x1A) + b"\x00\x00\x00\x01")
    res = parse_ipfix(ipfix_datagram(ipfix_set(256, record)), cache, EXPORTER)
    assert res.unmapped == [] and len(res.flows) == 1
    f = res.flows[0]
    assert (f["src_ip"], f["dst_ip"], f["src_port"], f["dst_port"], f["origin"]) == ("10.1.0.5", "10.1.0.9", 50000, 443, "ipfix")
    assert f["first_seen"] == UNIX + 1 and f["last_seen"] == UNIX + 2
    assert (f["packets_fwd"], f["bytes_fwd"]) == (7, 7000)


def test_ipfix_data_before_its_template_is_refused_and_a_length_mismatch_is_counted():
    cache = TemplateCache()
    res = parse_ipfix(ipfix_datagram(ipfix_set(256, b"\x00" * 16)), cache, EXPORTER)
    assert res.flows == [] and res.unmapped[0]["reason"] == "unknown_template"
    parse_ipfix(ipfix_datagram(ipfix_template(256, [(8, 4, 0), (12, 4, 0), (150, 4, 0), (151, 4, 0)])), cache, EXPORTER)
    good = ipfix_datagram(ipfix_set(256, _addr("10.2.0.1") + _addr("10.2.0.2") + struct.pack("!II", UNIX, UNIX + 1)))
    # a header that claims more bytes than arrived, over a set that is itself complete
    mismatched = ipfix_header(len(good) + 40, domain=42) + good[16:]
    res = parse_ipfix(mismatched, cache, EXPORTER)
    assert any(u["reason"] == "length_mismatch" for u in res.unmapped), res.unmapped
    # what arrived is still read: the mismatch is reported, not a reason to throw the datagram away
    assert len(res.flows) == 1 and res.flows[0]["src_ip"] == "10.2.0.1"
    # and a set that is itself cut short is refused rather than half-read
    cut = parse_ipfix(good[:-4], cache, EXPORTER)
    assert cut.flows == [] and cut.unmapped[-1]["reason"] == "truncated_set"


def test_a_record_with_no_absolute_time_field_is_refused_rather_than_stamped_with_now():
    cache = TemplateCache()
    parse_ipfix(ipfix_datagram(ipfix_template(256, [(8, 4, 0), (12, 4, 0), (2, 4, 0)])), cache, EXPORTER)
    res = parse_ipfix(ipfix_datagram(ipfix_set(256, _addr("10.3.0.1") + _addr("10.3.0.2") + struct.pack("!I", 1))),
                      cache, EXPORTER)
    assert res.flows == [] and res.unmapped[0]["reason"] == "no_timestamp"


def test_parse_any_reads_each_version_and_refuses_the_ones_it_cannot():
    cache = TemplateCache()
    assert parse_any(v9_header(1) + v9_template(256, V9_FLOW_FIELDS), cache, EXPORTER).unmapped == []
    res = parse_any(struct.pack("!HH", 7, 0) + b"\x00" * 20, cache, EXPORTER)
    assert res.unmapped[0]["reason"] == "unsupported_version:7"
    assert parse_any(b"\x00", cache, EXPORTER).unmapped[0]["reason"] == "short_datagram"


# ------------------------------------------------------------------ the listener, end to end
def test_the_listener_decodes_v9_over_a_real_socket_and_says_what_it_remembers(server):
    server.login("admin", ADMIN_PASSWORD)
    st, out, _ = server.request("PATCH", f"{A}/netflow/collector", {"enabled": True, "bind_host": "127.0.0.1", "port": 0})
    assert st == 200 and out["state"] == "listening", out
    port = out["bound_port"]

    def send(payload: bytes) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(payload, ("127.0.0.1", port))

    send(v9_header(1) + v9_template(256, V9_FLOW_FIELDS))
    send(v9_header(1) + v9_data(256, [v9_record()]))
    end = time.time() + 15
    while time.time() < end:
        _st, status, _ = server.request("GET", f"{A}/netflow/collector")
        if status["counters"]["v9_datagrams"] >= 2 and status["counters"]["flows"] >= 1:
            break
        time.sleep(0.05)
    assert status["counters"]["v9_datagrams"] >= 2 and status["counters"]["flows"] >= 1, status
    assert status["templates"]["templates"] >= 1 and status["templates"]["max_templates"] > 0, status
    assert "v9 and IPFIX" in status["note"]
