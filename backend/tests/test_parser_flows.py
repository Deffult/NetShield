"""Parser, normaliser, PCAP/PCAPNG reader and flow extraction tests."""
from __future__ import annotations

import struct
from pathlib import Path

import pytest

from app.processing.flow_extractor import ACK, FIN, RST, SYN, FlowTable
from app.processing.normalizer import Packet, ip_scope, ip_to_str
from app.processing.parser import ParseStats, parse_frame, parse_stream
from app.processing.pcapio import CaptureFormatError, PcapWriter, RawPacket, ReaderStats, read_packets, sniff
from app.processing.protocol_metadata import parse_dns
from app.testdata import generator as g


def eth_ip_tcp(src="10.0.0.1", dst="10.0.0.2", sp=1234, dp=80, flags=SYN, payload=b""):
    return g.eth("02:00:00:00:00:01", "02:00:00:00:00:02", 0x0800, g.ipv4(src, dst, 6, g.tcp(sp, dp, flags, payload=payload)))


def raw(data: bytes, ts: float = 1.0, lt: int = 1, orig: int | None = None) -> RawPacket:
    return RawPacket(ts=ts, linktype=lt, data=data, orig_len=orig or len(data))


# ---------------------------------------------------------------- parser fields
def test_parse_tcp_fields():
    p, reason = parse_frame(raw(eth_ip_tcp(flags=SYN | ACK)))
    assert reason is None and p is not None
    assert (p.proto, p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.ip_version) == ("TCP", "10.0.0.1", "10.0.0.2", 1234, 80, 4)
    assert p.tcp_flags == SYN | ACK and p.src_mac == "02:00:00:00:00:01"


def test_parse_udp_dns_query_metadata():
    msg = g.dns_msg(7, "Sub.Example.TEST", qtype=1)
    frame = g.eth("02:00:00:00:00:01", "02:00:00:00:00:02", 0x0800, g.ipv4("10.0.0.1", "10.0.0.53", 17, g.udp(40000, 53, msg)))
    p, _ = parse_frame(raw(frame))
    assert p is not None and p.proto == "UDP" and p.dns is not None
    assert p.dns["qname"] == "sub.example.test" and p.dns["qr"] is False and p.dns["qtype"] == 1


def test_parse_dns_nxdomain_response():
    d = parse_dns(g.dns_msg(1, "a.b.test", response=True, rcode=3))
    assert d and d["qr"] is True and d["rcode"] == 3


def test_parse_arp():
    frame = g.eth("02:00:00:00:00:09", "ff:ff:ff:ff:ff:ff", 0x0806, g.arp(1, "02:00:00:00:00:09", "10.0.0.9", "00:00:00:00:00:00", "10.0.0.1"))
    p, _ = parse_frame(raw(frame))
    assert p and p.proto == "ARP" and p.arp == {"op": 1, "sender_mac": "02:00:00:00:00:09", "sender_ip": "10.0.0.9", "target_mac": "00:00:00:00:00:00", "target_ip": "10.0.0.1"}


def test_parse_icmp():
    frame = g.eth("02:00:00:00:00:01", "02:00:00:00:00:02", 0x0800, g.ipv4("10.0.0.1", "10.0.0.2", 1, bytes([8, 0, 0, 0, 0, 1, 0, 1])))
    p, _ = parse_frame(raw(frame))
    assert p and p.proto == "ICMP" and p.icmp_type == 8


def test_parse_ipv6_tcp_with_vlan():
    src, dst = bytes(15) + b"\x01", bytes(15) + b"\x02"
    l4 = g.tcp(5000, 443, SYN)
    ip6 = struct.pack("!IHBB16s16s", 6 << 28, len(l4), 6, 64, src, dst) + l4
    frame = bytes(6) + bytes(6) + struct.pack("!HHH", 0x8100, 5, 0x86DD) + ip6
    p, reason = parse_frame(raw(frame))
    assert reason is None and p and p.ip_version == 6 and p.src_ip == "::1" and p.dst_ip == "::2" and p.dst_port == 443


def test_parse_linux_sll_and_raw_and_null_linktypes():
    ip = g.ipv4("10.0.0.1", "10.0.0.2", 6, g.tcp(1, 2, SYN))
    sll = struct.pack("!HHH8sH", 0, 1, 6, b"\x02\0\0\0\0\x01\0\0", 0x0800) + ip
    assert parse_frame(raw(sll, lt=113))[0].src_ip == "10.0.0.1"  # type: ignore[union-attr]
    assert parse_frame(raw(ip, lt=101))[0].dst_ip == "10.0.0.2"  # type: ignore[union-attr]
    assert parse_frame(raw(struct.pack("<I", 2) + ip, lt=0))[0].proto == "TCP"  # type: ignore[union-attr]


# ---------------------------------------------------------------- malformed input never raises
@pytest.mark.parametrize("data,reason", [
    (b"", "short_ethernet"), (b"\x00" * 13, "short_ethernet"),
    (bytes(12) + b"\x08\x00" + b"\x45\x00", "short_ipv4"),
    (bytes(12) + b"\x08\x00" + b"\x65" + bytes(30), "bad_ipv4_version"),
    (bytes(12) + b"\x08\x06" + bytes(10), "short_arp"),
    (bytes(12) + b"\x86\xdd" + bytes(10), "short_ipv6"),
])
def test_malformed_frames_are_rejected_not_raised(data, reason):
    p, r = parse_frame(raw(data))
    assert p is None and r == reason


def test_truncated_tcp_yields_warning_not_crash():
    full = eth_ip_tcp()
    p, _ = parse_frame(raw(full[:14 + 20 + 6]))  # IP header ok, TCP header cut
    assert p is not None
    assert "truncated_tcp" in p.warnings and "ipv4_truncated" in p.warnings


def test_snaplen_truncated_capture_does_not_warn():
    full = eth_ip_tcp(payload=bytes(500))
    p, _ = parse_frame(raw(full[:14 + 20 + 20], orig=len(full)))
    assert p is not None and not p.warnings


def test_unsupported_linktype_counted():
    st = ParseStats()
    out = list(parse_stream([raw(b"abc", lt=147)], st))
    assert out == [] and st.unsupported_linktype == 1 and st.malformed == 1


def test_random_bytes_fuzz_never_raises():
    import random

    rng = random.Random(5)
    for _ in range(3000):
        data = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 120)))
        for lt in (1, 113, 101, 0, 228, 229, 9999):
            parse_frame(raw(data, lt=lt))  # must return, never raise


def test_dns_compression_pointer_loop_is_safe():
    msg = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)  # pointer to itself
    assert parse_dns(msg) is None


def test_duplicate_packets_suppressed_only_when_close_in_time():
    f = eth_ip_tcp()
    st = ParseStats()
    out = list(parse_stream([raw(f, 1.0), raw(f, 1.0004), raw(f, 5.0)], st))
    assert len(out) == 2 and st.duplicates == 1


# ---------------------------------------------------------------- normalisation
def test_ip_normalisation_and_scope():
    assert ip_to_str(bytes(15) + b"\x01") == "::1"
    assert ip_to_str(bytes([192, 168, 1, 5])) == "192.168.1.5"
    assert ip_scope("192.168.1.5") == "internal" and ip_scope("8.8.8.8") == "external" and ip_scope("224.0.0.251") == "multicast"
    assert ip_scope("fe80::1") == "internal" and ip_scope("255.255.255.255") == "broadcast"


# ---------------------------------------------------------------- pcap / pcapng IO
def test_pcap_roundtrip(tmp_path: Path):
    p = tmp_path / "a.pcap"
    with PcapWriter(str(p)) as w:
        w.write(100.5, b"abcd")
        w.write(101.25, b"efghij", orig_len=60)
    st = ReaderStats()
    pk = list(read_packets(str(p), st))
    assert st.format == "pcap" and [x.data for x in pk] == [b"abcd", b"efghij"]
    assert pk[0].ts == pytest.approx(100.5) and pk[1].orig_len == 60


def _pcapng(blocks: list[bytes]) -> bytes:
    return b"".join(blocks)


def _blk(btype: int, body: bytes) -> bytes:
    pad = (-len(body)) % 4
    total = 12 + len(body) + pad
    return struct.pack("<II", btype, total) + body + b"\0" * pad + struct.pack("<I", total)


def test_pcapng_reader(tmp_path: Path):
    shb = _blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _blk(1, struct.pack("<HHI", 1, 0, 65535))
    ts = 1_700_000_000_500_000
    epb = _blk(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, 5, 5) + b"hello")
    p = tmp_path / "a.pcapng"
    p.write_bytes(_pcapng([shb, idb, epb, epb]))
    st = ReaderStats()
    pk = list(read_packets(str(p), st))
    assert sniff(str(p)) == "pcapng" and len(pk) == 2 and pk[0].data == b"hello" and pk[0].ts == pytest.approx(1_700_000_000.5)


@pytest.mark.parametrize("content,msg", [(b"", "empty"), (b"AB", "short"), (b"NOTAPCAPFILE" * 4, "unrecognised")])
def test_invalid_capture_files_rejected(tmp_path: Path, content: bytes, msg: str):
    p = tmp_path / "bad.pcap"
    p.write_bytes(content)
    with pytest.raises(CaptureFormatError, match=msg):
        list(read_packets(str(p)))


def test_truncated_pcap_tail_is_reported_not_fatal(tmp_path: Path):
    p = tmp_path / "t.pcap"
    with PcapWriter(str(p)) as w:
        for i in range(5):
            w.write(i, b"x" * 40)
    data = p.read_bytes()
    p.write_bytes(data[:-17])  # chop the last record
    st = ReaderStats()
    assert len(list(read_packets(str(p), st))) == 4 and st.truncated_tail


def test_absurd_record_length_stops_stream(tmp_path: Path):
    p = tmp_path / "t.pcap"
    with PcapWriter(str(p)) as w:
        w.write(1, b"a" * 20)
    with open(p, "ab") as f:
        f.write(struct.pack("<IIII", 1, 0, 0x7FFFFFF0, 0x7FFFFFF0))
    st = ReaderStats()
    assert len(list(read_packets(str(p), st))) == 1 and st.bad_records == 1


# ---------------------------------------------------------------- flows
def pkt(ts, src, dst, sp, dp, flags=0, proto="TCP", length=60, dns=None):
    return Packet(ts=ts, length=length, proto=proto, ip_version=4, src_ip=src, dst_ip=dst, src_port=sp, dst_port=dp, tcp_flags=flags, dns=dns)


def run_flows(packets, **kw):
    out = []
    t = FlowTable(out.append, **kw)
    for p in packets:
        t.add(p)
    t.flush()
    return out, t


def test_bidirectional_flow_and_initiator_direction():
    fl, _ = run_flows([pkt(1, "a", "b", 5000, 80, SYN), pkt(1.1, "b", "a", 80, 5000, SYN | ACK), pkt(1.2, "a", "b", 5000, 80, ACK, length=100)])
    assert len(fl) == 1
    f = fl[0]
    assert (f.src_ip, f.dst_ip, f.src_port, f.dst_port) == ("a", "b", 5000, 80)
    assert (f.packets_fwd, f.packets_rev, f.bytes_fwd, f.bytes_rev) == (2, 1, 160, 60)
    assert f.state == "established" and f.duration == pytest.approx(0.2)
    assert f.tcp_flags == "AS" or f.tcp_flags == "SA", f.tcp_flags
    assert set(f.tcp_flags) == {"S", "A"}


def test_flow_states():
    unanswered, _ = run_flows([pkt(1, "a", "b", 1, 22, SYN)])
    rejected, _ = run_flows([pkt(1, "a", "b", 1, 22, SYN), pkt(1.1, "b", "a", 22, 1, RST | ACK)])
    closed, _ = run_flows([pkt(1, "a", "b", 1, 22, SYN), pkt(1.1, "b", "a", 22, 1, SYN | ACK), pkt(2, "a", "b", 1, 22, FIN | ACK), pkt(2.1, "b", "a", 22, 1, FIN | ACK)])
    assert unanswered[0].state == "attempt" and unanswered[0].failed
    assert rejected[0].state == "rejected" and rejected[0].failed
    assert closed[0].state == "closed" and not closed[0].failed


def test_idle_timeout_splits_flow_and_syn_after_fin_starts_new_flow():
    fl, _ = run_flows([pkt(1, "a", "b", 1, 2, 0, "UDP"), pkt(500, "a", "b", 1, 2, 0, "UDP")], idle_timeout=60)
    assert len(fl) == 2
    fin = [pkt(1, "a", "b", 1, 80, SYN), pkt(1.1, "b", "a", 80, 1, SYN | ACK), pkt(2, "a", "b", 1, 80, FIN | ACK), pkt(2.1, "b", "a", 80, 1, FIN | ACK), pkt(3, "a", "b", 1, 80, SYN)]
    fl2, _ = run_flows(fin)
    assert len(fl2) == 2


def test_flow_table_memory_is_bounded():
    pk = [pkt(i * 0.001, "a", "b", 1000 + i, 80, SYN) for i in range(500)]
    out, t = run_flows(pk, max_flows=50, idle_timeout=10_000)
    assert len(out) == 500 and t.evicted == 450  # every flow still emitted; table never exceeded the cap


def test_dns_query_counted_on_flow():
    q = {"qr": False, "qname": "x.test", "qtype": 1, "rcode": 0}
    fl, _ = run_flows([pkt(1, "a", "r", 4000, 53, 0, "UDP", dns=q), pkt(1.01, "r", "a", 53, 4000, 0, "UDP", dns={**q, "qr": True})])
    assert fl[0].dns_queries == 1 and fl[0].app == "DNS" and fl[0].state == "bidirectional"


def test_generated_pcap_end_to_end_parse_has_no_malformed(scenario_dir: Path):
    st = ParseStats()
    pk = list(parse_stream(read_packets(str(scenario_dir / "02_port_scan.pcap")), st))
    assert st.malformed == 0 and st.total == len(pk) > 5000
