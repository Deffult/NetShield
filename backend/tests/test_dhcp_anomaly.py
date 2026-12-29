"""NS-R025 rogue DHCP server and NS-R026 starvation / rapid lease change.

The DHCP payloads here are built byte for byte and pushed through the real parser, so these tests cover the parse as well
as the rules: a message is a BOOTP fixed header (240 bytes) with the DHCP magic cookie and options behind it.

Every must-catch has a must-not-flag beside it, chosen so that a broken rule fails a specific one: a healthy
DISCOVER/OFFER/REQUEST/ACK cycle (one server, four messages), two servers answering *different* transactions (an HA
pair, which a naive "two servers on the wire" check flags), a handful of clients (which a starvation check without a
threshold flags), and one client renewing one address (which a lease-change check without a distinct-address count flags).
"""
from __future__ import annotations

import struct

import pytest

from app.detection.context import AnalysisContext
from app.detection.engine import run_detection
from app.processing.parser import parse_frame
from app.processing.pcapio import RawPacket
from app.processing.protocol_metadata import parse_dhcp
from app.testdata import generator as g

ROGUE = "NS-R025"
STARVE = "NS-R026"
T0 = 1_700_000_000.0
CLIENT_MAC = "02:00:00:00:00:aa"


def dhcp_payload(msg_type: int, xid: int, *, op: int = 1, chaddr: str = CLIENT_MAC, server_id: str | None = None,
                 requested_ip: str | None = None, yiaddr: str = "0.0.0.0", lease: int = 3600) -> bytes:
    """A DHCP message: fixed header, magic cookie, then the options these rules read."""
    mac = bytes(int(x, 16) for x in chaddr.split(":"))
    hdr = struct.pack("!BBBBIHH", op, 1, 6, 0, xid, 0, 0)
    hdr += b"\x00" * 4  # ciaddr
    hdr += bytes(int(x) for x in yiaddr.split("."))
    hdr += b"\x00" * 4  # siaddr
    hdr += b"\x00" * 4  # giaddr
    hdr += mac + b"\x00" * 10  # chaddr (16 bytes, 6 used)
    hdr += b"\x00" * 64  # sname
    hdr += b"\x00" * 128  # file
    assert len(hdr) == 236
    opts = b"\x63\x82\x53\x63" + bytes([53, 1, msg_type])
    if server_id:
        opts += bytes([54, 4]) + bytes(int(x) for x in server_id.split("."))
    if requested_ip:
        opts += bytes([50, 4]) + bytes(int(x) for x in requested_ip.split("."))
    opts += bytes([51, 4]) + struct.pack("!I", lease)
    opts += b"\xff"
    return hdr + opts


def frame(ts: float, src: str, dst: str, sport: int, dport: int, payload: bytes, src_mac: str = CLIENT_MAC) -> RawPacket:
    data = g.eth(src_mac, "ff:ff:ff:ff:ff:ff", 0x0800, g.ipv4(src, dst, 17, g.udp(sport, dport, payload)))
    return RawPacket(ts=ts, linktype=1, data=data, orig_len=len(data))


def offer(ts: float, server: str, xid: int, *, yiaddr: str = "192.168.1.50", chaddr: str = CLIENT_MAC) -> RawPacket:
    """A server's OFFER: BOOTREPLY from port 67 to port 68."""
    return frame(ts, server, "255.255.255.255", 67, 68, dhcp_payload(2, xid, op=2, chaddr=chaddr, server_id=server, yiaddr=yiaddr))


def request(ts: float, xid: int, *, chaddr: str = CLIENT_MAC, requested_ip: str | None = None, src: str = "0.0.0.0",
            eth_mac: str | None = None) -> RawPacket:
    return frame(ts, src, "255.255.255.255", 68, 67, dhcp_payload(3, xid, chaddr=chaddr, requested_ip=requested_ip),
                 src_mac=eth_mac or chaddr)


def ack(ts: float, server: str, xid: int, *, yiaddr: str = "192.168.1.50") -> RawPacket:
    return frame(ts, server, "255.255.255.255", 67, 68, dhcp_payload(5, xid, op=2, server_id=server, yiaddr=yiaddr))


def nak(ts: float, server: str, xid: int, *, client: str = "192.168.1.50") -> RawPacket:
    return frame(ts, server, client, 67, 68, dhcp_payload(6, xid, op=2, server_id=server))


def context(frames: list[RawPacket]) -> AnalysisContext:
    ctx = AnalysisContext(window_seconds=10)
    for r in frames:
        pkt, _reason = parse_frame(r)
        assert pkt is not None
        ctx.add_packet(pkt)
    return ctx


def findings(frames: list[RawPacket], params: dict | None = None) -> list:
    """``params`` is ``{rule_id: {"params": {...}}}``, the shape run_detection takes."""
    det = run_detection(context(frames), params or {}, [])
    return [f for f in det.findings if f.rule_id in (ROGUE, STARVE)]


def by_rule(frames: list[RawPacket], rule: str, params: dict | None = None) -> list:
    return [f for f in findings(frames, params) if f.rule_id == rule]


# ---------------------------------------------------------------- the parse
def test_parse_reads_the_header_and_the_four_options():
    d = parse_dhcp(dhcp_payload(2, 0xDEADBEEF, op=2, server_id="192.168.1.1", requested_ip="192.168.1.77",
                                yiaddr="192.168.1.77", chaddr="02:00:00:00:00:aa"))
    assert d is not None
    assert (d["op"], d["xid"], d["msg_type"], d["msg_type_name"]) == (2, 0xDEADBEEF, 2, "OFFER")
    assert d["server_id"] == "192.168.1.1" and d["requested_ip"] == "192.168.1.77"
    assert d["chaddr"] == "02:00:00:00:00:aa" and d["yiaddr"] == "192.168.1.77" and d["lease_time"] == 3600


@pytest.mark.parametrize(
    "payload",
    [
        b"",  # nothing
        b"\x01" * 100,  # far too short for the fixed header
        b"\x01\x01\x06\x00" + b"\x00" * 236,  # right length, no magic cookie
        struct.pack("!BBBBIHH", 9, 1, 6, 0, 1, 0, 0) + b"\x00" * 228 + b"\x63\x82\x53\x63\xff",  # op 9, no msg type
        # a plain BOOTP packet: the right length and a message-type option, but no DHCP magic cookie
        struct.pack("!BBBBIHH", 1, 1, 6, 0, 1, 0, 0) + b"\x00" * 228 + bytes([53, 1, 2, 255]),
    ],
)
def test_parse_rejects_what_is_not_dhcp_without_raising(payload: bytes):
    assert parse_dhcp(payload) is None


def test_a_truncated_option_ends_the_parse_instead_of_raising():
    """Option 54 announces four bytes of server id and the payload stops after two."""
    body = dhcp_payload(2, 7, op=2, server_id="10.0.0.1")
    cut = body[: 240 + 3] + bytes([54, 4, 10, 0])  # message type, then a broken server-id option
    d = parse_dhcp(cut)
    assert d is not None and d["msg_type"] == 2 and d["server_id"] is None


def test_the_parser_attaches_dhcp_only_on_ports_67_and_68():
    ok, _ = parse_frame(offer(T0, "192.168.1.1", 1))
    assert ok is not None and ok.dhcp is not None and ok.dhcp["server_id"] == "192.168.1.1"
    junk, _ = parse_frame(frame(T0, "0.0.0.0", "255.255.255.255", 68, 67, b"not dhcp at all"))
    assert junk is not None and junk.dhcp is None and "dhcp_unparseable" in junk.warnings
    elsewhere, _ = parse_frame(frame(T0, "10.0.0.1", "10.0.0.2", 40000, 40001, dhcp_payload(2, 1, op=2)))
    assert elsewhere is not None and elsewhere.dhcp is None, "DHCP parsing must not run on unrelated UDP"


# ---------------------------------------------------------------- NS-R025 rogue server
def test_two_servers_answering_one_transaction_reports_the_second():
    fs = [offer(T0, "192.168.1.1", 42, yiaddr="192.168.1.50"), offer(T0 + 0.05, "192.168.1.66", 42, yiaddr="192.168.1.99")]
    found = by_rule(fs, ROGUE)
    assert len(found) == 1, f"expected the racing server to be reported, got {[f.src_ip for f in found]}"
    f = found[0]
    assert f.src_ip == "192.168.1.66" and f.entity == "dhcp-server:192.168.1.66"
    assert f.evidence["mode"] == "transaction conflict"
    assert f.evidence["competing_servers"] == ["192.168.1.1"]
    assert f.evidence["transactions"] == 1 and f.evidence["clients_offered"] == 1
    assert all(i["met"] for i in f.evidence["indicators"])
    assert f.evidence["not_checked"], "the finding must say what DHCP metadata cannot tell us"
    assert f.evidence["audit"], "a security-relevant decision must say who may change it and whether it is audited"


def test_a_healthy_discover_offer_request_ack_cycle_is_not_reported():
    fs = [
        request(T0, 7),  # DISCOVER arrives as a request-type message here; the rule only needs the OFFER side
        offer(T0 + 0.01, "192.168.1.1", 7),
        request(T0 + 0.02, 7, requested_ip="192.168.1.50"),
        ack(T0 + 0.03, "192.168.1.1", 7),
    ]
    assert by_rule(fs, ROGUE) == [], "one server answering its own transactions is not a rogue server"


def test_two_servers_answering_different_transactions_are_not_reported():
    """An HA pair: two servers, two clients, different transaction ids - no race."""
    fs = [
        offer(T0, "192.168.1.1", 100),
        offer(T0 + 1.0, "192.168.1.2", 200),
        offer(T0 + 2.0, "192.168.1.1", 300),
        offer(T0 + 3.0, "192.168.1.2", 400),
    ]
    assert by_rule(fs, ROGUE) == [], "two legitimate servers answering different clients were read as a rogue server"


def test_a_server_outside_the_known_list_is_reported():
    fs = [offer(T0, "192.168.1.1", 10), offer(T0 + 1, "192.168.1.99", 11)]
    found = by_rule(fs, ROGUE, {ROGUE: {"params": {"allow_servers": ["192.168.1.1"]}}})
    assert len(found) == 1 and found[0].src_ip == "192.168.1.99"
    assert found[0].evidence["mode"] == "known-servers list"


def test_servers_on_the_known_list_are_not_reported():
    fs = [offer(T0, "192.168.1.1", 10), offer(T0 + 1, "192.168.1.2", 11)]
    assert by_rule(fs, ROGUE, {ROGUE: {"params": {"allow_servers": ["192.168.1.1", "192.168.1.2"]}}}) == []


def test_a_conflict_where_both_servers_are_known_is_not_reported():
    """The same transaction answered twice by two servers the operator listed: still worth knowing, but not a rogue."""
    fs = [offer(T0, "192.168.1.1", 42), offer(T0 + 0.05, "192.168.1.2", 42)]
    assert by_rule(fs, ROGUE, {ROGUE: {"params": {"allow_servers": ["192.168.1.1", "192.168.1.2"]}}}) == []


# ---------------------------------------------------------------- NS-R026 starvation
def test_one_source_asking_under_many_client_macs_is_starvation():
    fs = [request(T0 + i * 0.1, 1000 + i, chaddr=f"02:00:00:00:01:{i:02x}", requested_ip=f"192.168.1.{i + 10}")
          for i in range(30)]
    found = [f for f in by_rule(fs, STARVE) if f.evidence["shape"] == "starvation"]
    assert len(found) == 1
    f = found[0]
    assert f.evidence["distinct_client_macs"] == 30 and f.evidence["source"] == "0.0.0.0"
    assert f.entity.startswith("mac:"), "the frame MAC is the closest thing to an identity here"
    assert f.evidence["not_checked"]


def test_a_few_clients_are_not_starvation():
    fs = [request(T0 + i, 2000 + i, chaddr=f"02:00:00:00:02:{i:02x}", requested_ip=f"192.168.1.{i + 60}")
          for i in range(5)]
    assert by_rule(fs, STARVE) == [], "five clients getting addresses is a network doing its job"


def test_one_client_claiming_many_addresses_is_a_rapid_lease_change():
    fs = [request(T0 + i * 0.2, 3000 + i, requested_ip=f"192.168.1.{i + 100}") for i in range(12)]
    found = [f for f in by_rule(fs, STARVE) if f.evidence["shape"] == "rapid_lease_change"]
    assert len(found) == 1
    f = found[0]
    assert f.evidence["client_mac"] == CLIENT_MAC and f.evidence["distinct_addresses"] == 12
    assert f.evidence["indicators"][0]["met"] is True


def test_one_client_renewing_one_address_is_not_a_rapid_lease_change():
    fs = [request(T0 + i, 4000 + i, requested_ip="192.168.1.50") for i in range(20)]
    assert [f for f in by_rule(fs, STARVE) if f.evidence["shape"] == "rapid_lease_change"] == []


def test_a_nak_burst_to_one_client_is_reported():
    fs = [nak(T0 + i * 0.5, "192.168.1.1", 5000 + i) for i in range(20)]
    found = [f for f in by_rule(fs, STARVE) if f.evidence["shape"] == "nak_burst"]
    assert len(found) == 1 and found[0].evidence["naks"] == 20
    assert found[0].evidence["servers"] == ["192.168.1.1"]


def test_a_few_naks_are_not_a_burst():
    fs = [nak(T0 + i, "192.168.1.1", 6000 + i) for i in range(3)]
    assert by_rule(fs, STARVE) == []


# ---------------------------------------------------------------- capability
def test_a_flow_only_source_skips_both_rules_and_says_why():
    ctx = context([offer(T0, "192.168.1.1", 42), offer(T0 + 0.05, "192.168.1.66", 42)])
    ctx.capabilities = {"flows"}  # what a Suricata or Zeek import carries
    det = run_detection(ctx, {}, [])
    assert ROGUE in det.rule_skipped and STARVE in det.rule_skipped
    assert "dhcp" in det.rule_skipped[ROGUE]
    assert [f for f in det.findings if f.rule_id in (ROGUE, STARVE)] == []
