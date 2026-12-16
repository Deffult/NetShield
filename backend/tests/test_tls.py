"""TLS ClientHello parsing / JA3, the NS-R011 rule, the SNI indicator match and the fingerprint inventory."""
from __future__ import annotations

import random
import struct
from pathlib import Path

import pytest

from app.processing.tls import ja3_hash, parse_client_hello
from app.testdata.generator import TLS_PROFILES, client_hello

A = "/api/v1"


def build_hello(version: int, ciphers: list[int], exts: list[tuple[int, bytes]]) -> bytes:
    """Independent of the generator: assembles a ClientHello record byte by byte."""
    body = struct.pack("!H", version) + bytes(32) + b"\x00" + struct.pack("!H", 2 * len(ciphers)) + b"".join(struct.pack("!H", c) for c in ciphers) + b"\x01\x00"
    e = b"".join(struct.pack("!HH", t, len(d)) + d for t, d in exts)
    body += struct.pack("!H", len(e)) + e
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def test_published_ja3_example_vector():
    """The example in the JA3 README: its string hashes to ada70206e40642a3e4461f35503241d5, and a ClientHello with those fields must produce exactly that string."""
    s = "769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0"
    assert ja3_hash(s) == "ada70206e40642a3e4461f35503241d5"
    sni = b"example.test"
    h = build_hello(0x0301, [47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
                    [(0, struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni), (10, struct.pack("!H", 6) + struct.pack("!HHH", 23, 24, 25)), (11, b"\x01\x00")])
    r = parse_client_hello(h)
    assert r is not None and r["ja3_string"] == s and r["ja3"] == "ada70206e40642a3e4461f35503241d5" and r["sni"] == "example.test"


def test_grease_values_are_ignored_in_every_list():
    base = [0x1301, 0xC02B]
    ext = lambda curves: [(0x0A0A, b""), (10, struct.pack("!H", 2 * len(curves)) + b"".join(struct.pack("!H", c) for c in curves)), (0xFAFA, b"")]  # noqa: E731
    with_g = parse_client_hello(build_hello(0x0303, [0x0A0A] + base, ext([0x2A2A, 29, 23])))
    without = parse_client_hello(build_hello(0x0303, base, ext([29, 23])[1:2]))
    assert with_g and without and with_g["ja3"] == without["ja3"]


def test_generator_profiles_are_distinct_and_stable_across_random_fields():
    a1 = parse_client_hello(client_hello("browser_a", "x.test", random.Random(1)))
    a2 = parse_client_hello(client_hello("browser_a", "y.test", random.Random(2)))  # different random/session id and SNI: same client software
    b = parse_client_hello(client_hello("browser_b", "x.test", random.Random(1)))
    assert a1 and a2 and b and a1["ja3"] == a2["ja3"] != b["ja3"] and a1["sni"] == "x.test" and set(TLS_PROFILES) >= {"browser_a", "browser_b", "odd_tool"}


def test_malformed_and_truncated_input_never_raises_and_returns_none():
    good = client_hello("browser_a", "a.test", random.Random(3))
    for n in range(len(good)):
        r = parse_client_hello(good[:n])  # every truncation: either complete enough to parse or None, never an exception
        assert r is None or n >= 40
    rng = random.Random(7)
    for _ in range(3000):
        junk = bytearray(good)
        for _ in range(rng.randint(1, 6)):
            junk[rng.randrange(len(junk))] = rng.randrange(256)
        parse_client_hello(bytes(junk))
    for blob in (b"", b"\x16", b"\x16\x03\x01\x00\x00", b"\x17\x03\x03" + bytes(50), bytes(200)):
        assert parse_client_hello(blob) is None


def test_hostile_server_name_is_reduced_to_printable_text():
    sni = b"evil\x1b[31m\x00.test"
    h = build_hello(0x0303, [0x1301], [(0, struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni)])
    r = parse_client_hello(h)
    assert r and all(ch.isprintable() for ch in r["sni"]) and len(r["sni"]) <= 253


# ------------------------------------------------------------------ rules via the API
def _rule(server, params: dict):
    st, body, _ = server.request("PATCH", f"{A}/detection-rules/NS-R011", {"params": params})
    assert st == 200, body


def _reanalyze(server):
    cap = server.get(f"{A}/captures?page_size=5")[1]["items"][0]
    job = server.request("POST", f"{A}/analysis/{cap['id']}/start")[1]
    server.wait_job(job["id"] if "id" in job else job["job_id"])


def _r011(server):
    return [f for f in server.get(f"{A}/findings?page_size=200")[1]["items"] if f["rule_id"] == "NS-R011"]


def test_rare_fingerprint_is_a_low_severity_lead_and_shared_ones_are_not_flagged(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "19_tls_fingerprints.pcap")
    fs = _r011(server)
    assert [f["src_ip"] for f in fs] == ["192.168.1.15"] and fs[0]["severity"] == "low" and fs[0]["risk_score"] < 40
    d = server.get(f"{A}/findings/{fs[0]['id']}")[1]
    assert "not evidence of malware" in d["summary"] and d["evidence"]["metrics"]["hosts_using"] == 1 and d["evidence"]["metrics"]["tls_hosts"] == 6
    assert not [i for i in server.get(f"{A}/incidents?page_size=50")[1]["items"] if i["risk_score"] >= 40]  # a rare client alone never reaches an alerting band
    # thresholds are honoured: demand more TLS-speaking hosts than exist, or more handshakes than were made
    _rule(server, {"rare_min_devices": 7})
    _reanalyze(server)
    assert _r011(server) == []
    _rule(server, {"rare_min_devices": 5, "rare_min_handshakes": 9})
    _reanalyze(server)
    assert _r011(server) == []
    _rule(server, {"rare_min_handshakes": 5, "rare_enabled": False})
    _reanalyze(server)
    assert _r011(server) == []


def test_listed_bad_fingerprint_scores_well_above_a_merely_rare_one_and_is_flagged_in_the_inventory(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "20_benign_tls_shared.pcap")
    assert _r011(server) == []
    inv = server.get(f"{A}/tls/fingerprints")[1]
    assert inv["total"] == 2 and sorted(x["host_count"] for x in inv["items"]) == [3, 3] and not any(x["known_bad"] for x in inv["items"])
    target = max(inv["items"], key=lambda x: x["handshakes"] if "192.168.1.10" in x["hosts"] else -1)
    _rule(server, {"known_bad_ja3": [target["ja3"].upper(), "not-a-hash"]})
    _reanalyze(server)
    fs = _r011(server)
    assert {f["src_ip"] for f in fs} == set(target["hosts"]) and all(f["title"].startswith("Known-bad TLS client fingerprint") for f in fs)
    assert all(f["risk_score"] >= 40 for f in fs)  # reaches at least the medium band, unlike the rare-client lead (below 40)
    inv2 = server.get(f"{A}/tls/fingerprints")[1]
    assert inv2["items"][0]["known_bad"] is True and inv2["items"][0]["ja3"] == target["ja3"]  # known-bad sorts first
    assert {"www.example.test"} <= set(inv2["items"][0]["server_names"])
    assert server.get(f"{A}/tls/fingerprints?capture_id=999")[1]["total"] == 0


def test_sni_reveals_a_listed_domain_without_any_dns_query(server, scenario_dir: Path):
    server.request("POST", f"{A}/iocs", {"kind": "domain", "value": "update-check.badcdn.test", "note": "test"})
    server.analyze_file(scenario_dir / "21_tls_sni_ioc.pcap")
    f = next(f for f in server.get(f"{A}/findings?page_size=200")[1]["items"] if f["rule_id"] == "NS-R010")
    assert f["src_ip"] == "192.168.1.12"
    d = server.get(f"{A}/findings/{f['id']}")[1]
    assert d["evidence"]["metrics"]["dns_lookups"] == 3 and d["evidence"]["metrics"]["matches"][0]["observed"] == "update-check.badcdn.test"
    assert not [x for x in d["evidence"]["metrics"]["matches"] if x["kind"] == "ip"]  # found by name only, not by an address on the list
