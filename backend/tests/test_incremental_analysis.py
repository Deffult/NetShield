"""Incremental analysis: a capture that keeps growing is parsed from where the last pass stopped, not from byte 0.

The risk this file exists to catch is a quiet one: a resume point that is wrong skips packets, and the analysis then
looks complete while missing traffic. So the tests here check the resume point itself (the end of the last complete
record), the refusal when the file shrank, the equivalence with a full parse, and that the stored offset never runs
ahead of the rows it describes.

What is not executed: a real live capture (needs CAP_NET_RAW). The growing file is the same bytes a capture helper
would have written so far, as in test_rolling_live.py, and everything downstream is the real code.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.core.config import Settings
from app.processing.pcapio import CaptureFormatError, PcapWriter, ReaderStats, read_packets
from app.services.pipeline import CaptureStream, process_capture
from app.testdata import generator as g

from test_rolling_live import build_files, start_fake_live

A = "/api/v1"


def write_growing(tmp: Path, full: Path, size: int) -> Path:
    """The bytes a capture helper would have written after ``size`` bytes of the final file."""
    live = tmp / "growing.pcap"
    live.write_bytes(full.read_bytes()[:size])
    return live


# -- the reader -----------------------------------------------------------------------------------------------------


def test_the_reader_resumes_at_the_last_complete_record(tmp_path):
    full, early_size, total = build_files(tmp_path)
    stats = ReaderStats()
    packets_first = list(read_packets(str(full), stats))
    assert stats.end_offset == total, "a full pass must end at the end of the file"
    assert len(packets_first) > 0

    # a second pass from that offset has nothing left to read
    tail_stats = ReaderStats()
    assert list(read_packets(str(full), tail_stats, start_offset=stats.end_offset)) == []
    assert tail_stats.start_offset == total

    # now grow the file and resume: only the new records come back
    grown = tmp_path / "grown.pcap"
    grown.write_bytes(full.read_bytes())
    extra = g.Builder(78)
    extra.ip_pkt(g.T0 + 900, g.host_mac(1), g.host_mac(2), g.host_ip(1), g.host_ip(2), 6, g.tcp(50000, 80, g.SYN))
    extra_path = tmp_path / "extra.pcap"
    with PcapWriter(str(extra_path)) as w:
        for r in extra.sorted():
            w.write(r[0], r[1], r[2] if len(r) > 2 else None)
    grown.write_bytes(full.read_bytes() + extra_path.read_bytes()[24:])  # append records, not a second global header
    new_stats = ReaderStats()
    resumed = list(read_packets(str(grown), new_stats, start_offset=stats.end_offset))
    assert len(resumed) == 1, "resuming must yield only the records added after the offset"
    assert new_stats.start_offset == stats.end_offset
    assert new_stats.end_offset == grown.stat().st_size
    assert resumed[0].ts == pytest.approx(g.T0 + 900)


def test_a_truncated_record_is_not_counted_as_parsed(tmp_path):
    """The resume point is the end of the last *complete* record, so a half-written record is parsed by the next pass."""
    full, early_size, _ = build_files(tmp_path)
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(full.read_bytes()[: early_size + 7])  # seven bytes into the next record
    s = ReaderStats()
    list(read_packets(str(cut), s))
    assert s.truncated_tail, "the test needs a genuinely truncated tail"
    assert s.end_offset < cut.stat().st_size, "the offset must stop at the last complete record, not at EOF"
    # resuming from there returns the partial record once the file is complete
    cut.write_bytes(full.read_bytes())
    tail = ReaderStats()
    resumed = list(read_packets(str(cut), tail, start_offset=s.end_offset))
    assert len(resumed) >= 1 and tail.end_offset == cut.stat().st_size


def test_a_file_that_shrank_is_refused_not_reread_from_zero(tmp_path):
    full, _, total = build_files(tmp_path)
    smaller = tmp_path / "smaller.pcap"
    smaller.write_bytes(full.read_bytes()[: max(24, total // 2)])
    with pytest.raises(CaptureFormatError) as exc:
        list(read_packets(str(smaller), start_offset=total))
    message = str(exc.value)
    assert str(total) in message and "shrank" in message, "the refusal must name the offset and say the file shrank"

    stream = CaptureStream(Settings(data_dir=tmp_path), source="pcap")
    stream.feed(str(full))
    stream.commit()
    with pytest.raises(CaptureFormatError):
        stream.feed(str(smaller))
    assert stream.offset == total, "a refused pass must not move the resume point"


# -- the pipeline ---------------------------------------------------------------------------------------------------


def test_a_second_pass_parses_only_the_growth_and_matches_a_full_parse(tmp_path):
    full, early_size, total = build_files(tmp_path)
    live = write_growing(tmp_path, full, early_size)
    settings = Settings(data_dir=tmp_path)

    stream = CaptureStream(settings, source="pcap", window_seconds=10)
    first = stream.feed(str(live))
    stream.commit()
    first_packets, first_offset = first.ctx.packets, stream.offset
    assert 0 < first_offset < total

    live.write_bytes(full.read_bytes())
    second = stream.feed(str(live))
    assert second.reader.start_offset == first_offset, "the second pass must start where the first one stopped"
    assert second.ctx.packets > first_packets

    fresh = process_capture(str(full), settings)
    assert second.ctx.packets == fresh.ctx.packets, "incremental analysis must see every packet a full parse sees"
    assert second.ctx.bytes == fresh.ctx.bytes
    assert len(second.ctx.flows) == len(fresh.ctx.flows)
    assert second.ctx.first_ts == pytest.approx(fresh.ctx.first_ts)
    assert second.ctx.last_ts == pytest.approx(fresh.ctx.last_ts)


# -- the service ----------------------------------------------------------------------------------------------------


def test_rolling_passes_parse_only_the_growth_and_store_the_offset_with_their_rows(server, tmp_path):
    full, early_size, total = build_files(tmp_path)
    svc = server.app.state.svc
    live = write_growing(tmp_path, full, early_size)
    cid = start_fake_live(server, live)

    assert svc.live.rolling_tick() == [cid]
    first_offset = svc.db.scalar("SELECT analysed_offset FROM capture_sessions WHERE id=?", (cid,))
    assert 0 < first_offset < total, "the first pass must record where it stopped"
    first_flows = svc.db.scalar("SELECT COUNT(*) FROM flows WHERE capture_id=?", (cid,))
    detail = json.loads(svc.db.scalar("SELECT detail FROM audit_logs WHERE action='analysis.rolling' ORDER BY id DESC LIMIT 1"))
    assert detail["incremental"] is False and detail["parsed_from_byte"] == 0, "the first pass is a full read, and says so"

    live.write_bytes(full.read_bytes())
    svc.live._roll_last[cid] = 0.0
    assert svc.live.rolling_tick() == [cid]
    second_offset = svc.db.scalar("SELECT analysed_offset FROM capture_sessions WHERE id=?", (cid,))
    assert second_offset == total
    detail = json.loads(svc.db.scalar("SELECT detail FROM audit_logs WHERE action='analysis.rolling' ORDER BY id DESC LIMIT 1"))
    assert detail["incremental"] is True and detail["parsed_from_byte"] == first_offset, "the second pass must resume, not re-read"
    assert svc.db.scalar("SELECT COUNT(*) FROM flows WHERE capture_id=?", (cid,)) >= first_flows

    # the incremental result equals what a full analysis of the same final file produces
    cap, _job = server.analyze_file(full)
    cap_id = cap["id"] if isinstance(cap, dict) else int(cap)
    mine = svc.db.one("SELECT packets_total, bytes_total FROM capture_sessions WHERE id=?", (cid,))
    theirs = svc.db.one("SELECT packets_total, bytes_total FROM capture_sessions WHERE id=?", (cap_id,))
    assert mine["packets_total"] == theirs["packets_total"]
    assert mine["bytes_total"] == theirs["bytes_total"]
    assert {r["rule_id"] for r in svc.db.query("SELECT DISTINCT rule_id FROM findings WHERE capture_id=?", (cid,))} == {
        r["rule_id"] for r in svc.db.query("SELECT DISTINCT rule_id FROM findings WHERE capture_id=?", (cap_id,))
    }


def test_a_failed_pass_does_not_advance_the_offset(server, tmp_path, monkeypatch):
    """The offset is a claim about stored rows. A pass whose persistence fails must leave it where it was, so the next
    pass re-parses those bytes instead of skipping them."""
    full, early_size, total = build_files(tmp_path)
    svc = server.app.state.svc
    live = write_growing(tmp_path, full, early_size)
    cid = start_fake_live(server, live)
    assert svc.live.rolling_tick() == [cid]
    first_offset = svc.db.scalar("SELECT analysed_offset FROM capture_sessions WHERE id=?", (cid,))
    flows_before = svc.db.scalar("SELECT COUNT(*) FROM flows WHERE capture_id=?", (cid,))

    import app.services.analysis as analysis_mod

    def boom(*_a, **_k):
        raise RuntimeError("correlation blew up mid-transaction")

    monkeypatch.setattr(analysis_mod, "correlate", boom)
    live.write_bytes(full.read_bytes())
    svc.live._roll_last[cid] = 0.0
    assert svc.live.rolling_tick() == []  # the failure is reported, not swallowed
    assert svc.live.rolling_error(cid)
    assert svc.db.scalar("SELECT analysed_offset FROM capture_sessions WHERE id=?", (cid,)) == first_offset
    assert svc.db.scalar("SELECT COUNT(*) FROM flows WHERE capture_id=?", (cid,)) == flows_before

    # and the next good pass resumes from the old offset, so no packet is lost by the failed attempt
    monkeypatch.undo()
    svc.live._roll_last[cid] = 0.0
    assert svc.live.rolling_tick() == [cid]
    detail = json.loads(svc.db.scalar("SELECT detail FROM audit_logs WHERE action='analysis.rolling' ORDER BY id DESC LIMIT 1"))
    assert detail["incremental"] is True and detail["parsed_from_byte"] == first_offset
    assert svc.db.scalar("SELECT analysed_offset FROM capture_sessions WHERE id=?", (cid,)) == total
