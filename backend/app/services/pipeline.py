"""Shared packet pipeline: capture file -> parse -> normalise -> flows -> feature context.

The same function serves uploaded PCAPs and the PCAP produced by the live-capture helper, so
both input modes traverse an identical processing path. This module has no database dependency
(used directly by tests and the evaluation harness); persistence lives in services/analysis.py.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Callable

from ..core.config import Settings
from ..detection.context import AnalysisContext
from ..processing.flow_extractor import ACK, RST, SYN, Flow, FlowTable
from ..processing.parser import ParseStats, parse_stream
from ..processing.pcapio import CaptureFormatError, ReaderStats, read_packets, sniff


class Cancelled(Exception):
    pass


class LimitExceeded(Exception):
    pass


@dataclass
class PipelineResult:
    ctx: AnalysisContext
    reader: ReaderStats
    parse: ParseStats
    flows_evicted: int
    truncated_by_limit: bool


def flows_from_records(records: list[dict[str, Any]], window_seconds: int = 10, origin: str = "suricata") -> PipelineResult:
    """Build the analysis context from flow records that a log source recorded (Suricata EVE), with no packets at all.

    The context carries ``{"flows"}`` and nothing else, so a rule that reads packets, payload, DNS events, ARP or TLS
    ClientHellos is not evaluated (``DetectionResult.rule_skipped``) or marks its findings as partially checked
    (``Rule.partial_without``). Traffic buckets and protocol statistics are computed from the flow records' own counters:
    there are no packets to count, and inventing per-packet detail would be a lie about the source.
    """
    ctx = AnalysisContext(window_seconds=window_seconds)
    ctx.capabilities = {"flows"}
    ctx.flow_origin = origin
    for r in records:
        f = Flow(proto=str(r["proto"]).upper(), src_ip=r["src_ip"], dst_ip=r["dst_ip"], src_port=r["src_port"],
                 dst_port=r["dst_port"], first_seen=float(r["first_seen"]), last_seen=float(r["last_seen"]),
                 packets_fwd=int(r["packets_fwd"]), packets_rev=int(r["packets_rev"]),
                 bytes_fwd=int(r["bytes_fwd"]), bytes_rev=int(r["bytes_rev"]), app=str(r.get("app_proto") or ""))
        # The sensor's own verdict on the connection becomes the flags the flow model reads, so an unanswered SYN or a
        # reset is still recognisable as a failed attempt. This is the sensor's statement (flow.state), not our guess:
        # 'new' with no reply is an attempt, 'rejected' means a RST was seen, anything else completed a handshake.
        state = str(r.get("state") or "").lower()
        if f.proto == "TCP":
            if state == "rejected":
                f.flags_fwd, f.flags_rev = SYN, RST
            elif state in ("new", "attempt") and f.packets_rev == 0:
                f.flags_fwd = SYN
                f.first_is_syn = True
            elif state in ("established", "closed", "fin", "bypassed"):
                f.flags_fwd, f.flags_rev = SYN, SYN | ACK
            elif f.packets_rev == 0:
                f.flags_fwd = SYN
        ctx.add_flow(f)
        pkts, nbytes = f.packets_fwd + f.packets_rev, f.bytes_fwd + f.bytes_rev
        b = int(f.first_seen // ctx.bucket)
        ctx.buckets[b][0] += pkts
        ctx.buckets[b][1] += nbytes
        st = ctx.proto_stats[f.proto]
        st[0] += pkts
        st[1] += nbytes
        ctx.packets += pkts
        ctx.bytes += nbytes
        ctx.first_ts = f.first_seen if ctx.first_ts is None else min(ctx.first_ts, f.first_seen)
        ctx.last_ts = f.last_seen if ctx.last_ts is None else max(ctx.last_ts, f.last_seen)
    stats = ParseStats()
    stats.total = ctx.packets  # what the sensor counted; there are no packets of our own to count
    stats.parsed = ctx.packets
    stats.warnings["source"] = f"flow records only ({origin}): no packets were read, so packet-level rules are skipped"
    return PipelineResult(ctx=ctx, reader=ReaderStats(), parse=stats, flows_evicted=0, truncated_by_limit=False)


def process_capture(
    path: str,
    settings: Settings,
    source: str = "pcap",
    iface: str = "",
    window_seconds: int = 10,
    progress: Callable[[float, int], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> PipelineResult:
    """Run the packet pipeline. Raises CaptureFormatError for unreadable files, Cancelled when cancelled."""
    ctx = AnalysisContext(window_seconds=window_seconds, max_retained_flows=settings.max_retained_flows)
    rstats, pstats = ReaderStats(), ParseStats()
    table = FlowTable(ctx.add_flow, settings.flow_idle_timeout, settings.flow_active_timeout, settings.max_active_flows)
    size = max(1, os.path.getsize(path))
    truncated = False
    n = 0
    try:
        for pkt in parse_stream(read_packets(path, rstats), pstats, source=source, iface=iface):
            ctx.add_packet(pkt)
            table.add(pkt)
            n += 1
            if n & 1023 == 0:
                if cancelled and cancelled():
                    raise Cancelled()
                if progress:
                    progress(min(0.99, rstats.bytes_read / size), n)
            if n >= settings.max_packets_per_job:
                truncated = True
                break
    except CaptureFormatError:
        raise
    table.flush()
    if progress:
        progress(1.0, n)
    for note in rstats.notes[:20]:
        pstats.warnings[f"reader:{note}"] += 1
    if rstats.truncated_tail:
        pstats.warnings["capture_truncated_tail"] += 1
    ctx.finalize()
    return PipelineResult(ctx, rstats, pstats, table.evicted, truncated)


class CaptureStream:
    """Analyses a capture file that keeps growing, parsing only the bytes added since the last pass.

    A rolling snapshot of a live capture is the same file, longer. Keeping the analysis context, the flow table and the
    reader position between passes means the second pass costs the growth instead of the whole file; re-reading every
    snapshot from byte 0 is what this replaces, and it gets quadratically worse the longer a capture runs.

    The guarantees, because this is where a quiet wrong answer would live:

    * the resume point is the end of the last *complete* record, so a record half-written when the snapshot was taken is
      parsed by the next pass, exactly once;
    * a file shorter than the resume point is refused with ``CaptureFormatError`` - it was truncated or replaced, and
      reading it from zero would silently double-count or drop what came before;
    * a PCAPNG file cannot be resumed mid-file (its interface table is earlier in the file), so a PCAPNG capture is
      re-read in full each pass. ``incremental`` says which of the two you are getting, and it is recorded on the
      capture so nobody has to guess;
    * the offset is only a claim about what was parsed, not about what was stored: the caller persists it in the same
      transaction as the rows it produced (see ``AnalysisService._persist``).
    """

    def __init__(self, settings: Settings, source: str = "pcap", iface: str = "", window_seconds: int = 10):
        self.settings = settings
        self.source, self.iface, self.window = source, iface, window_seconds
        self.offset = 0
        self.pending_offset: int | None = None
        self.passes = 0
        self.incremental = False
        self._open_flows_reported = 0
        self._reset()

    def _reset(self) -> None:
        self._open_flows_reported = 0
        self.ctx = AnalysisContext(window_seconds=self.window, max_retained_flows=self.settings.max_retained_flows)
        self.rstats = ReaderStats()
        self.pstats = ParseStats()
        self.table = FlowTable(self.ctx.add_flow, self.settings.flow_idle_timeout, self.settings.flow_active_timeout, self.settings.max_active_flows)

    def finish(self) -> None:
        """Close the flow table: the file is complete, so every open flow is a finished flow."""
        if self._open_flows_reported:
            del self.ctx.flows[-self._open_flows_reported:]
            self._open_flows_reported = 0
        self.table.flush()
        self.ctx.finalize()

    def commit(self) -> None:
        """Accept the offset of the last pass. Called only after its rows are committed to the database."""
        if self.pending_offset is not None:
            self.offset = self.pending_offset
            self.pending_offset = None

    def feed(self, path: str, progress: Callable[[float, int], None] | None = None, cancelled: Callable[[], bool] | None = None) -> PipelineResult:
        size = max(1, os.path.getsize(path))
        if self.offset and os.path.getsize(path) < self.offset:
            raise CaptureFormatError(
                f"capture shrank: analysis stopped at byte {self.offset} but the file is {os.path.getsize(path)} bytes. "
                f"Refusing to re-read it from the start, which would renumber everything already stored."
            )
        resumable = self.offset > 0 and sniff(path) == "pcap"
        if self.offset and not resumable:
            self._reset()  # PCAPNG: the interface table lives earlier in the file, so this pass reads it from the top
        start = self.offset if resumable else 0
        self.incremental = resumable
        # drop the open flows this stream reported last time: they are about to be reported again, further along
        if self._open_flows_reported:
            del self.ctx.flows[-self._open_flows_reported:]
            self._open_flows_reported = 0
        pass_stats = ReaderStats()
        truncated = False
        n = 0
        for pkt in parse_stream(read_packets(path, pass_stats, start_offset=start), self.pstats, source=self.source, iface=self.iface):
            self.ctx.add_packet(pkt)
            self.table.add(pkt)
            n += 1
            if n & 1023 == 0:
                if cancelled and cancelled():
                    raise Cancelled()
                if progress:
                    progress(min(0.99, pass_stats.bytes_read / size), n)
            if self.ctx.packets >= self.settings.max_packets_per_job:
                truncated = True
                break
        # the new offset is only a candidate until the caller has stored the rows for it (commit()); a pass that fails to
        # persist must leave the offset where it was, so the next pass re-parses those bytes instead of skipping them
        self.pending_offset = pass_stats.end_offset
        self.passes += 1
        self.rstats.format = pass_stats.format or self.rstats.format
        self.rstats.linktypes |= pass_stats.linktypes
        self.rstats.records += pass_stats.records
        self.rstats.bad_records += pass_stats.bad_records
        self.rstats.truncated_tail = pass_stats.truncated_tail
        self.rstats.notes.extend(pass_stats.notes[:20])
        self.rstats.start_offset = pass_stats.start_offset
        self.rstats.end_offset = pass_stats.end_offset
        self.rstats.bytes_read = pass_stats.end_offset
        # report the flows that are still open without closing them, so a flow that spans two passes stays one flow.
        # finish() closes the table when the file is complete.
        open_flows = self.table.pending()
        self.ctx.flows.extend(open_flows)
        self._open_flows_reported = len(open_flows)
        if progress:
            progress(1.0, n)
        for note in pass_stats.notes[:20]:
            self.pstats.warnings[f"reader:{note}"] += 1
        if pass_stats.truncated_tail:
            self.pstats.warnings["capture_truncated_tail"] += 1
        self.ctx.finalize()
        return PipelineResult(self.ctx, self.rstats, self.pstats, self.table.evicted, truncated)
