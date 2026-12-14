"""Shared packet pipeline: capture file -> parse -> normalise -> flows -> feature context.

The same function serves uploaded PCAPs and the PCAP produced by the live-capture helper, so
both input modes traverse an identical processing path. This module has no database dependency
(used directly by tests and the evaluation harness); persistence lives in services/analysis.py.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Callable

from ..core.config import Settings
from ..detection.context import AnalysisContext
from ..processing.flow_extractor import FlowTable
from ..processing.parser import ParseStats, parse_stream
from ..processing.pcapio import CaptureFormatError, ReaderStats, read_packets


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
    ctx = AnalysisContext(window_seconds=window_seconds)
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
