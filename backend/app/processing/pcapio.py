"""Streaming PCAP / PCAPNG reader and PCAP writer (pure Python, no third-party deps).

The reader never loads the whole file in memory; it yields ``RawPacket`` objects and
reports structural problems through ``ReaderStats`` instead of raising mid-stream,
so one bad record cannot crash an analysis. Only *file-level* corruption (bad magic,
empty file) raises ``CaptureFormatError``.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import BinaryIO, Iterator

MAX_SNAPLEN = 262144 * 4  # sanity cap for a single record


class CaptureFormatError(ValueError):
    """The file is not a readable PCAP/PCAPNG capture."""


@dataclass
class RawPacket:
    ts: float
    linktype: int
    data: bytes
    orig_len: int
    iface: int = 0


@dataclass
class ReaderStats:
    format: str = ""
    linktypes: set[int] = field(default_factory=set)
    records: int = 0
    truncated_tail: bool = False
    bad_records: int = 0
    notes: list[str] = field(default_factory=list)
    bytes_read: int = 0
    # Where this pass started and where the last complete record ended. ``end_offset`` is the resume point for a capture
    # that is still being written: a partial trailing record is not counted, so the next pass starts at its first byte.
    start_offset: int = 0
    end_offset: int = 0


PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


def sniff(path: str) -> str:
    """Return 'pcap', 'pcapng' or raise CaptureFormatError. Reads only the first 4 bytes."""
    with open(path, "rb") as f:
        head = f.read(4)
    if len(head) == 0:
        raise CaptureFormatError("file is empty")
    if len(head) < 4:
        raise CaptureFormatError("file too short to be a capture")
    if head in PCAP_MAGICS:
        return "pcap"
    if head == PCAPNG_SHB:
        return "pcapng"
    raise CaptureFormatError("unrecognised capture magic number (not PCAP or PCAPNG)")


def _pcap_header(hdr: bytes) -> tuple[str, float, int, int]:
    """Parse the 24-byte PCAP global header into (endianness, timestamp resolution, snaplen, linktype)."""
    if len(hdr) < 24:
        raise CaptureFormatError("truncated PCAP global header")
    endian, res = PCAP_MAGICS[hdr[:4]]
    _vmaj, _vmin, _tz, _sig, snaplen, linktype = struct.unpack(endian + "HHiIII", hdr[4:])
    return endian, res, snaplen, linktype


def read_packets(path: str, stats: ReaderStats | None = None, start_offset: int = 0) -> Iterator[RawPacket]:
    """Yield packets, optionally resuming at ``start_offset`` bytes into a PCAP file.

    Resuming is what makes analysing a growing capture cheap: the caller keeps the offset of the last complete record
    and a second pass parses only the bytes added since. Two things are refused rather than papered over:

    * a file that is now shorter than the offset - it was truncated or replaced, so continuing would either skip
      packets or read nonsense. The caller is told to analyse it again from the start.
    * resuming inside a PCAPNG file - its blocks refer to an interface table read earlier in the file, so a mid-file
      seek cannot know the link type of the packets that follow. The caller falls back to a full read (see
      ``pipeline.CaptureStream``), which is slower but correct.
    """
    stats = stats if stats is not None else ReaderStats()
    kind = sniff(path)
    stats.format = kind
    size = os.path.getsize(path)
    if start_offset < 0:
        raise CaptureFormatError(f"start offset {start_offset} is negative")
    if start_offset > size:
        raise CaptureFormatError(
            f"cannot resume at byte {start_offset}: the file is {size} bytes now, so it shrank or was replaced since it "
            f"was last analysed. Refusing to guess; analyse it again from the start."
        )
    if start_offset and kind != "pcap":
        raise CaptureFormatError(f"cannot resume inside a {kind} file: block references point earlier in the file")
    stats.start_offset = start_offset
    with open(path, "rb") as f:
        if kind == "pcap":
            if start_offset:
                endian, res, snaplen, linktype = _pcap_header(f.read(24))
                stats.linktypes.add(linktype)
                f.seek(start_offset)
                yield from _read_pcap_records(f, stats, endian, res, snaplen, linktype)
            else:
                yield from _read_pcap(f, stats)
        else:
            yield from _read_pcapng(f, stats)
        stats.end_offset = stats.end_offset or f.tell()


def _read_pcap(f: BinaryIO, stats: ReaderStats) -> Iterator[RawPacket]:
    endian, res, snaplen, linktype = _pcap_header(f.read(24))
    stats.linktypes.add(linktype)
    yield from _read_pcap_records(f, stats, endian, res, snaplen, linktype)


def _read_pcap_records(f: BinaryIO, stats: ReaderStats, endian: str, res: float, snaplen: int, linktype: int) -> Iterator[RawPacket]:
    rec = struct.Struct(endian + "IIII")
    while True:
        rh = f.read(16)
        if not rh:
            return
        if len(rh) < 16:
            stats.truncated_tail = True
            stats.notes.append("truncated record header at end of file")
            return
        sec, frac, incl, orig = rec.unpack(rh)
        if incl > MAX_SNAPLEN or incl > max(snaplen, 65535) * 4:
            stats.bad_records += 1
            stats.notes.append(f"record {stats.records + 1}: implausible captured length {incl}; stopping (stream desynchronised)")
            return
        data = f.read(incl)
        if len(data) < incl:
            stats.truncated_tail = True
            stats.notes.append("truncated packet data at end of file")
            return
        stats.records += 1
        stats.end_offset = f.tell()
        if not stats.records & 255:
            stats.bytes_read = stats.end_offset
        yield RawPacket(ts=sec + frac * res, linktype=linktype, data=data, orig_len=orig)


def _read_pcapng(f: BinaryIO, stats: ReaderStats) -> Iterator[RawPacket]:
    endian = "<"
    ifaces: list[tuple[int, float]] = []  # (linktype, ts resolution seconds)
    while True:
        bh = f.read(8)
        if not bh:
            return
        if len(bh) < 8:
            stats.truncated_tail = True
            stats.notes.append("truncated block header at end of file")
            return
        if bh[:4] == PCAPNG_SHB:
            # Section Header Block: determine endianness from byte-order magic.
            bom = f.read(4)
            if len(bom) < 4:
                raise CaptureFormatError("truncated PCAPNG section header")
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise CaptureFormatError("bad PCAPNG byte-order magic")
            (blen,) = struct.unpack(endian + "I", bh[4:8])
            if blen < 28 or blen > 1 << 20:
                raise CaptureFormatError("implausible PCAPNG section header length")
            f.read(blen - 12)
            ifaces = []
            continue
        btype, blen = struct.unpack(endian + "II", bh)
        if blen < 12 or blen > MAX_SNAPLEN + 4096 or blen % 4:
            stats.bad_records += 1
            stats.notes.append(f"invalid PCAPNG block length {blen}; stopping")
            return
        body = f.read(blen - 8)
        if len(body) < blen - 8:
            stats.truncated_tail = True
            stats.notes.append("truncated PCAPNG block at end of file")
            return
        body = body[:-4]  # trailing block length
        if btype == 1 and len(body) >= 8:  # Interface Description Block
            linktype, _res, _snap = struct.unpack(endian + "HHI", body[:8])
            tsres = 1e-6
            opts = body[8:]
            while len(opts) >= 4:
                code, olen = struct.unpack(endian + "HH", opts[:4])
                if code == 0:
                    break
                val = opts[4 : 4 + olen]
                if code == 9 and olen >= 1:  # if_tsresol
                    b = val[0]
                    tsres = 2.0 ** -(b & 0x7F) if b & 0x80 else 10.0 ** -(b & 0x7F)
                opts = opts[4 + ((olen + 3) & ~3) :]
            ifaces.append((linktype, tsres))
            stats.linktypes.add(linktype)
        elif btype == 6 and len(body) >= 20:  # Enhanced Packet Block
            iid, hi, lo, cap, orig = struct.unpack(endian + "IIIII", body[:20])
            if iid >= len(ifaces):
                stats.bad_records += 1
                continue
            data = body[20 : 20 + cap]
            if len(data) < cap:
                stats.bad_records += 1
                continue
            lt, res = ifaces[iid]
            stats.records += 1
            if not stats.records & 255:
                stats.bytes_read = f.tell()
            yield RawPacket(ts=((hi << 32) | lo) * res, linktype=lt, data=data, orig_len=orig, iface=iid)
        elif btype == 3 and len(body) >= 4 and ifaces:  # Simple Packet Block (no timestamp)
            (orig,) = struct.unpack(endian + "I", body[:4])
            stats.records += 1
            yield RawPacket(ts=0.0, linktype=ifaces[0][0], data=body[4 : 4 + orig], orig_len=orig)
        # other block types (statistics, name resolution, ...) are skipped


class PcapWriter:
    """Minimal classic-PCAP writer (microsecond resolution, little-endian)."""

    def __init__(self, path: str, linktype: int = 1, snaplen: int = 65535):
        self._f = open(path, "wb")
        self._f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))

    def write(self, ts: float, data: bytes, orig_len: int | None = None) -> None:
        sec = int(ts)
        usec = int(round((ts - sec) * 1_000_000))
        if usec >= 1_000_000:
            sec += 1
            usec -= 1_000_000
        self._f.write(struct.pack("<IIII", sec, usec, len(data), orig_len or len(data)))
        self._f.write(data)

    def flush(self) -> None:
        self._f.flush()

    def close(self) -> None:
        self._f.close()

    def __enter__(self) -> "PcapWriter":
        return self

    def __exit__(self, *a: object) -> None:
        self.close()
