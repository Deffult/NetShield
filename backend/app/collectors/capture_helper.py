"""Privileged capture helper: the ONLY component that needs CAP_NET_RAW.

Runs as a separate process started by the API (never inside it). It:
  * opens an AF_PACKET raw socket bound to ONE interface, then the output files,
  * drops root privileges (setuid nobody) if it was started as root,
  * applies a validated filter, truncates frames so payload bytes are not written (keeps L2-L4 headers,
    plus the DNS section of UDP/53 so DNS metadata stays analysable),
  * enforces hard limits (duration, packets, bytes), writes a PCAP and a small JSON status file,
  * shuts down gracefully on SIGTERM/SIGINT.

It never injects, modifies or forwards packets and never touches firewall or routing state.
Exit codes: 0 ok, 2 bad arguments, 3 permission denied, 4 interface/OS error.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import struct
import sys
import time

from ..processing.parser import parse_frame  # noqa: F401  (imported before privileges are dropped)
from ..processing.pcapio import PcapWriter
from ..processing.normalizer import Packet  # noqa: F401
from .filters import FilterError, compile_filter
from .interfaces import valid_ifname
from ..processing.pcapio import RawPacket

SOL_PACKET, PACKET_STATISTICS = 263, 6
STATUS_SIZE = 2048
_stop = False


def _on_signal(signum: int, frame: object) -> None:
    global _stop
    _stop = True


def _truncate(frame: bytes) -> bytes:
    """Cut a captured Ethernet frame after the transport header (payload is not retained), keeping DNS payloads."""
    if len(frame) < 14:
        return frame
    et = struct.unpack("!H", frame[12:14])[0]
    off = 14
    while et in (0x8100, 0x88A8) and len(frame) >= off + 4:
        et = struct.unpack("!H", frame[off + 2 : off + 4])[0]
        off += 4
    if et == 0x0806:
        return frame[: off + 28]
    if et == 0x0800 and len(frame) >= off + 20:
        ihl = (frame[off] & 0xF) * 4
        proto, l4 = frame[off + 9], off + ihl
    elif et == 0x86DD and len(frame) >= off + 40:
        proto, l4 = frame[off + 6], off + 40
    else:
        return frame[: off + 64]
    if proto == 6 and len(frame) >= l4 + 13:
        return frame[: l4 + max(20, ((frame[l4 + 12] >> 4) * 4))]
    if proto == 17 and len(frame) >= l4 + 8:
        sp, dp = struct.unpack("!HH", frame[l4 : l4 + 4])
        return frame[: l4 + 8 + (300 if 53 in (sp, dp) else 0)]
    return frame[: l4 + 8]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netshield-capture-helper")
    ap.add_argument("--iface", required=True)
    ap.add_argument("--filter", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--status", required=True)
    ap.add_argument("--max-seconds", type=int, default=600)
    ap.add_argument("--max-packets", type=int, default=200_000)
    ap.add_argument("--max-bytes", type=int, default=50 * 1024 * 1024)
    ap.add_argument("--no-drop-privileges", action="store_true")
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2

    status_fd = os.open(a.status, os.O_RDWR | os.O_CREAT, 0o600)
    started = time.time()
    st = {"state": "starting", "packets": 0, "bytes_written": 0, "seen": 0, "dropped_by_kernel": 0, "started_at": started, "elapsed": 0.0, "error": None, "stop_reason": None, "iface": a.iface}

    def write_status() -> None:
        st["elapsed"] = round(time.time() - started, 2)
        data = json.dumps(st).encode()[:STATUS_SIZE].ljust(STATUS_SIZE, b" ")
        os.pwrite(status_fd, data, 0)

    def fail(code: int, msg: str) -> int:
        st["state"], st["error"] = "error", msg
        write_status()
        return code

    if not valid_ifname(a.iface):
        return fail(2, "invalid interface name")
    try:
        pred = compile_filter(a.filter)
    except FilterError as exc:
        return fail(2, f"invalid filter: {exc}")
    if a.max_seconds <= 0 or a.max_packets <= 0 or a.max_bytes <= 0:
        return fail(2, "limits must be positive")
    if not hasattr(socket, "AF_PACKET"):
        return fail(4, "AF_PACKET is not available on this operating system")
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        sock.bind((a.iface, 0))
        sock.settimeout(0.5)
    except PermissionError:
        return fail(3, "Permission denied: raw packet capture requires CAP_NET_RAW")
    except OSError as exc:
        return fail(4, f"cannot capture on interface {a.iface!r}: {exc}")
    try:
        writer = PcapWriter(a.out, linktype=1, snaplen=400)
    except OSError as exc:
        return fail(4, f"cannot open output file: {exc}")

    if os.geteuid() == 0 and not a.no_drop_privileges:  # least privilege after the socket/files are open
        try:
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)
            st["dropped_privileges"] = True
        except OSError as exc:
            return fail(4, f"could not drop privileges: {exc}")

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    st["state"] = "running"
    write_status()
    last_status = last_flush = time.time()
    is_lo = a.iface == "lo"
    has_filter = bool(a.filter.strip())
    reason = "stopped"
    try:
        while not _stop:
            now = time.time()
            if now - started >= a.max_seconds:
                reason = "max_seconds"
                break
            if st["packets"] >= a.max_packets:
                reason = "max_packets"
                break
            if st["bytes_written"] >= a.max_bytes:
                reason = "max_bytes"
                break
            try:
                frame, addr = sock.recvfrom(65535)
            except socket.timeout:
                frame = None
            except OSError as exc:
                st["error"] = f"receive error: {exc}"
                reason = "error"
                break
            if frame is not None:
                if is_lo and addr[2] == 4:  # PACKET_OUTGOING duplicate of the same loopback packet
                    pass
                else:
                    st["seen"] += 1
                    ts = time.time()
                    cut = _truncate(frame)
                    if has_filter:
                        pkt, _ = parse_frame(RawPacket(ts, 1, cut, len(frame)))
                        keep = pkt is not None and pred(pkt)
                    else:
                        keep = True
                    if keep:
                        writer.write(ts, cut, len(frame))
                        st["packets"] += 1
                        st["bytes_written"] += 16 + len(cut)
            now = time.time()
            if now - last_flush >= 1.0:
                writer.flush()
                last_flush = now
            if now - last_status >= 1.0:
                try:
                    stats = sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
                    st["dropped_by_kernel"] += struct.unpack("II", stats)[1]
                except OSError:
                    pass
                write_status()
                last_status = now
    finally:
        writer.close()
        sock.close()
        st["state"] = "error" if reason == "error" else "stopped"
        st["stop_reason"] = reason
        write_status()
    return 0 if reason != "error" else 4


if __name__ == "__main__":
    sys.exit(main())
