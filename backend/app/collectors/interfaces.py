"""Network interface discovery and capture-permission probing (read-only, no shell)."""
from __future__ import annotations

import os
import socket
from pathlib import Path
from typing import Any

SYS_NET = Path("/sys/class/net")
IFNAME_RE_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-:@")


def valid_ifname(name: str) -> bool:
    return 0 < len(name) <= 15 and all(c in IFNAME_RE_OK for c in name)


def _read(p: Path) -> str:
    try:
        return p.read_text().strip()
    except OSError:
        return ""


def capture_permission() -> dict[str, Any]:
    """Probe whether this process can open a raw packet socket (needs CAP_NET_RAW). Closes the socket at once."""
    if not hasattr(socket, "AF_PACKET"):
        return {"available": False, "reason": "AF_PACKET sockets are not supported on this operating system (Linux only)."}
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        s.close()
        return {"available": True, "reason": "", "running_as_root": os.geteuid() == 0}
    except PermissionError:
        return {"available": False, "reason": "Permission denied: capturing needs CAP_NET_RAW (run the capture helper with that capability, e.g. via setcap or sudo; do not run the web API as root)."}
    except OSError as exc:
        return {"available": False, "reason": f"Cannot open a raw packet socket: {exc}"}


def list_interfaces() -> list[dict[str, Any]]:
    out = []
    try:
        names = [n for _, n in socket.if_nameindex()]
    except OSError:
        names = []
    for name in sorted(names):
        base = SYS_NET / name
        out.append({
            "name": name,
            "index": socket.if_nametoindex(name),
            "state": _read(base / "operstate") or "unknown",
            "mac": _read(base / "address") or None,
            "mtu": int(_read(base / "mtu") or 0) or None,
            "loopback": name == "lo",
        })
    return out
