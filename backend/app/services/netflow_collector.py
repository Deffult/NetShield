"""The NetFlow listener: an unauthenticated UDP port, treated as one.

Anyone who can reach the port can send it bytes, so the design assumes that:

* **Off by default, and bound where the operator says.** Nothing listens until an admin enables it, and the bind address is
  configuration rather than a guess: the default is loopback, not ``0.0.0.0``.
* **Bounded, with visible drops.** Datagrams go into a bounded queue; when it is full the datagram is dropped and counted
  (``dropped_overflow``), never buffered until the process dies. An oversized datagram is refused before it is parsed and
  counted (``dropped_oversized``), so a single packet cannot cost memory beyond the limit.
* **Template state is bounded and expiring.** v9 and IPFIX describe their records in templates sent separately, so the
  listener has to remember them per exporter and per source id; the cache holds at most 4096 templates, drops the oldest
  when full, and forgets one after 30 minutes, so an unauthenticated port cannot grow it without limit.
* **A failure is logged and counted, never fatal.** A bind that fails, or a receive that raises, leaves the app running with
  the reason in the status. A listener that dies silently under load is worse than one that reports drops.

What arrives is written into a capture as ordinary flow records (``origin`` is ``netflow``), so the analysis is the same
flow-only path the Suricata and Zeek imports use. ``POST /netflow/flush`` closes the current capture, queues its analysis
and starts a new one.
"""
from __future__ import annotations

import logging
import socket
import threading
import time
from collections import deque
from typing import Any

from ..collectors.netflow import TemplateCache, parse_any

log = logging.getLogger("netshield.netflow")
DEFAULTS = {"enabled": False, "bind_host": "127.0.0.1", "port": 2055, "project_id": None,
            "max_datagram_bytes": 1500, "queue_max": 5000}


class NetFlowCollector:
    """A bounded UDP listener that turns NetFlow v5 datagrams into flows on a capture."""

    def __init__(self, db: Any, settings: Any):
        self.db, self.settings = db, settings
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self._queue: deque[tuple[str, bytes]] = deque()
        # v9 and IPFIX describe their records in templates sent separately, so the listener has to remember them per
        # exporter; the cache is bounded and expiring because the port is unauthenticated
        self.templates = TemplateCache()
        self._writer: threading.Thread | None = None
        self.config: dict[str, Any] = dict(DEFAULTS)
        self.state = "off"
        self.error = ""
        self.bound_port: int | None = None
        self.capture_id: int | None = None
        self.counters: dict[str, int] = {k: 0 for k in ("received", "flows", "unmapped", "dropped_oversized",
                                                        "dropped_overflow", "write_errors", "receive_errors",
                                                        "v5_datagrams", "v9_datagrams", "ipfix_datagrams")}
        self.last_datagram_at: float | None = None
        self.started_at: float | None = None  # when the listener last bound, so "nothing yet" can be told from "silent"

    # ---------------------------------------------------------------- configuration
    def configure(self, cfg: dict[str, Any]) -> dict[str, Any]:
        """Apply a configuration and start or stop the listener. Off means stopped, not idle."""
        merged = {**DEFAULTS, **{k: v for k, v in (cfg or {}).items() if k in DEFAULTS}}
        merged["max_datagram_bytes"] = max(64, min(int(merged["max_datagram_bytes"]), 65_535))
        merged["queue_max"] = max(1, min(int(merged["queue_max"]), 1_000_000))
        self.stop()
        self.config = merged
        if merged["enabled"]:
            self.start()
        return self.status()

    def status(self) -> dict[str, Any]:
        return {"state": self.state, "enabled": bool(self.config["enabled"]), "bind": f"{self.config['bind_host']}:{self.bound_port or self.config['port']}",
                "configured_port": self.config["port"], "bound_port": self.bound_port,
                "capture_id": self.capture_id, "counters": dict(self.counters), "error": self.error,
                "queue": {"depth": len(self._queue), "max": self.config["queue_max"]},
                "last_datagram_at": self.last_datagram_at,
                "templates": self.templates.status(),
                "note": ("An unauthenticated UDP port. It is off until an admin enables it, the bind address is what you "
                         "configured, the queue is bounded and drops are counted, and an oversized datagram is refused "
                         "before it is parsed. NetFlow v5, v9 and IPFIX are read; v9 and IPFIX data is decoded only "
                         "against a template this listener has already received from the same exporter, and an unknown "
                         "template is refused and counted rather than guessed at. Sampling is recorded on the flow, not "
                         "applied to the counters.")}

    # ---------------------------------------------------------------- lifecycle
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self.error = ""
        try:
            fam = socket.AF_INET6 if ":" in str(self.config["bind_host"]) else socket.AF_INET
            sock = socket.socket(fam, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.config["bind_host"], int(self.config["port"])))
            sock.settimeout(0.5)
        except OSError as exc:
            self.state, self.error = "error", f"{type(exc).__name__}: {exc}"
            log.error("netflow listener could not bind %s:%s: %s", self.config["bind_host"], self.config["port"], exc)
            return
        self._sock = sock
        self.bound_port = sock.getsockname()[1]
        self.state = "listening"
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._loop, name="netflow-listener", daemon=True)
        self._thread.start()
        self._writer = threading.Thread(target=self._write_loop, name="netflow-writer", daemon=True)
        self._writer.start()
        log.info("netflow listener on %s:%s", self.config["bind_host"], self.bound_port)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        for t in (self._thread, self._writer):
            if t and t.is_alive():
                t.join(timeout=timeout)
        self._thread = self._writer = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self.state == "listening":
            self.state = "off"

    def _loop(self) -> None:
        limit = int(self.config["max_datagram_bytes"])
        while not self._stop.is_set():
            try:
                data, peer = self._sock.recvfrom(limit + 1)  # type: ignore[union-attr]
            except socket.timeout:
                continue
            except OSError as exc:  # a closed socket at shutdown, or a real receive error
                if self._stop.is_set():
                    break
                self.counters["receive_errors"] += 1
                self.error = f"receive failed: {type(exc).__name__}: {exc}"
                log.warning("netflow receive error: %s", exc)
                time.sleep(0.2)
                continue
            peer_ip = str(peer[0]) if peer else ""
            if len(data) > limit:
                # refused before parsing: one packet cannot cost more memory than the limit
                self.counters["dropped_oversized"] += 1
                continue
            with self._lock:
                if len(self._queue) >= int(self.config["queue_max"]):
                    self.counters["dropped_overflow"] += 1
                    continue
                self._queue.append((peer_ip, data))
            self.counters["received"] += 1
            self.last_datagram_at = time.time()

    def _write_loop(self) -> None:
        while not self._stop.is_set() or self._queue:
            batch: list[tuple[str, bytes]] = []
            with self._lock:
                while self._queue and len(batch) < 200:
                    batch.append(self._queue.popleft())
            if not batch:
                time.sleep(0.1)
                continue
            for peer_ip, datagram in batch:
                try:
                    self._ingest(datagram, peer_ip)
                except Exception as exc:  # one bad datagram must not stop the writer
                    self.counters["write_errors"] += 1
                    log.warning("netflow ingest failed: %s: %s", type(exc).__name__, exc)

    def _ingest(self, datagram: bytes, exporter: str = "") -> None:
        version = int.from_bytes(datagram[:2], "big") if len(datagram) >= 2 else 0
        if version == 5:
            self.counters["v5_datagrams"] += 1
        elif version == 9:
            self.counters["v9_datagrams"] += 1
        elif version == 10:
            self.counters["ipfix_datagrams"] += 1
        parsed = parse_any(datagram, self.templates, exporter)
        self.counters["unmapped"] += len(parsed.unmapped)
        if not parsed.flows:
            return
        with self._lock:
            cid = self.capture_id or self._open_capture()
        rows = [(cid, i, __import__("json").dumps(f)) for i, f in enumerate(parsed.flows)]
        with self.db.transaction() as c:
            base = int(c.execute("SELECT COALESCE(MAX(position), -1) + 1 FROM ingest_flows WHERE capture_id=?",
                                 (cid,)).fetchone()[0])
            c.executemany("INSERT INTO ingest_flows(capture_id,position,record) VALUES (?,?,?)",
                          [(cid, base + i, rec) for (_, i, rec) in rows])
            c.execute("UPDATE capture_sessions SET packets_total=packets_total+?, bytes_total=bytes_total+?, "
                      "first_ts=COALESCE(MIN(first_ts, ?), ?), last_ts=MAX(COALESCE(last_ts, ?), ?) WHERE id=?",
                      (sum(f["packets_fwd"] for f in parsed.flows), sum(f["bytes_fwd"] for f in parsed.flows),
                       min(f["first_seen"] for f in parsed.flows), min(f["first_seen"] for f in parsed.flows),
                       max(f["last_seen"] for f in parsed.flows), max(f["last_seen"] for f in parsed.flows), cid))
        self.counters["flows"] += len(parsed.flows)

    def _open_capture(self) -> int:
        """A capture per collector run, created on the first datagram and replaced after a flush."""
        pid = self.config["project_id"] or self.db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
        name = f"NetFlow {self.config['bind_host']}:{self.bound_port} {time.strftime('%Y-%m-%d %H:%M', time.localtime())}"
        cid = self.db.execute(
            "INSERT INTO capture_sessions(project_id,source,name,file_path,file_size,status,created_at) VALUES (?,?,?,?,?,?,?)",
            (int(pid), "netflow", name, None, 0, "uploaded", time.time()))
        self.capture_id = int(cid)
        self.db.audit("system", "netflow.capture_opened", f"capture:{self.capture_id}", {"name": name, "port": self.bound_port})
        return self.capture_id

    def flush(self) -> dict[str, Any]:
        """Close the current capture for analysis and start a new one for what arrives next."""
        with self._lock:
            cid, self.capture_id = self.capture_id, None
        if cid is None:
            return {"capture_id": None, "flows": 0, "note": "no datagram has been received yet, so there is nothing to analyse"}
        return {"capture_id": cid, "flows": int(self.db.scalar("SELECT COUNT(*) FROM ingest_flows WHERE capture_id=?", (cid,)) or 0)}
