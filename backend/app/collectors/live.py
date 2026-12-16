"""Live capture manager: supervises the privileged helper process (separate from the API process).

The API never opens raw sockets. It validates input, spawns ``python -m app.collectors.capture_helper``
(argv list, no shell), watches its status file, and hands the resulting PCAP to the same analysis
pipeline used for uploads. To run the helper with privileges while the API stays unprivileged set
NETSHIELD_CAPTURE_HELPER_PREFIX (e.g. "sudo -n" with a sudoers rule) or grant CAP_NET_RAW to the interpreter.
"""
from __future__ import annotations

import json
import logging
import shutil
import os
import shlex
import signal
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from ..core.config import Settings
from ..database.db import Database, dumps
from .filters import FilterError, validate_filter
from .interfaces import capture_permission, list_interfaces, valid_ifname

log = logging.getLogger("netshield.live")
STATUS_SIZE = 2048
BACKEND_DIR = Path(__file__).resolve().parents[2]


class LiveError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


class _Limited:
    """File-like wrapper that reads at most ``limit`` bytes."""

    def __init__(self, f: Any, limit: int):
        self.f, self.left = f, limit

    def read(self, n: int = -1) -> bytes:
        n = self.left if n < 0 else min(n, self.left)
        data: bytes = self.f.read(n)
        self.left -= len(data)
        return data


class LiveCaptureManager:
    def __init__(self, db: Database, settings: Settings, on_finished: Callable[[int], None] | None = None,
                 on_rolling: Callable[[int, str], Any] | None = None):
        self.db, self.settings, self.on_finished, self.on_rolling = db, settings, on_finished, on_rolling
        self._roll_locks: dict[int, threading.Lock] = {}
        self._roll_last: dict[int, float] = {}
        self._roll_size: dict[int, int] = {}
        self._roll_errors: dict[int, str] = {}
        self._procs: dict[int, tuple[subprocess.Popen, Path]] = {}
        self._lock = threading.RLock()
        self._stop_monitor = threading.Event()
        self._monitor = threading.Thread(target=self._watch, name="live-monitor", daemon=True)

    def start_monitor(self) -> None:
        # sessions left in 'capturing' by a previous process can no longer be controlled
        for r in self.db.query("SELECT id FROM capture_sessions WHERE status='capturing'"):
            self.db.execute("UPDATE capture_sessions SET status='error', error='interrupted: NetShield restarted while capturing' WHERE id=?", (r["id"],))
        self._monitor.start()

    # ------------------------------------------------------------------
    def start(self, project_id: int, interface: str, capture_filter: str, name: str | None, max_seconds: int | None, max_packets: int | None) -> dict[str, Any]:
        if not valid_ifname(interface):
            raise LiveError("invalid interface name", 422)
        if interface not in {i["name"] for i in list_interfaces()}:
            raise LiveError(f"interface {interface!r} does not exist on this host", 404)
        try:
            flt = validate_filter(capture_filter)
        except FilterError as exc:
            raise LiveError(f"invalid capture filter: {exc}", 422) from None
        if not self.db.one("SELECT id FROM projects WHERE id=?", (project_id,)):
            raise LiveError("project not found", 404)
        secs = min(max_seconds or self.settings.live_max_seconds, self.settings.live_max_seconds)
        pkts = min(max_packets or self.settings.live_max_packets, self.settings.live_max_packets)
        with self._lock:
            self._reap()
            if self._procs:
                raise LiveError("a live capture is already running; stop it first (one at a time to bound resource use)", 409)
            token = uuid.uuid4().hex
            out = self.settings.live_dir / f"{token}.pcap"
            status = self.settings.live_dir / f"{token}.status.json"
            self.settings.live_dir.mkdir(parents=True, exist_ok=True)
            out.touch(mode=0o666)  # helper may drop privileges; the file must stay writable for it
            status.touch(mode=0o666)
            cid = self.db.execute(
                "INSERT INTO capture_sessions(project_id,source,name,file_path,interface,capture_filter,status,created_at) VALUES (?,?,?,?,?,?,?,?)",
                (project_id, "live", (name or f"live-{interface}-{time.strftime('%H%M%S')}")[:100], str(out), interface, flt, "capturing", time.time()),
            )
            prefix = shlex.split(os.environ.get("NETSHIELD_CAPTURE_HELPER_PREFIX", ""))
            cmd = prefix + [sys.executable, "-m", "app.collectors.capture_helper", "--iface", interface, "--filter", flt, "--out", str(out), "--status", str(status),
                            "--max-seconds", str(secs), "--max-packets", str(pkts), "--max-bytes", str(self.settings.live_max_bytes)]
            logf = open(self.settings.live_dir / f"{token}.log", "wb")
            try:
                proc = subprocess.Popen(cmd, cwd=BACKEND_DIR, stdin=subprocess.DEVNULL, stdout=logf, stderr=subprocess.STDOUT, shell=False, close_fds=True)
            except OSError as exc:
                self.db.execute("UPDATE capture_sessions SET status='error', error=? WHERE id=?", (f"cannot start capture helper: {exc}", cid))
                raise LiveError(f"cannot start capture helper: {exc}", 500) from None
            finally:
                logf.close()
            self._procs[cid] = (proc, status)
        self.db.audit("user", "capture.live.start", f"capture:{cid}", {"interface": interface, "filter": flt, "max_seconds": secs, "max_packets": pkts})
        # fail fast with the real reason (permissions, bad interface) instead of a silently dead capture
        deadline = time.time() + 3
        while time.time() < deadline:
            st = self.read_status(status)
            if st.get("state") in ("running", "error", "stopped") or proc.poll() is not None:
                break
            time.sleep(0.05)
        self._reap()
        row = self.db.one("SELECT * FROM capture_sessions WHERE id=?", (cid,))
        if row and row["status"] == "error":
            raise LiveError(row["error"] or "capture failed to start", 409)
        return {"capture_id": cid, "status": "capturing", "interface": interface, "filter": flt, "max_seconds": secs, "max_packets": pkts}

    def stop(self, capture_id: int) -> dict[str, Any]:
        with self._lock:
            entry = self._procs.get(capture_id)
        if entry is None:
            row = self.db.one("SELECT status FROM capture_sessions WHERE id=? AND source='live'", (capture_id,))
            if row is None:
                raise LiveError("live capture not found", 404)
            raise LiveError(f"capture is not running (status: {row['status']})", 409)
        proc, _ = entry
        proc.send_signal(signal.SIGTERM)  # graceful: helper flushes and closes the PCAP
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            log.warning("capture helper did not exit in time; killing")
            proc.kill()
            proc.wait(timeout=5)
        self.db.audit("user", "capture.live.stop", f"capture:{capture_id}")
        self._reap()
        row = self.db.one("SELECT * FROM capture_sessions WHERE id=?", (capture_id,))
        return dict(row) if row else {}

    def status(self, capture_id: int) -> dict[str, Any]:
        with self._lock:
            entry = self._procs.get(capture_id)
        if entry:
            return self.read_status(entry[1])
        row = self.db.one("SELECT stats FROM capture_sessions WHERE id=?", (capture_id,))
        return json.loads(row["stats"]).get("live", {}) if row and row["stats"] else {}

    @staticmethod
    def read_status(path: Path) -> dict[str, Any]:
        try:
            raw = path.read_bytes()[:STATUS_SIZE].strip()
            return json.loads(raw) if raw else {}
        except (OSError, ValueError):
            return {}

    # ------------------------------------------------------------------
    def _reap(self) -> None:
        """Finalise sessions whose helper process has exited (stopped, hit a limit, or failed)."""
        done: list[tuple[int, subprocess.Popen, Path]] = []
        with self._lock:
            for cid, (proc, status_path) in list(self._procs.items()):
                if proc.poll() is not None:
                    del self._procs[cid]
                    done.append((cid, proc, status_path))
        for cid, proc, st_path in done:
            with self._roll_locks.setdefault(cid, threading.Lock()):  # an in-flight rolling analysis must finish before the final one starts
                pass
            self._roll_last.pop(cid, None)
            self._roll_size.pop(cid, None)
            st: dict[str, Any] = self.read_status(st_path)
            if proc.returncode != 0 or st.get("state") == "error":
                msg = st.get("error") or f"capture helper exited with code {proc.returncode}"
                self.db.execute("UPDATE capture_sessions SET status='error', error=?, stats=?, finished_at=? WHERE id=?", (msg, dumps({"live": st}), time.time(), cid))
                continue
            fpath = self.db.scalar("SELECT file_path FROM capture_sessions WHERE id=?", (cid,)) or ""
            fsize = os.path.getsize(fpath) if os.path.exists(fpath) else 0
            self.db.execute(
                "UPDATE capture_sessions SET status='captured', packets_total=?, file_size=?, stats=?, finished_at=? WHERE id=?",
                (st.get("packets", 0), fsize, dumps({"live": st}), time.time(), cid),
            )
            if self.on_finished and st.get("packets", 0) > 0:
                try:
                    self.on_finished(cid)  # same pipeline as uploaded PCAPs
                except Exception:
                    log.exception("could not start analysis for live capture %s", cid)

    def rolling_interval(self) -> int:
        n = self.settings.live_rolling_seconds
        return 0 if n <= 0 else max(5, n)

    def rolling_tick(self, now: float | None = None) -> list[int]:
        """Run one rolling analysis for each running capture that is due and has grown. Returns the capture ids analysed.
        The interval is measured from the END of the previous run, so slow analyses cannot pile up."""
        interval = self.rolling_interval()
        done: list[int] = []
        if not interval or self.on_rolling is None:
            return done
        with self._lock:
            running = {cid: (e[0], self._file_of(cid)) for cid, e in self._procs.items()}
        for cid, (proc, path) in running.items():
            t = time.time() if now is None else now
            if proc.poll() is not None or t - self._roll_last.get(cid, 0.0) < interval or not path:
                continue
            lock = self._roll_locks.setdefault(cid, threading.Lock())
            if not lock.acquire(blocking=False):
                continue
            try:
                size = os.path.getsize(path) if os.path.exists(path) else 0
                if size <= 24 or size == self._roll_size.get(cid):
                    self._roll_last[cid] = time.time()
                    continue  # nothing new since the last snapshot
                snap = self.settings.live_dir / f"{Path(path).stem}.rolling.pcap"
                with open(path, "rb") as src, open(snap, "wb") as dst:
                    shutil.copyfileobj(_Limited(src, size), dst)  # a private copy of the first `size` bytes: the helper keeps writing the original
                try:
                    assert self.on_rolling is not None
                    self.on_rolling(cid, str(snap))
                    self._roll_size[cid] = size
                    self._roll_errors.pop(cid, None)
                    done.append(cid)
                except Exception as exc:
                    log.exception("rolling analysis failed for capture %s", cid)
                    self._roll_errors[cid] = f"{type(exc).__name__}: {exc}"
                finally:
                    snap.unlink(missing_ok=True)
                    self._roll_last[cid] = time.time()
            finally:
                lock.release()
        return done

    def _file_of(self, cid: int) -> str:
        return self.db.scalar("SELECT file_path FROM capture_sessions WHERE id=?", (cid,)) or ""

    def rolling_error(self, cid: int) -> str | None:
        return self._roll_errors.get(cid)

    def _watch(self) -> None:
        while not self._stop_monitor.wait(1.0):
            try:
                self._reap()
                self.rolling_tick()
            except Exception:
                log.exception("live monitor error")

    def shutdown(self) -> None:
        """Graceful shutdown: stop every running capture so PCAPs are flushed and closed."""
        self._stop_monitor.set()
        for cid in list(self._procs):
            try:
                self.stop(cid)
            except LiveError:
                pass
        permission = capture_permission()
        log.info("live capture manager stopped (capture permission available=%s)", permission["available"])
