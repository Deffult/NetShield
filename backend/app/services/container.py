"""Service container: one object wiring DB, settings, analysis service and live-capture manager."""
from __future__ import annotations

import logging
import os
import socket
import time
from typing import Any

from ..collectors.live import LiveCaptureManager
from ..core.config import Settings
from ..database.db import Database, dumps, loads
from .auth import AuthService
from .notify import Notifier
from . import escalation
from . import queue as job_queue
from . import retention
from . import directory_sync, sensor_health
from .hunts import HuntRunner
from .netflow_collector import NetFlowCollector
from .syslog_ingest import SyslogIngest
from .scheduler import DirectoryScheduler, EscalationScheduler, RetentionScheduler, SensorHealthScheduler
from .analysis import AnalysisService, seed_rules

log = logging.getLogger("netshield.services")
# escalation_sweep_seconds is the timer that fires escalation steps. It is on by default: escalation that waits for
# someone to open the board is not escalation. 0 turns it off.
DEFAULT_ESCALATION_SWEEP_SECONDS = 60.0
DEFAULT_APP_SETTINGS: dict[str, Any] = {"live_defaults": {"max_seconds": 120, "max_packets": 50_000}, "retention_days": 0,
                                        "escalation_sweep_seconds": DEFAULT_ESCALATION_SWEEP_SECONDS}


class Services:
    def __init__(self, settings: Settings):
        settings.ensure_dirs()
        self.settings = settings
        self.db = Database(settings.db_path)
        self.db.init_schema()
        seed_rules(self.db)
        if self.db.scalar("SELECT COUNT(*) FROM projects") == 0:
            now = time.time()
            self.db.execute("INSERT INTO projects(name,description,created_at,updated_at) VALUES (?,?,?,?)", ("Default", "Default project", now, now))
        self.auth = AuthService(self.db, settings)
        self.analysis = AnalysisService(self.db, settings)
        self.notifier = Notifier(self.db, settings)
        self.analysis.on_complete = self.notifier.after_analysis
        self.live = LiveCaptureManager(self.db, settings, on_finished=self._analyze_live, on_rolling=self.analysis.rolling)
        self._recover_jobs()
        self.workers: list[Any] = []
        if settings.worker_enabled:
            for i in range(max(1, settings.worker_count)):
                w = job_queue.Worker(self.db, self.analysis.run_job, name=f"{socket.gethostname()}-{os.getpid()}-w{i}")
                w.start()
                self.workers.append(w)
        self.live.start_monitor()
        hours = self.get_settings().get("retention_interval_hours", 0) or 0
        self.retention_scheduler = RetentionScheduler(self.retention_apply, lambda: self.get_settings()["retention"],
                                                      interval_seconds=float(hours) * 3600)
        self.retention_scheduler.start()
        # the escalation sweep: the same timer shape, short interval, so a step fires with no request in flight
        self.escalation_scheduler = EscalationScheduler(self.sweep_escalations, self._has_escalation_steps,
                                                        interval_seconds=float(self.get_settings()["escalation_sweep_seconds"]))
        self.escalation_scheduler.start()
        # retro-hunts: a daemon that walks pending hunts a batch at a time, so a restart resumes them
        self.hunts = HuntRunner(self.db)
        self.hunts.start()
        # the NetFlow listener: off unless an admin turns it on (it is an unauthenticated UDP port)
        self.netflow = NetFlowCollector(self.db, settings)
        cfg = self.get_settings().get("netflow") or {}
        if cfg.get("enabled"):
            self.netflow.configure(cfg)
        # the syslog listener: off unless an admin turns it on, for the same reason as the NetFlow one
        self.syslog = SyslogIngest(self.db, settings)
        syslog_cfg = self.get_settings().get("syslog_ingest") or {}
        if syslog_cfg.get("enabled"):
            self.syslog.configure(syslog_cfg)
        # the directory group sync: off unless an admin enables a directory and sets an interval
        self.directory_scheduler = DirectoryScheduler(self.sweep_directory, self._directory_active,
                                                      interval_seconds=float(self.directory_config()["sync_seconds"]))
        self.directory_scheduler.start()
        # sensor health: the timer that turns "no data for longer than expected" into an alert of its own
        self.sensor_health_scheduler = SensorHealthScheduler(self.sweep_sensor_health, self._watches_sensors,
                                                             interval_seconds=float(self.sensor_health_config()["sweep_seconds"]))
        self.sensor_health_scheduler.start()
        days = self.get_settings()["retention_days"]
        if days:
            self.purge(days)

    def _analyze_live(self, capture_id: int) -> None:
        self.analysis.submit(capture_id)

    def _recover_jobs(self) -> None:
        """Queued jobs stay queued (a worker will take them); running jobs whose worker died are re-queued.

        This replaces the old behaviour of failing every job at startup: a restart now resumes work instead of
        throwing it away, and a job that keeps dying is failed with a reason after its attempts are used up.
        """
        job_queue.ensure_schema(self.db)
        out = job_queue.recover(self.db)
        if out["requeued"] or out["failed"]:
            logging.getLogger("netshield.queue").warning("queue recovery: %s re-queued, %s failed", out["requeued"], out["failed"])
        self.db.execute("UPDATE capture_sessions SET status='queued' WHERE status='analyzing' AND id IN (SELECT capture_id FROM analysis_jobs WHERE status='queued')")

    def get_settings(self) -> dict[str, Any]:
        r = self.db.one("SELECT value FROM settings WHERE key='app'")
        cur = loads(r["value"], {}) if r else {}
        return {"live_defaults": {**DEFAULT_APP_SETTINGS["live_defaults"], **cur.get("live_defaults", {})},
                "retention_days": cur.get("retention_days", 0), "retention": retention.policy(cur.get("retention")),
                "retention_interval_hours": cur.get("retention_interval_hours", 0),
                "escalation_sweep_seconds": cur.get("escalation_sweep_seconds", DEFAULT_ESCALATION_SWEEP_SECONDS),
                "netflow": cur.get("netflow", {}), "sensor_health": cur.get("sensor_health", {}),
                "syslog_ingest": cur.get("syslog_ingest", {}),
                "directory": cur.get("directory", {})}

    # ------------------------------------------------------------ escalation sweep (runs on the timer)
    def _has_escalation_steps(self) -> bool:
        return any(p["enabled"] for p in escalation.policies(self.db))

    def sweep_escalations(self) -> dict[str, Any]:
        """The scheduled escalation sweep. No request is involved; the claim in the sweep is what keeps it single."""
        return escalation.sweep(self.db, self.notifier)

    # ------------------------------------------------------------ directory sync (runs on the timer)
    def directory_config(self) -> dict[str, Any]:
        return directory_sync.config(self.get_settings().get("directory"))

    def _directory_active(self) -> bool:
        cfg = self.directory_config()
        return bool(cfg["enabled"] and cfg["sync_seconds"] > 0)

    def sweep_directory(self) -> dict[str, Any]:
        """The scheduled group sync. A failed run changes nothing, so the timer can keep firing safely."""
        return directory_sync.sync(self.db, self.settings, self.directory_config())

    def set_directory_interval(self, seconds: float) -> None:
        self.directory_scheduler.set_interval(seconds)

    # ------------------------------------------------------------ sensor health (runs on the timer)
    def sensor_health_config(self) -> dict[str, int]:
        return sensor_health.config(self.get_settings().get("sensor_health"))

    def _watches_sensors(self) -> bool:
        return sensor_health.watched(self.sensor_health_config())

    def sweep_sensor_health(self) -> dict[str, Any]:
        """The scheduled check for silence. One alert per transition into stale, recorded before it is delivered."""
        return sensor_health.sweep(self.db, self.notifier, self.netflow, self.sensor_health_config())

    def set_sensor_health_interval(self, seconds: float) -> None:
        """Apply a changed cadence to the running timer, so the change does not need a restart."""
        self.sensor_health_scheduler.set_interval(seconds)

    def set_escalation_interval(self, seconds: float) -> None:
        """Apply a changed cadence to the running timer, so the change does not need a restart."""
        self.escalation_scheduler.set_interval(seconds)

    def retention_plan(self, now: float | None = None) -> dict[str, Any]:
        return retention.plan(self.db, self.get_settings()["retention"], now)

    def retention_apply(self, now: float | None = None) -> dict[str, Any]:
        return retention.apply(self.db, self.get_settings()["retention"], now)

    def save_settings(self, s: dict[str, Any]) -> None:
        self.db.execute("INSERT INTO settings(key,value,updated_at) VALUES ('app',?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", (dumps(s), time.time()))

    def version(self) -> str:
        return "1.0.0"

    def purge(self, days: int) -> int:
        """Delete finished captures (and files) older than ``days``. Returns number removed."""
        cutoff = time.time() - days * 86400
        n = 0
        for r in self.db.query("SELECT id, file_path FROM capture_sessions WHERE created_at < ? AND status NOT IN ('capturing','queued','analyzing')", (cutoff,)):
            if r["file_path"]:
                try:
                    os.unlink(r["file_path"])
                except OSError:
                    pass
            self.db.execute("DELETE FROM capture_sessions WHERE id=?", (r["id"],))
            n += 1
        if n:
            self.db.audit("system", "retention.purge", "", {"days": days, "captures_removed": n})
        return n

    def retention_preview(self, days: int) -> dict[str, Any]:
        """What retention would delete, per data class, without deleting anything."""
        cutoff = time.time() - days * 86400
        rows = self.db.query("SELECT id, name, created_at, file_size, status FROM capture_sessions WHERE created_at < ? AND status NOT IN ('capturing','queued','analyzing') ORDER BY created_at", (cutoff,))
        ids = [r["id"] for r in rows]
        marks = ",".join("?" * len(ids)) or "NULL"
        findings = int(self.db.scalar(f"SELECT COUNT(*) FROM findings WHERE capture_id IN ({marks})", ids) or 0) if ids else 0
        incidents = int(self.db.scalar(f"SELECT COUNT(*) FROM incidents WHERE capture_id IN ({marks})", ids) or 0) if ids else 0
        return {"dry_run": True, "retention_days": days, "cutoff": cutoff,
                "captures": [{"id": r["id"], "name": r["name"], "created_at": r["created_at"], "bytes": r["file_size"]} for r in rows],
                "counts": {"captures": len(rows), "findings": findings, "incidents": incidents, "bytes_on_disk": sum(int(r["file_size"] or 0) for r in rows)},
                "note": "Findings and incidents are deleted with their capture (the schema cascades). Nothing has been deleted yet; call again without dry_run to do it."}

    def shutdown(self) -> None:
        if getattr(self, "retention_scheduler", None):
            self.retention_scheduler.stop()
        if getattr(self, "escalation_scheduler", None):
            self.escalation_scheduler.stop()
        if getattr(self, "netflow", None):
            self.netflow.stop()
        if getattr(self, "syslog", None):
            self.syslog.stop()
        if getattr(self, "hunts", None):
            self.hunts.stop()
        if getattr(self, "sensor_health_scheduler", None):
            self.sensor_health_scheduler.stop()
        if getattr(self, "directory_scheduler", None):
            self.directory_scheduler.stop()
        for w in getattr(self, "workers", []):
            w.stop()
        self.live.shutdown()
        self.analysis.shutdown()
