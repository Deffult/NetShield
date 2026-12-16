"""Service container: one object wiring DB, settings, analysis service and live-capture manager."""
from __future__ import annotations

import logging
import os
import time
from typing import Any

from ..collectors.live import LiveCaptureManager
from ..core.config import Settings
from ..database.db import Database, dumps, loads
from .auth import AuthService
from .notify import Notifier
from .analysis import AnalysisService, seed_rules

log = logging.getLogger("netshield.services")
DEFAULT_APP_SETTINGS: dict[str, Any] = {"live_defaults": {"max_seconds": 120, "max_packets": 50_000}, "retention_days": 0}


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
        self.notifier = Notifier(self.db)
        self.analysis.on_complete = self.notifier.after_analysis
        self.live = LiveCaptureManager(self.db, settings, on_finished=self._analyze_live, on_rolling=self.analysis.rolling)
        self._recover_jobs()
        self.live.start_monitor()
        days = self.get_settings()["retention_days"]
        if days:
            self.purge(days)

    def _analyze_live(self, capture_id: int) -> None:
        self.analysis.submit(capture_id)

    def _recover_jobs(self) -> None:
        # jobs interrupted by a restart can never finish: mark them so the UI is truthful
        self.db.execute("UPDATE analysis_jobs SET status='failed', stage='failed', error='interrupted by restart', finished_at=? WHERE status IN ('queued','running')", (time.time(),))
        self.db.execute("UPDATE capture_sessions SET status='error', error='analysis interrupted by restart' WHERE status IN ('queued','analyzing')")

    def get_settings(self) -> dict[str, Any]:
        r = self.db.one("SELECT value FROM settings WHERE key='app'")
        cur = loads(r["value"], {}) if r else {}
        return {"live_defaults": {**DEFAULT_APP_SETTINGS["live_defaults"], **cur.get("live_defaults", {})}, "retention_days": cur.get("retention_days", 0)}

    def save_settings(self, s: dict[str, Any]) -> None:
        self.db.execute("INSERT INTO settings(key,value,updated_at) VALUES ('app',?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at", (dumps(s), time.time()))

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

    def shutdown(self) -> None:
        self.live.shutdown()
        self.analysis.shutdown()
