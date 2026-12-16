"""Analysis jobs: background execution, cancellation, and transactional persistence of results."""
from __future__ import annotations

import json
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from collections.abc import Callable
from typing import Any

from ..core.config import Settings
from ..database.db import Database, dumps, loads
from ..detection.baseline import load_persisted, update_baselines
from ..detection.correlation import correlate
from ..detection.engine import ALL_RULES, default_rule_rows, run_detection
from ..investigation.incidents import build_incident
from ..investigation.timeline import build_timeline
from ..processing.normalizer import ip_scope
from ..processing.pcapio import CaptureFormatError
from .pipeline import Cancelled, PipelineResult, process_capture

log = logging.getLogger("netshield.analysis")
WINDOW_SECONDS = 10
CORRELATION_WINDOW = 120.0


class ConflictError(Exception):
    pass


class NotFound(Exception):
    pass


def seed_rules(db: Database) -> None:
    """Insert missing rules (never overwrites user-edited params/enabled/severity)."""
    now = time.time()
    with db.transaction() as c:
        for r in default_rule_rows():
            c.execute(
                "INSERT OR IGNORE INTO detection_rules(id,name,description,category,severity,enabled,params,updated_at) VALUES (?,?,?,?,?,1,?,?)",
                (r["id"], r["name"], r["description"], r["category"], r["severity"], dumps(r["params"]), now),
            )


def load_rule_config(db: Database) -> dict[str, dict[str, Any]]:
    return {r["id"]: {"enabled": bool(r["enabled"]), "params": loads(r["params"], {}), "severity": r["severity"]} for r in db.query("SELECT * FROM detection_rules")}


class AnalysisService:
    def __init__(self, db: Database, settings: Settings):
        self.db, self.settings = db, settings
        self._pool = ThreadPoolExecutor(max_workers=settings.workers, thread_name_prefix="analysis")
        self._cancel: dict[int, threading.Event] = {}
        self._lock = threading.Lock()
        self.on_complete: Callable[[int], None] | None = None  # set by the service container (notifications)

    # -- control ---------------------------------------------------------
    def submit(self, capture_id: int) -> int:
        cap = self.db.one("SELECT id, status FROM capture_sessions WHERE id=?", (capture_id,))
        if cap is None:
            raise NotFound("capture not found")
        if cap["status"] == "capturing":
            raise ConflictError("capture is still running; stop it first")
        active = self.db.one("SELECT id FROM analysis_jobs WHERE capture_id=? AND status IN ('queued','running')", (capture_id,))
        if active:
            raise ConflictError(f"analysis job {active['id']} is already active for this capture")
        job_id = self.db.execute("INSERT INTO analysis_jobs(capture_id,status,stage,created_at) VALUES (?,?,?,?)", (capture_id, "queued", "queued", time.time()))
        with self._lock:
            self._cancel[job_id] = threading.Event()
        self.db.execute("UPDATE capture_sessions SET status='queued', error=NULL WHERE id=?", (capture_id,))
        self.db.audit("system", "analysis.submit", f"capture:{capture_id}", {"job_id": job_id})
        self._pool.submit(self._run, job_id, capture_id)
        return job_id

    def cancel(self, job_id: int) -> bool:
        row = self.db.one("SELECT status FROM analysis_jobs WHERE id=?", (job_id,))
        if row is None:
            raise NotFound("job not found")
        if row["status"] not in ("queued", "running"):
            return False
        with self._lock:
            ev = self._cancel.get(job_id)
        if ev:
            ev.set()
        self.db.execute("UPDATE analysis_jobs SET cancel_requested=1 WHERE id=?", (job_id,))
        return True

    def shutdown(self) -> None:
        with self._lock:
            for ev in self._cancel.values():
                ev.set()
        self._pool.shutdown(wait=True, cancel_futures=True)

    def wait(self, job_id: int, timeout: float = 120) -> dict[str, Any]:
        end = time.time() + timeout
        while time.time() < end:
            r = self.db.one("SELECT * FROM analysis_jobs WHERE id=?", (job_id,))
            if r and r["status"] in ("completed", "failed", "cancelled"):
                return dict(r)
            time.sleep(0.05)
        raise TimeoutError(f"job {job_id} did not finish in {timeout}s")

    # -- execution -------------------------------------------------------
    def _run(self, job_id: int, capture_id: int) -> None:
        with self._lock:
            ev = self._cancel.setdefault(job_id, threading.Event())
        # a worker thread has its own DB connection (Database is thread-local)
        db = self.db
        try:
            if ev.is_set():
                raise Cancelled()
            db.execute("UPDATE analysis_jobs SET status='running', stage='parsing', started_at=? WHERE id=?", (time.time(), job_id))
            db.execute("UPDATE capture_sessions SET status='analyzing' WHERE id=?", (capture_id,))
            cap = db.one("SELECT * FROM capture_sessions WHERE id=?", (capture_id,))
            if cap is None or not cap["file_path"]:
                raise CaptureFormatError("capture has no stored file")
            last = [0.0]

            def progress(frac: float, n: int) -> None:
                now = time.time()
                if now - last[0] >= 0.4:
                    last[0] = now
                    db.execute("UPDATE analysis_jobs SET progress=?, packets_processed=? WHERE id=?", (round(frac * 0.8, 4), n, job_id))

            res = process_capture(cap["file_path"], self.settings, source=cap["source"], iface=cap["interface"] or "", window_seconds=WINDOW_SECONDS, progress=progress, cancelled=ev.is_set)
            if ev.is_set():
                raise Cancelled()
            db.execute("UPDATE analysis_jobs SET stage='detecting', progress=0.85 WHERE id=?", (job_id,))
            ctx = res.ctx
            ctx.persisted = load_persisted(db, cap["project_id"], exclude_capture=capture_id)
            ctx.set_iocs([dict(r) for r in db.query("SELECT kind, value, CASE WHEN feed != '' THEN '[' || feed || '] ' || note ELSE note END AS note FROM iocs WHERE expires_at IS NULL OR expires_at > ?", (time.time(),))])
            ctx.external_alerts = [{**dict(r), "mitre": loads(r["mitre"], [])} for r in db.query("SELECT * FROM external_alerts WHERE capture_id=?", (capture_id,))]
            det = run_detection(ctx, load_rule_config(db))
            if ev.is_set():
                raise Cancelled()
            db.execute("UPDATE analysis_jobs SET stage='persisting', progress=0.92 WHERE id=?", (job_id,))
            summary = self._persist(cap, res, det)
            db.execute("UPDATE analysis_jobs SET status='completed', stage='done', progress=1, packets_processed=?, finished_at=? WHERE id=?", (res.ctx.packets, time.time(), job_id))
            db.audit("system", "analysis.completed", f"capture:{capture_id}", {"job_id": job_id, **summary})
            if self.on_complete:
                try:
                    self.on_complete(capture_id)
                except Exception:
                    logging.getLogger("netshield.analysis").exception("post-analysis hook failed")
        except Cancelled:
            db.execute("UPDATE analysis_jobs SET status='cancelled', stage='cancelled', finished_at=? WHERE id=?", (time.time(), job_id))
            db.execute("UPDATE capture_sessions SET status='cancelled' WHERE id=?", (capture_id,))
        except CaptureFormatError as exc:
            self._fail(job_id, capture_id, f"Unreadable capture: {exc}")
        except Exception as exc:  # report, never swallow
            log.exception("analysis job %s failed", job_id)
            self._fail(job_id, capture_id, f"Internal error: {type(exc).__name__}: {exc}")
        finally:
            with self._lock:
                self._cancel.pop(job_id, None)

    def rolling(self, capture_id: int, snapshot_path: str) -> dict[str, Any]:
        """Analyse a snapshot of a capture that is still being written. Same pipeline and rules as a final analysis, but the
        session stays 'capturing', no analysis job row is created and the behavioural baselines are NOT updated (partial data).
        The final analysis after the capture stops replaces these interim results."""
        db = self.db
        cap = db.one("SELECT * FROM capture_sessions WHERE id=?", (capture_id,))
        if cap is None or cap["status"] != "capturing":
            raise ConflictError("capture is not running")
        res = process_capture(snapshot_path, self.settings, source=cap["source"], iface=cap["interface"] or "", window_seconds=WINDOW_SECONDS)
        ctx = res.ctx
        ctx.persisted = load_persisted(db, cap["project_id"], exclude_capture=capture_id)
        ctx.set_iocs([dict(r) for r in db.query("SELECT kind, value, CASE WHEN feed != '' THEN '[' || feed || '] ' || note ELSE note END AS note FROM iocs WHERE expires_at IS NULL OR expires_at > ?", (time.time(),))])
        ctx.external_alerts = []
        det = run_detection(ctx, load_rule_config(db))
        summary = self._persist(cap, res, det, partial=True)
        db.audit("system", "analysis.rolling", f"capture:{capture_id}", summary)
        if self.on_complete:
            try:
                self.on_complete(capture_id)  # interim incidents can notify while the capture is still running
            except Exception:
                logging.getLogger("netshield.analysis").exception("post-analysis hook failed")
        return summary

    def _fail(self, job_id: int, capture_id: int, msg: str) -> None:
        self.db.execute("UPDATE analysis_jobs SET status='failed', stage='failed', error=?, finished_at=? WHERE id=?", (msg, time.time(), job_id))
        self.db.execute("UPDATE capture_sessions SET status='error', error=? WHERE id=?", (msg, capture_id))

    # -- persistence -----------------------------------------------------
    def _persist(self, cap: Any, res: PipelineResult, det: Any, partial: bool = False) -> dict[str, Any]:
        ctx, db = res.ctx, self.db
        cid, pid = cap["id"], cap["project_id"]
        now = time.time()
        cat_by_rule = {r.id: r.category for r in ALL_RULES}
        flow_ids: list[int] = []
        finding_ids: list[int] = []
        with db.transaction() as c:
            old_inc = {r["id"]: r for r in c.execute("SELECT id, category, src_ips, status FROM incidents WHERE capture_id=?", (cid,)).fetchall()}
            for t in ("flows", "devices", "findings", "traffic_buckets", "protocol_stats"):
                c.execute(f"DELETE FROM {t} WHERE capture_id=?", (cid,))
            # devices
            for ip, d in ctx.devices.items():
                mac = d.macs.most_common(1)[0][0] if d.macs else None
                c.execute(
                    "INSERT INTO devices(project_id,capture_id,ip,mac,scope,first_seen,last_seen,packets_out,packets_in,bytes_out,bytes_in) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (pid, cid, ip, mac, ip_scope(ip), d.first_seen, d.last_seen, d.packets_out, d.packets_in, d.bytes_out, d.bytes_in),
                )
            # flows: inserted in order; ids are read back (executemany does not update lastrowid)
            rows = [
                (pid, cid, f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.proto, f.app, f.first_seen, f.last_seen, f.packets_fwd, f.packets_rev, f.bytes_fwd, f.bytes_rev, f.tcp_flags, f.state)
                for f in ctx.flows
            ]
            for i in range(0, len(rows), 5000):
                c.executemany(
                    "INSERT INTO flows(project_id,capture_id,src_ip,dst_ip,src_port,dst_port,proto,app_proto,first_seen,last_seen,packets_fwd,packets_rev,bytes_fwd,bytes_rev,tcp_flags,state) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    rows[i : i + 5000],
                )
            flow_ids = [r[0] for r in c.execute("SELECT id FROM flows WHERE capture_id=? ORDER BY id", (cid,))]
            if len(flow_ids) != len(ctx.flows):
                raise RuntimeError("flow id mapping mismatch")
            c.executemany("INSERT INTO traffic_buckets(capture_id,bucket_ts,packets,bytes) VALUES (?,?,?,?)", [(cid, k * ctx.bucket, v[0], v[1]) for k, v in sorted(ctx.buckets.items())])
            c.executemany("INSERT INTO protocol_stats(capture_id,proto,packets,bytes) VALUES (?,?,?,?)", [(cid, k, v[0], v[1]) for k, v in ctx.proto_stats.items()])
            # findings
            for f in det.findings:
                fl_ids = [flow_ids[i] for i in f.flow_idx if i < len(flow_ids)]
                f.evidence["flow_ids"] = fl_ids
                cur = c.execute(
                    """INSERT INTO findings(project_id,capture_id,rule_id,title,severity,src_ip,dst_ips,first_seen,last_seen,summary,evidence,rule_score,confidence_score,risk_score,score_breakdown,created_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (pid, cid, f.rule_id, f.title, f.severity, f.src_ip, dumps(f.dst_ips), f.first_seen, f.last_seen, f.summary, dumps(f.evidence),
                     {"info": 15, "low": 30, "medium": 50, "high": 70, "critical": 90}.get(f.rule_severity, 50), f.confidence_score, f.risk_score, dumps(f.score_breakdown), now),
                )
                finding_ids.append(cur.lastrowid or 0)
            fdicts = {fid: {"id": fid, "rule_id": f.rule_id, "title": f.title, "first_seen": f.first_seen, "last_seen": f.last_seen, "summary": f.summary, "flow_ids": f.evidence.get("flow_ids", [])} for fid, f in zip(finding_ids, det.findings)}
            fid_of = {id(f): fid for fid, f in zip(finding_ids, det.findings)}
            flow_cache: dict[int, dict[str, Any]] = {}
            # incidents (update-in-place when the same activity was already an incident: keeps status & notes)
            groups = correlate(det.findings, CORRELATION_WINDOW)
            matched: set[int] = set()
            for g in groups:
                inc = build_incident(g, cat_by_rule)
                gids = [fid_of[id(f)] for f in g.findings]
                needed = {fid for f in (fdicts[x] for x in gids) for fid in f["flow_ids"][:1] + f["flow_ids"][-1:]}
                for fid in needed - flow_cache.keys():
                    r = c.execute("SELECT * FROM flows WHERE id=?", (fid,)).fetchone()
                    if r:
                        flow_cache[fid] = dict(r)
                timeline = build_timeline([fdicts[x] for x in gids], flow_cache)
                existing = next((i for i, r in old_inc.items() if i not in matched and r["category"] == inc["category"] and loads(r["src_ips"], []) == inc["src_ips"]), None)
                vals = (inc["title"], inc["category"], inc["severity"], inc["risk_score"], inc["confidence_score"], dumps(inc["score_breakdown"]), inc["first_seen"], inc["last_seen"],
                        dumps(inc["src_ips"]), dumps(inc["dst_ips"]), inc["summary"], dumps(inc["recommendations"]), dumps(timeline), now)
                if existing is not None:
                    matched.add(existing)
                    iid = existing
                    c.execute("UPDATE incidents SET title=?,category=?,severity=?,risk_score=?,confidence_score=?,score_breakdown=?,first_seen=?,last_seen=?,src_ips=?,dst_ips=?,summary=?,recommendations=?,timeline=?,updated_at=? WHERE id=?", vals + (iid,))
                    c.execute("DELETE FROM incident_evidence WHERE incident_id=?", (iid,))
                else:
                    cur = c.execute(
                        "INSERT INTO incidents(project_id,capture_id,title,category,severity,risk_score,confidence_score,score_breakdown,first_seen,last_seen,src_ips,dst_ips,summary,recommendations,timeline,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (pid, cid) + vals[:-1] + (now, now),
                    )
                    iid = cur.lastrowid or 0
                for fid in gids:
                    c.execute("UPDATE findings SET incident_id=? WHERE id=?", (iid, fid))
                    c.execute("INSERT INTO incident_evidence(incident_id,kind,ref_id,note) VALUES (?,?,?,?)", (iid, "finding", fid, fdicts[fid]["rule_id"]))
                    for fl in fdicts[fid]["flow_ids"]:
                        c.execute("INSERT INTO incident_evidence(incident_id,kind,ref_id,note) VALUES (?,?,?,?)", (iid, "flow", fl, fdicts[fid]["rule_id"]))
            for iid, r in old_inc.items():
                if iid in matched:
                    continue
                has_notes = c.execute("SELECT 1 FROM investigation_notes WHERE incident_id=? LIMIT 1", (iid,)).fetchone()
                if r["status"] == "new" and not has_notes:
                    c.execute("DELETE FROM incidents WHERE id=?", (iid,))
            c.execute("DELETE FROM tls_clients WHERE capture_id=?", (cid,))
            agg: dict[tuple[str, str], list[Any]] = {}
            for th in ctx.tls_hellos:
                if ip_scope(th.src) != "internal":
                    continue
                e = agg.setdefault((th.src, th.ja3), [0, set(), th.ts, th.ts, set()])
                e[0] += 1
                e[1].add(th.dst)
                e[2], e[3] = min(e[2], th.ts), max(e[3], th.ts)
                if th.sni and len(e[4]) < 5:
                    e[4].add(th.sni)
            c.executemany("INSERT INTO tls_clients(capture_id,src_ip,ja3,handshakes,servers,first_seen,last_seen,server_names) VALUES (?,?,?,?,?,?,?,?)",
                          [(cid, src, ja3, e[0], len(e[1]), e[2], e[3], dumps(sorted(e[4]))) for (src, ja3), e in list(agg.items())[:20000]])
            n_inc = c.execute("SELECT COUNT(*) FROM incidents WHERE capture_id=?", (cid,)).fetchone()[0]
            stats = {
                "flows": len(ctx.flows), "devices": len(ctx.devices), "findings": len(det.findings), "incidents": n_inc,
                "rule_counts": det.rule_counts, "rule_errors": det.rule_errors, "duplicates_suppressed": det.duplicates_suppressed,
                "cold_start_devices": len(det.cold_start_devices), "flows_evicted": res.flows_evicted, "truncated_by_packet_limit": res.truncated_by_limit,
                "dns_events": len(ctx.dns), "tls_hellos": len(ctx.tls_hellos), "tls_hellos_dropped": ctx.tls_dropped, "arp_events": len(ctx.arp), "capture_format": res.reader.format, "linktypes": sorted(res.reader.linktypes),
                "duplicate_packets_dropped": res.parse.duplicates,
            }
            prev = c.execute("SELECT stats FROM capture_sessions WHERE id=?", (cid,)).fetchone()
            try:
                prev_stats = json.loads(prev[0]) if prev and prev[0] else {}
            except ValueError:
                prev_stats = {}
            if isinstance(prev_stats.get("live"), dict):
                stats["live"] = prev_stats["live"]  # keep the capture helper's final status (stop reason, kernel drops, privilege drop)
            if partial:  # rolling analysis of a capture that is still running: keep it 'capturing', record progress, change nothing else
                stats["rolling"] = {"runs": int((prev_stats.get("rolling") or {}).get("runs", 0)) + 1, "last_run_at": now, "packets": res.parse.total, "findings": len(det.findings), "incidents": n_inc}
                c.execute("UPDATE capture_sessions SET packets_total=?, bytes_total=?, first_ts=?, last_ts=?, stats=? WHERE id=?", (res.parse.total, ctx.bytes, ctx.first_ts, ctx.last_ts, dumps(stats), cid))
                return {"findings": len(det.findings), "incidents": n_inc, "flows": len(ctx.flows), "partial": True}
            c.execute(
                "UPDATE capture_sessions SET status='analyzed', packets_total=?, packets_parsed=?, packets_malformed=?, bytes_total=?, first_ts=?, last_ts=?, parse_warnings=?, stats=?, error=NULL, finished_at=? WHERE id=?",
                (res.parse.total, res.parse.parsed, res.parse.malformed, ctx.bytes, ctx.first_ts, ctx.last_ts, dumps(res.parse.as_dict()), dumps(stats), now, cid),
            )
        # baselines are updated after the analysis transaction; windows near findings are excluded (contamination control)
        contaminated: dict[str, list[tuple[float, float]]] = {}
        for f in det.findings:
            contaminated.setdefault(f.entity, []).append((f.first_seen - WINDOW_SECONDS, f.last_seen + WINDOW_SECONDS))
        update_baselines(db, pid, cid, ctx, contaminated, WINDOW_SECONDS, {"window_seconds": WINDOW_SECONDS, "method": "median/MAD"})
        return {"findings": len(det.findings), "incidents": stats["incidents"], "flows": len(ctx.flows)}
