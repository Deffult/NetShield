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
from ..detection.profiles import load_profiles, record_drift, update_profiles
from ..detection.rules.host_egress import update_egress_history
from ..detection.tls_history import load_inventory, update_inventory
from ..detection.correlation import correlate
from .rule_studio import load_enabled_rules
from .assets import sync_assets
from ..detection.engine import ALL_RULES, default_rule_rows, run_detection
from ..investigation.incidents import build_incident
from ..investigation.timeline import build_timeline
from ..processing.normalizer import ip_scope
from ..processing.pcapio import CaptureFormatError
from .pipeline import Cancelled, CaptureStream, PipelineResult, flows_from_records, process_capture
from . import profiles as profile_svc
from . import queue as job_queue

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


def profile_config(db: Database, project_id: int | None) -> dict[str, dict[str, Any]]:
    """The rule configuration with the project's threshold profile merged in (stored rule params still win)."""
    config = load_rule_config(db)
    if project_id is None:
        return config
    try:
        return profile_svc.apply_to_config(config, profile_svc.for_project(db, project_id))
    except Exception:  # a broken profile must not stop an analysis; the rule defaults still apply
        return config


def load_rule_config(db: Database) -> dict[str, dict[str, Any]]:
    return {r["id"]: {"enabled": bool(r["enabled"]), "params": loads(r["params"], {}), "severity": r["severity"],
                      "edited": bool(r["edited_at"])} for r in db.query("SELECT * FROM detection_rules")}


class AnalysisService:
    def __init__(self, db: Database, settings: Settings):
        self.db, self.settings = db, settings
        self._pool = ThreadPoolExecutor(max_workers=settings.workers, thread_name_prefix="analysis")
        self._cancel: dict[int, threading.Event] = {}
        self._lock = threading.Lock()
        # Rolling snapshots of a live capture reuse one stream per capture, so a pass parses only the bytes added since
        # the previous one. The state is in memory on purpose: it is dropped with the process, and a pass that finds no
        # stream (after a restart) reads the file from the start rather than trusting a stale offset.
        self._streams: dict[int, CaptureStream] = {}
        self.on_complete: Callable[[int], None] | None = None  # set by the service container (notifications)

    # -- control ---------------------------------------------------------
    def submit(self, capture_id: int) -> int:
        """Queue an analysis. With the worker enabled the job waits for a worker; otherwise it runs on the pool."""
        cap = self.db.one("SELECT id, status FROM capture_sessions WHERE id=?", (capture_id,))
        if cap is None:
            raise NotFound("capture not found")
        if cap["status"] == "capturing":
            raise ConflictError("capture is still running; stop it first")
        active = self.db.one("SELECT id FROM analysis_jobs WHERE capture_id=? AND status IN ('queued','running')", (capture_id,))
        if active:
            raise ConflictError(f"analysis job {active['id']} is already active for this capture")
        job_id = job_queue.enqueue(self.db, capture_id, self.settings.queue_max)  # raises QueueFull when saturated
        with self._lock:
            self._cancel[job_id] = threading.Event()
        self.db.execute("UPDATE capture_sessions SET status='queued', error=NULL WHERE id=?", (capture_id,))
        self.db.audit("system", "analysis.submit", f"capture:{capture_id}", {"job_id": job_id, "queue": job_queue.depth(self.db)})
        if not self.settings.worker_enabled:
            self._pool.submit(self._run, job_id, capture_id)  # legacy path: run in-process, no worker loop
        return job_id

    def run_job(self, job_id: int, capture_id: int, beat: Any = None) -> None:
        """Entry point used by the queue worker; ``beat`` extends the job's lease while it runs."""
        self._run(job_id, capture_id, beat)

    def cancel_and_wait(self, job_id: int, timeout: float = 3.0) -> dict[str, Any]:
        """Request cancellation and report what actually happened, not what was asked for.

        Setting the event is a request; the work stops when the worker next checks it (every 1024 packets, and at each
        stage boundary). So this waits, briefly, for the job row to reach a terminal state and reports the row's real
        status. If the deadline passes with the job still running it says so - ``stopped: false`` - rather than telling
        the caller a cancel succeeded while packets are still being parsed.
        """
        started = time.monotonic()
        row = self.db.one("SELECT status, capture_id FROM analysis_jobs WHERE id=?", (job_id,))
        if row is None:
            raise NotFound("job not found")
        if row["status"] not in ("queued", "running"):
            return {"job_id": job_id, "capture_id": row["capture_id"], "status": row["status"], "stopped": True,
                    "waited_ms": 0, "note": f"the job had already ended ({row['status']}); nothing to cancel", "was_running": False}
        self.cancel(job_id)
        deadline = started + max(0.0, timeout)
        status = row["status"]
        while time.monotonic() < deadline:
            fresh = self.db.one("SELECT status FROM analysis_jobs WHERE id=?", (job_id,))
            if fresh is not None:
                status = fresh["status"]
                if status not in ("queued", "running"):
                    break
            time.sleep(0.02)
        waited = int((time.monotonic() - started) * 1000)
        stopped = status not in ("queued", "running")
        if status == "cancelled":
            note = "cancelled and stopped"
        elif stopped:
            note = f"the job ended {status} before the cancel landed"
        else:
            note = ("still running: the cancel is recorded and the worker stops at its next checkpoint "
                    f"(every 1024 packets); it did not stop within {waited} ms")
        return {"job_id": job_id, "capture_id": row["capture_id"], "status": status, "stopped": stopped,
                "waited_ms": waited, "note": note, "was_running": True}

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
    def _run(self, job_id: int, capture_id: int, beat: Any = None) -> None:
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
            if cap is None:
                raise CaptureFormatError("capture does not exist")
            last = [0.0]

            def progress(frac: float, n: int) -> None:
                now = time.time()
                if beat is not None:
                    beat()
                if now - last[0] >= 0.4:
                    last[0] = now
                    db.execute("UPDATE analysis_jobs SET progress=?, packets_processed=? WHERE id=?", (round(frac * 0.8, 4), n, job_id))

            if cap["file_path"]:
                with self._lock:
                    stream = self._streams.get(capture_id)
                if stream is not None:
                    # a rolling pass already parsed part of this file: finish it from where that pass stopped
                    res = stream.feed(cap["file_path"], progress=progress, cancelled=ev.is_set)
                    stream.finish()  # the capture is complete: close every open flow before detection and persistence
                else:
                    res = process_capture(cap["file_path"], self.settings, source=cap["source"], iface=cap["interface"] or "", window_seconds=WINDOW_SECONDS, progress=progress, cancelled=ev.is_set)
            else:
                # a capture with no file came from a log source: build the context from the records the import staged.
                # Its capabilities are flows only, so rules that read packets are skipped with a reason (see Rule.needs).
                records = [loads(r["record"], {}) for r in db.query("SELECT record FROM ingest_flows WHERE capture_id=? ORDER BY position", (capture_id,))]
                if not records:
                    raise CaptureFormatError("capture has no stored file and no imported flow records")
                res = flows_from_records(records, WINDOW_SECONDS, origin=cap["source"])
            if ev.is_set():
                raise Cancelled()
            db.execute("UPDATE analysis_jobs SET stage='detecting', progress=0.85 WHERE id=?", (job_id,))
            ctx = res.ctx
            ctx.persisted = load_persisted(db, cap["project_id"], exclude_capture=capture_id)
            ctx.profiles = load_profiles(db, cap["project_id"])
            ctx.tls_history = load_inventory(db, cap["project_id"], exclude_capture=capture_id)
            ctx.set_iocs([dict(r) for r in db.query("SELECT kind, value, CASE WHEN feed != '' THEN '[' || feed || '] ' || note ELSE note END AS note FROM iocs WHERE expires_at IS NULL OR expires_at > ?", (time.time(),))])
            ctx.external_alerts = [{**dict(r), "mitre": loads(r["mitre"], [])} for r in db.query("SELECT * FROM external_alerts WHERE capture_id=?", (capture_id,))]
            det = run_detection(ctx, profile_config(db, cap["project_id"]), load_enabled_rules(db), budget_ms=self.settings.rule_budget_ms)
            if ev.is_set():
                raise Cancelled()
            db.execute("UPDATE analysis_jobs SET stage='persisting', progress=0.92 WHERE id=?", (job_id,))
            summary = self._persist(cap, res, det, analysed_offset=res.reader.end_offset)
            if cap["file_path"] and stream is not None:
                stream.commit()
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
                self._streams.pop(capture_id, None)  # the final analysis consumed the stream

    def rolling(self, capture_id: int, snapshot_path: str) -> dict[str, Any]:
        """Analyse a snapshot of a capture that is still being written. Same pipeline and rules as a final analysis, but the
        session stays 'capturing', no analysis job row is created and the behavioural baselines are NOT updated (partial data).
        The final analysis after the capture stops replaces these interim results."""
        db = self.db
        cap = db.one("SELECT * FROM capture_sessions WHERE id=?", (capture_id,))
        if cap is None or cap["status"] != "capturing":
            raise ConflictError("capture is not running")
        with self._lock:
            stream = self._streams.get(capture_id)
            if stream is None:
                stream = CaptureStream(self.settings, source=cap["source"], iface=cap["interface"] or "", window_seconds=WINDOW_SECONDS)
                self._streams[capture_id] = stream
        res = stream.feed(snapshot_path)  # parses only what this snapshot added to the last one
        ctx = res.ctx
        ctx.persisted = load_persisted(db, cap["project_id"], exclude_capture=capture_id)
        ctx.profiles = load_profiles(db, cap["project_id"])
        ctx.tls_history = load_inventory(db, cap["project_id"], exclude_capture=capture_id)
        ctx.set_iocs([dict(r) for r in db.query("SELECT kind, value, CASE WHEN feed != '' THEN '[' || feed || '] ' || note ELSE note END AS note FROM iocs WHERE expires_at IS NULL OR expires_at > ?", (time.time(),))])
        ctx.external_alerts = []
        det = run_detection(ctx, profile_config(db, cap["project_id"]), load_enabled_rules(db), budget_ms=self.settings.rule_budget_ms)
        summary = self._persist(cap, res, det, partial=True, analysed_offset=res.reader.end_offset)
        stream.commit()  # only now may the next pass resume past these bytes
        summary["incremental"] = stream.incremental
        summary["parsed_from_byte"] = res.reader.start_offset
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
    def _persist(self, cap: Any, res: PipelineResult, det: Any, partial: bool = False, analysed_offset: int | None = None) -> dict[str, Any]:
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
                (pid, cid, f.src_ip, f.dst_ip, f.src_port, f.dst_port, f.proto, f.app, f.first_seen, f.last_seen, f.packets_fwd, f.packets_rev, f.bytes_fwd, f.bytes_rev, f.tcp_flags, f.state, ctx.flow_origin)
                for f in ctx.flows
            ]
            for i in range(0, len(rows), 5000):
                c.executemany(
                    "INSERT INTO flows(project_id,capture_id,src_ip,dst_ip,src_port,dst_port,proto,app_proto,first_seen,last_seen,packets_fwd,packets_rev,bytes_fwd,bytes_rev,tcp_flags,state,origin) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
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
                # measured on this host for this capture: see docs/PERFORMANCE.md before reading it as a benchmark
                "rule_ms": dict(sorted(det.rule_ms.items(), key=lambda kv: -kv[1])),
                "rule_budget_ms": self.settings.rule_budget_ms,
            }
            if det.rule_budget_exceeded:
                stats["rule_budget_exceeded"] = det.rule_budget_exceeded
            retention = ctx.retention() if hasattr(ctx, "retention") else {}
            if retention:
                # memory was bounded, and this is the receipt: what was folded away, over what time range, and by which
                # sources. Absent when nothing was dropped, so a complete result never carries the field.
                stats["flow_retention"] = retention
            prev = c.execute("SELECT stats FROM capture_sessions WHERE id=?", (cid,)).fetchone()
            try:
                prev_stats = json.loads(prev[0]) if prev and prev[0] else {}
            except ValueError:
                prev_stats = {}
            if isinstance(prev_stats.get("live"), dict):
                stats["live"] = prev_stats["live"]  # keep the capture helper's final status (stop reason, kernel drops, privilege drop)
            if analysed_offset is not None:
                # committed with the rows above, in the same transaction: the offset can never claim bytes the database
                # does not hold, so a crash between passes resumes at a boundary that is known to be complete
                c.execute("UPDATE capture_sessions SET analysed_offset=? WHERE id=?", (int(analysed_offset), cid))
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
        record_drift(db, pid, cid, det.findings)
        update_profiles(db, pid, cid, ctx)
        update_egress_history(db, pid, cid, ctx)
        update_inventory(db, pid, cid, ctx)
        sync_assets(db, pid)
        from . import sla as sla_svc

        sla_svc.stamp_missing(db)  # any incident created in this run (or older) gets its deadline, from its own start
        summary = {"findings": len(det.findings), "incidents": stats["incidents"], "flows": len(ctx.flows),
                   "dependency_drops": len(getattr(det, "dependency_drops", [])),
                   "dependency_notes": len(getattr(det, "dependency_notes", []))}
        # what this source could not be checked for, kept in the capture's stats so the answer survives the request
        skipped, partially_checked = getattr(det, "rule_skipped", {}), getattr(det, "rule_partial", {})
        if skipped or partially_checked:
            summary["rules_skipped"] = dict(skipped)
            summary["rules_partially_checked"] = dict(partially_checked)
            db.execute("UPDATE capture_sessions SET stats=? WHERE id=?",
                       (dumps({**stats, "rule_coverage": {"skipped": summary["rules_skipped"], "partial": summary["rules_partially_checked"]}}), cid))
        return summary
