"""Explainable behavioural baselines using robust statistics (median / MAD).

No machine learning: for each *internal* device and each metric we build a series of
fixed-width window values, estimate centre = median and spread = 1.4826*MAD (with floors
so near-constant series do not yield infinite z-scores), and report robust z-scores.

* Cold start: a device with fewer than ``min_windows`` reference windows is "cold" and
  never produces a deviation finding (we refuse to make strong claims from few observations).
* Contamination control: reference windows that are themselves outliers (z > trim_z) are
  trimmed, and windows overlapping rule findings are not written back into stored baselines.
* Persistence/reset: stored in ``behavioral_baselines`` per project/device/metric
  (samples + median/MAD/n + config + timestamps); users can reset them via the API.
"""
from __future__ import annotations

import statistics
import time
from collections import defaultdict
from typing import Any, Iterable

from ..database.db import Database, dumps, loads
from ..processing.normalizer import ip_scope
from .context import AnalysisContext

PATTERN_METRICS = ["unique_dsts", "unique_ports", "conn_count", "dns_queries"]
VOLUME_METRICS = ["packets_out", "bytes_out", "packets_in", "bytes_in"]
ALL_METRICS = PATTERN_METRICS + VOLUME_METRICS
SCALE_FLOOR = {"unique_dsts": 1.0, "unique_ports": 1.0, "conn_count": 1.0, "dns_queries": 1.0, "packets_out": 5.0, "packets_in": 5.0, "bytes_out": 2000.0, "bytes_in": 2000.0}
MAX_SAMPLES = 500


def median(xs: Iterable[float]) -> float:
    xs = list(xs)
    return statistics.median(xs) if xs else 0.0


def mad(xs: list[float], med: float | None = None) -> float:
    if not xs:
        return 0.0
    m = median(xs) if med is None else med
    return statistics.median(abs(x - m) for x in xs)


def robust_scale(xs: list[float], floor: float) -> tuple[float, float]:
    """Return (median, scale) where scale = max(1.4826*MAD, floor, 5% of |median|)."""
    m = median(xs)
    return m, max(1.4826 * mad(xs, m), floor, 0.05 * abs(m))


def robust_ref(ref: list[float], floor: float, trim_z: float = 4.0) -> tuple[float, float]:
    """Median and scale of a reference sample after trimming upper outliers (contamination control)."""
    m, s = robust_scale(ref, floor)
    trimmed = [v for v in ref if (v - m) / s <= trim_z]
    if len(trimmed) >= max(3, len(ref) // 2):
        m, s = robust_scale(trimmed, floor)
    return m, s


def robust_z(x: float, ref: list[float], floor: float, trim_z: float = 4.0) -> tuple[float, float, float]:
    """Robust z of x against reference ``ref`` after trimming upper outliers. Returns (z, median, scale)."""
    m, s = robust_ref(ref, floor, trim_z)
    return (x - m) / s, m, s


def device_window_metrics(ctx: AnalysisContext) -> dict[str, dict[int, dict[str, Any]]]:
    """Per internal device, per window index -> metric dict (zeros filled between first and last activity)."""
    cached = getattr(ctx, "_dwm", None)
    if cached is not None:
        return cached
    W = ctx.window
    dsts: dict[tuple[str, int], set[str]] = defaultdict(set)
    ports: dict[tuple[str, int], set[int]] = defaultdict(set)
    conns: dict[tuple[str, int], int] = defaultdict(int)
    mix: dict[tuple[str, int], dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for f in ctx.flows:
        k = (f.src_ip, int(f.first_seen // W))
        dsts[k].add(f.dst_ip)
        if f.dst_port is not None:
            ports[k].add(f.dst_port)
        conns[k] += 1
        mix[k][f.proto] += 1
    dnsq: dict[tuple[str, int], int] = defaultdict(int)
    for e in ctx.dns:
        if not e.qr:
            dnsq[(e.src, int(e.ts // W))] += 1
    act: dict[str, set[int]] = defaultdict(set)
    for (ip, w) in ctx.dev_windows:
        act[ip].add(w)
    for (ip, w) in list(conns):
        act[ip].add(w)
    out: dict[str, dict[int, dict[str, Any]]] = {}
    for ip, ws in act.items():
        if ip_scope(ip) != "internal":
            continue
        series: dict[int, dict[str, Any]] = {}
        for w in range(min(ws), max(ws) + 1):
            dw = ctx.dev_windows.get((ip, w), [0, 0, 0, 0])
            k = (ip, w)
            series[w] = {
                "unique_dsts": float(len(dsts.get(k, ()))), "unique_ports": float(len(ports.get(k, ()))), "conn_count": float(conns.get(k, 0)),
                "dns_queries": float(dnsq.get(k, 0)), "packets_out": float(dw[0]), "bytes_out": float(dw[1]), "packets_in": float(dw[2]), "bytes_in": float(dw[3]),
                "_mix": dict(mix[k]) if k in mix else {},
            }
        out[ip] = series
    ctx._dwm = out  # type: ignore[attr-defined]
    return out


def proto_mix_shift(window_mix: dict[str, int], ref_mixes: list[dict[str, int]]) -> tuple[float, int]:
    """L1 distance between the window's flow-protocol fractions and the median reference fractions; returns (shift, n_flows)."""
    n = sum(window_mix.values())
    if n == 0 or not ref_mixes:
        return 0.0, n
    protos = set(window_mix)
    for m in ref_mixes:
        protos |= set(m)
    ref_frac: dict[str, float] = {}
    usable = [m for m in ref_mixes if sum(m.values()) > 0]
    if not usable:
        return 0.0, n
    for pr in protos:
        ref_frac[pr] = median(m.get(pr, 0) / sum(m.values()) for m in usable)
    return sum(abs(window_mix.get(pr, 0) / n - ref_frac[pr]) for pr in protos), n


# ----------------------------------------------------------------------
# Persistence
# ----------------------------------------------------------------------
def load_persisted(db: Database, project_id: int, exclude_capture: int | None = None) -> dict[tuple[str, str], list[float]]:
    """Stored reference samples per (device, metric), optionally excluding one capture's own contribution
    (so re-analysing a capture is reproducible and never compares it against itself)."""
    out: dict[tuple[str, str], list[float]] = {}
    for r in db.query("SELECT device_ip, metric, samples, config FROM behavioral_baselines WHERE project_id=?", (project_id,)):
        cfg = loads(r["config"], {})
        contrib = cfg.get("contrib")
        if contrib is None:
            out[(r["device_ip"], r["metric"])] = [float(x) for x in loads(r["samples"], [])]
            continue
        vals: list[float] = []
        for cid in cfg.get("order", []):
            if exclude_capture is not None and cid == exclude_capture:
                continue
            vals.extend(float(x) for x in contrib.get(str(cid), []))
        out[(r["device_ip"], r["metric"])] = vals
    return out


def update_baselines(db: Database, project_id: int, capture_id: int, ctx: AnalysisContext, contaminated: dict[str, list[tuple[float, float]]], window_seconds: int, config: dict[str, Any]) -> int:
    """Store this capture's clean windows as its contribution to the project baselines.

    Windows overlapping a finding for the device (``contaminated``) are excluded. Each capture owns one
    contribution per device-metric, replaced (not appended) on re-analysis. Total samples are capped by
    dropping the oldest captures' contributions. Returns number of device-metrics written.
    """
    now = time.time()
    written = 0
    dwm = device_window_metrics(ctx)
    with db.transaction() as c:
        for ip, series in dwm.items():
            bad = contaminated.get(ip, [])
            clean = {w: m for w, m in series.items() if not any(w * window_seconds < e and (w + 1) * window_seconds > s for s, e in bad)}
            if not clean:
                continue
            for metric in ALL_METRICS:
                new_vals = [m[metric] for _, m in sorted(clean.items())]
                row = c.execute("SELECT config FROM behavioral_baselines WHERE project_id=? AND device_ip=? AND metric=?", (project_id, ip, metric)).fetchone()
                cfg = loads(row["config"], {}) if row else {}
                contrib = cfg.get("contrib", {})
                order = [x for x in cfg.get("order", []) if x != capture_id] + [capture_id]
                contrib[str(capture_id)] = new_vals
                while sum(len(contrib[str(x)]) for x in order) > MAX_SAMPLES and len(order) > 1:
                    contrib.pop(str(order.pop(0)), None)
                samples = [v for cid in order for v in contrib[str(cid)]][-MAX_SAMPLES:]
                med = median(samples)
                cfg_out = dict(config, contrib=contrib, order=order)
                c.execute(
                    """INSERT INTO behavioral_baselines(project_id,device_ip,metric,samples,median,mad,n,window_seconds,config,created_at,updated_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(project_id,device_ip,metric) DO UPDATE SET samples=excluded.samples, median=excluded.median, mad=excluded.mad,
                       n=excluded.n, window_seconds=excluded.window_seconds, config=excluded.config, updated_at=excluded.updated_at""",
                    (project_id, ip, metric, dumps(samples), med, mad(samples, med), len(samples), window_seconds, dumps(cfg_out), now, now),
                )
                written += 1
    return written


def reset_baselines(db: Database, project_id: int, device_ip: str | None = None) -> int:
    with db.transaction() as c:
        if device_ip:
            cur = c.execute("DELETE FROM behavioral_baselines WHERE project_id=? AND device_ip=?", (project_id, device_ip))
        else:
            cur = c.execute("DELETE FROM behavioral_baselines WHERE project_id=?", (project_id,))
        return cur.rowcount
