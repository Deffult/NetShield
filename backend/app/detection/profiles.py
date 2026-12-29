"""Per-device behaviour profiles and drift detection.

The existing baseline (NS-B001) compares a device's *volume* metrics inside one capture against robust
statistics. This module answers a different question: has this device started doing something it has
never done before, across captures?

For each internal device we keep a small set of categorical features - protocols used, destination ports
contacted, external peers, base domains looked up, TLS fingerprints, hours of activity - accumulated over
every analysed capture of the project, with first_seen/last_seen per feature. A new capture's features are
compared with the stored profile (the profile *before* this capture) and anything unseen is reported as
drift, with the concrete new values as evidence.

Honest limits, stated in the UI and the docs:
* A feature is reported once, when it is new. If the device keeps doing it, the feature is learned and the
  next capture is quiet - this is "tell me when something changes", not "alert forever".
* A device with fewer than ``min_captures`` captures of history is cold-start: no drift is asserted.
* Sets are capped (200 ports, 200 peers, 100 domains, 50 fingerprints) so one very noisy capture cannot
  make the profile useless; beyond the cap the feature simply stops growing.
"""
from __future__ import annotations

import time
from collections import Counter, defaultdict
from typing import Any, Iterable

from ..database.db import Database, dumps, loads
from ..processing.normalizer import ip_scope
from .context import AnalysisContext
from .rules.base import Finding, Rule, indicator
from .scoring import clamp, magnitude, temporal_consistency

CAPS = {"protocols": 12, "ports": 200, "peers": 200, "dns_bases": 100, "ja3": 50, "hours": 24}
ADMIN_PORTS = {21, 22, 23, 25, 110, 143, 389, 445, 636, 139, 1433, 3306, 3389, 5432, 5985, 5986}
FEATURE_LABELS = {
    "protocols": "protocols used", "ports": "destination ports", "peers": "external peers",
    "dns_bases": "domains looked up", "ja3": "TLS fingerprints", "hours": "hours of activity (UTC)",
}
FEATURE_WEIGHT = {"protocols": 0.55, "ports": 0.5, "peers": 0.35, "dns_bases": 0.3, "ja3": 0.6, "hours": 0.25}


def _base_domain(qname: str) -> str:
    from .rules.dns_anomaly import base_domain

    return base_domain(qname)


def device_features(ctx: AnalysisContext) -> dict[str, dict[str, list[str]]]:
    """Categorical feature sets per internal device, derived from this capture."""
    out: dict[str, dict[str, set[str]]] = defaultdict(lambda: {k: set() for k in CAPS})
    port_counts: dict[str, Counter[int]] = defaultdict(Counter)
    peer_counts: dict[str, Counter[str]] = defaultdict(Counter)
    for f in ctx.flows:
        if ip_scope(f.src_ip) != "internal":
            continue
        d = out[f.src_ip]
        d["protocols"].add(f.proto)
        if f.dst_port is not None:
            port_counts[f.src_ip][f.dst_port] += 1
        if ip_scope(f.dst_ip) == "external":
            peer_counts[f.src_ip][f.dst_ip] += 1
    for e in ctx.dns:
        if not e.qr and ip_scope(e.src) == "internal":
            out[e.src]["dns_bases"].add(_base_domain(e.qname))
    for h in ctx.tls_hellos:
        if ip_scope(h.src) == "internal":
            out[h.src]["ja3"].add(h.ja3)
    # hours are recorded only for devices that initiated traffic (a server that only answers is not "behaving")
    for ip in list(out):
        dev = ctx.devices.get(ip)
        if dev is None:
            continue
        for hr in range(int(time.gmtime(dev.first_seen).tm_hour), int(time.gmtime(dev.last_seen).tm_hour) + 1):
            out[ip]["hours"].add(str(hr % 24))
    result: dict[str, dict[str, list[str]]] = {}
    for ip, sets in out.items():
        result[ip] = {k: sorted(v)[:CAPS[k]] for k, v in sets.items()}
        result[ip]["ports"] = [str(p) for p, _ in port_counts[ip].most_common(CAPS["ports"])]
        result[ip]["peers"] = [p for p, _ in peer_counts[ip].most_common(CAPS["peers"])]
    return result


def compare(profile: dict[str, list[str]] | None, current: dict[str, list[str]]) -> dict[str, list[str]]:
    """Features present now that the stored profile has never seen. Empty dict = no drift."""
    if not profile:
        return {}
    out: dict[str, list[str]] = {}
    for feature, values in current.items():
        seen = set(profile.get(feature) or [])
        new = [v for v in values if v not in seen]
        if new:
            out[feature] = new[:20]
    return out


def load_profiles(db: Database, project_id: int) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for r in db.query("SELECT device_ip, features, captures, first_seen, last_seen FROM device_profiles WHERE project_id=?", (project_id,)):
        out[r["device_ip"]] = {"features": loads(r["features"], {}), "captures": loads(r["captures"], []),
                               "first_seen": r["first_seen"], "last_seen": r["last_seen"]}
    return out


def _severity_for(feature: str, new: list[str]) -> str:
    if feature == "ja3":
        return "medium"
    if feature == "protocols":
        return "medium"
    if feature == "ports" and any(int(p) in ADMIN_PORTS for p in new if str(p).isdigit()):
        return "medium"
    return "low"


class DeviceDrift(Rule):
    """NS-R020: a device's behaviour contains something its own history does not."""

    id = "NS-R020"
    name = "Device behaviour drift"
    description = "An established internal device used a protocol, port, external peer, domain, TLS fingerprint or hour of activity that it never used in earlier captures of this project."
    category = "Behavioural drift"
    severity = "low"
    default_params = {"min_captures": 1, "max_features_reported": 4, "min_new_values": 1}
    limitations = ("Needs at least min_captures earlier capture(s) of the same project to have a history (default 1: the first capture teaches, the next one is compared). A feature is reported once: once the "
                   "device repeats it, it is learned and later captures stay quiet. Set caps mean a very noisy capture cannot grow the profile "
                   "without bound. Software updates, roaming laptops and one-off visits to a new site all produce drift, so a drift finding is a "
                   "question ('did you expect this?'), not a verdict.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        profiles: dict[str, dict[str, Any]] = getattr(ctx, "profiles", {}) or {}
        current = device_features(ctx)
        out: list[Finding] = []
        for ip, feats in current.items():
            prof = profiles.get(ip)
            if not prof or len(prof.get("captures") or []) < p["min_captures"]:
                continue
            drift = compare(prof.get("features"), feats)
            drift = {k: v for k, v in drift.items() if len(v) >= p["min_new_values"]}
            if not drift:
                continue
            reported = sorted(drift.items(), key=lambda kv: -FEATURE_WEIGHT.get(kv[0], 0.3))[: p["max_features_reported"]]
            sev = max((_severity_for(k, v) for k, v in reported), key=lambda s: ["info", "low", "medium", "high", "critical"].index(s))
            bits = "; ".join(f"{FEATURE_LABELS.get(k, k)}: {', '.join(v[:6])}" for k, v in reported)
            dev = ctx.devices.get(ip)
            first = dev.first_seen if dev else (ctx.first_ts or 0.0)
            last = dev.last_seen if dev else (ctx.last_ts or 0.0)
            inds = [indicator(f"new_{k}", len(v), p["min_new_values"], True, f"{FEATURE_LABELS.get(k, k)} never seen for this device before") for k, v in reported]
            inds.append(indicator("captures_of_history", len(prof.get("captures") or []), p["min_captures"], True, "earlier captures this profile was learned from"))
            fnd = Finding(
                self.id, f"Behaviour drift on {ip}", ip, ip, [x for k, v in reported if k == "peers" for x in v][:10], first, last,
                f"{ip} did something it has not done in {len(prof.get('captures') or [])} earlier capture(s): {bits}.",
                {"indicators": inds, "metrics": {"new": {k: v for k, v in drift.items()}, "features": {k: len(v) for k, v in feats.items()},
                                                 "history_captures": prof.get("captures") or [], "reported_features": [k for k, _ in reported]}},
                [], magnitude(sum(len(v) for _, v in reported), p["min_new_values"]), clamp(len(reported) / 4), 0.6, 0.6,
                temporal_consistency([f.first_seen for f in ctx.flows if f.src_ip == ip]) if sum(1 for f in ctx.flows if f.src_ip == ip) >= 3 else 0.4,
            )
            fnd.rule_severity = sev
            out.append(fnd)
        return out


def update_profiles(db: Database, project_id: int, capture_id: int, ctx: AnalysisContext) -> int:
    """Merge this capture's features into the project profiles. Returns the number of devices updated."""
    now = time.time()
    written = 0
    features = device_features(ctx)
    with db.transaction() as c:
        for ip, feats in features.items():
            row = c.execute("SELECT features, captures, first_seen, last_seen FROM device_profiles WHERE project_id=? AND device_ip=?", (project_id, ip)).fetchone()
            merged: dict[str, list[str]] = {k: [] for k in CAPS}
            captures: list[int] = []
            first = ctx.devices[ip].first_seen if ip in ctx.devices else now
            last = ctx.devices[ip].last_seen if ip in ctx.devices else now
            if row is not None:
                old = loads(row["features"], {})
                for k in CAPS:
                    merged[k] = sorted(set(old.get(k) or []) | set(feats.get(k) or []))[:CAPS[k]]
                captures = [x for x in loads(row["captures"], []) if x != capture_id] + [capture_id]
                first = min(filter(None, [row["first_seen"], first]))
                last = max(row["last_seen"] or 0, last)
            else:
                merged = {k: list(v)[:CAPS[k]] for k, v in feats.items()}
                captures = [capture_id]
            c.execute(
                """INSERT INTO device_profiles(project_id,device_ip,features,captures,first_seen,last_seen,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,?,?)
                   ON CONFLICT(project_id,device_ip) DO UPDATE SET features=excluded.features, captures=excluded.captures,
                     first_seen=excluded.first_seen, last_seen=excluded.last_seen, updated_at=excluded.updated_at""",
                (project_id, ip, dumps(merged), dumps(captures[-20:]), first, last, now, now),
            )
            written += 1
    return written


def record_drift(db: Database, project_id: int, capture_id: int, findings: Iterable[Finding]) -> int:
    """Persist drift findings so the Behaviour page can show a timeline independent of the finding list."""
    n = 0
    now = time.time()
    with db.transaction() as c:
        c.execute("DELETE FROM device_drift WHERE capture_id=?", (capture_id,))
        for f in findings:
            if f.rule_id != DeviceDrift.id:
                continue
            for feature, values in (f.evidence.get("metrics", {}).get("new") or {}).items():
                c.execute("INSERT INTO device_drift(project_id,capture_id,device_ip,feature,baseline_value,observed_value,first_seen,detail,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                          (project_id, capture_id, f.entity, feature, "never seen", ", ".join(values[:20]), f.first_seen, dumps({"rule_id": f.rule_id, "summary": f.summary}), now))
                n += 1
    return n


def reset_profile(db: Database, project_id: int, device_ip: str | None = None) -> int:
    with db.transaction() as c:
        if device_ip:
            return c.execute("DELETE FROM device_profiles WHERE project_id=? AND device_ip=?", (project_id, device_ip)).rowcount
        return c.execute("DELETE FROM device_profiles WHERE project_id=?", (project_id,)).rowcount


def list_profiles(db: Database, project_id: int) -> list[dict[str, Any]]:
    out = []
    for r in db.query("SELECT * FROM device_profiles WHERE project_id=? ORDER BY device_ip", (project_id,)):
        feats = loads(r["features"], {})
        drift = db.scalar("SELECT COUNT(*) FROM device_drift WHERE project_id=? AND device_ip=?", (project_id, r["device_ip"]))
        out.append({"device_ip": r["device_ip"], "features": {k: v for k, v in feats.items()},
                    "counts": {k: len(v) for k, v in feats.items()}, "captures": loads(r["captures"], []),
                    "first_seen": r["first_seen"], "last_seen": r["last_seen"], "updated_at": r["updated_at"], "drift_events": drift})
    return out
