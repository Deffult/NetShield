"""Sensor health: the silence that matters.

A collector that stopped receiving an hour ago looks exactly like a quiet network on a dashboard that counts flows: the
counter is large, nothing is red, and every number computed from that feed is wrong. So a feed's state here is decided by
*when data last arrived*, never by a counter being zero, and "never started" is kept apart from "stopped", because those
are different things to fix.

States, kept apart on purpose:

* ``never_started`` - the feed is off, or was turned on and never bound. Nothing is being watched, and saying so is the
  point: it is not the same failure as a feed that went quiet.
* ``started_no_data`` - running, nothing has arrived yet, still inside its window.
* ``healthy`` - data arrived within ``stale_after_seconds``.
* ``stale`` - silent for longer than that. This is the state that alerts, once per transition into it.
* ``failed`` - the feed reported an error (a bind that failed, a receive that raised). A broken feed is not a silent one.
* ``unwatched`` - ``stale_after_seconds`` is 0, so silence is not judged at all.

The state and the last time data was seen are stored per feed in ``sensor_state``, so a restart does not forget that a
feed has been silent since before the restart, and the alert is one per transition rather than one per sweep.

Only continuous feeds are watched. A file import (a PCAP, a Zeek or Suricata log) arrives when a person imports it, so a
missing import is not a silence this can judge, and calling it one would invent a fact.
"""
from __future__ import annotations

import time
from typing import Any

STALE_DEFAULT = 300
SWEEP_DEFAULT = 60
ALERT_SEVERITY = "high"
# A feed that was never started cannot be stale, and a feed with a counter in the millions and no data for an hour is
# stale anyway: that is the whole point of deciding by time.
STATES = ("never_started", "started_no_data", "healthy", "stale", "failed", "unwatched")


def config(raw: dict[str, Any] | None) -> dict[str, int]:
    """The stored configuration, clamped: the window may be 0 (stop judging silence), the sweep may not be 0."""
    raw = raw or {}
    try:
        stale = int(raw.get("stale_after_seconds", STALE_DEFAULT))
    except (TypeError, ValueError):
        stale = STALE_DEFAULT
    try:
        sweep = int(raw.get("sweep_seconds", SWEEP_DEFAULT))
    except (TypeError, ValueError):
        sweep = SWEEP_DEFAULT
    return {"stale_after_seconds": max(0, min(stale, 604_800)), "sweep_seconds": max(5, min(sweep, 3600))}


def watched(cfg: dict[str, int]) -> bool:
    """Whether silence is judged at all. 0 means an operator asked not to be told, not that nothing is wrong."""
    return int(cfg["stale_after_seconds"]) > 0


def feeds(collector: Any) -> list[dict[str, Any]]:
    """The continuous feeds this build runs. The NetFlow listener is the only one today."""
    out: list[dict[str, Any]] = []
    if collector is not None:
        st = collector.status()
        out.append({"name": "netflow", "kind": "udp_collector", "enabled": bool(st["enabled"]),
                    "running": st["state"] == "listening", "error": st.get("error") or "",
                    "last_received_at": st.get("last_datagram_at"),
                    "started_at": getattr(collector, "started_at", None), "counters": st.get("counters") or {}})
    return out


def classify(feed: dict[str, Any], cfg: dict[str, int], now: float) -> dict[str, Any]:
    """One feed's state, from the last time it received something. Pure: no writes, so the endpoint can use it."""
    window = int(cfg["stale_after_seconds"])
    last = feed.get("last_received_at")
    base = {"last_received_at": last, "seconds_since": (now - last) if last is not None else None}
    if not watched(cfg):
        return {**base, "state": "unwatched", "detail": "stale_after_seconds is 0, so silence on this feed is not judged"}
    if feed.get("error"):
        return {**base, "state": "failed", "detail": str(feed["error"])}
    if not feed.get("enabled"):
        return {**base, "state": "never_started", "detail": "the feed is off, so nothing is being watched here"}
    if not feed.get("running"):
        return {**base, "state": "never_started", "detail": "the feed is enabled but not running (no bind), so nothing is being watched here"}
    if last is None:
        started = feed.get("started_at")
        if started is None or now - float(started) <= window:
            return {**base, "state": "started_no_data", "detail": "running, and nothing has arrived yet"}
        return {**base, "state": "stale", "detail": f"running for {int(now - float(started))} s and nothing has arrived"}
    if now - float(last) <= window:
        return {**base, "state": "healthy", "detail": f"receiving; last data {int(now - float(last))} s ago"}
    return {**base, "state": "stale", "detail": f"no data for {int(now - float(last))} s, past the {window} s window"}


def alert_payload(feed: dict[str, Any], verdict: dict[str, Any], cfg: dict[str, int], now: float) -> dict[str, Any]:
    """The same envelope an incident uses, so a consumer needs no second parser; ``event`` is what tells them apart."""
    silent = verdict.get("seconds_since")
    silent_txt = "since it started" if silent is None else f"for {int(silent)} s"
    return {
        "id": 0, "capture_id": 0, "title": f"Sensor silent: {feed['name']}", "category": "Sensor health",
        "severity": ALERT_SEVERITY, "risk_score": 0, "confidence_score": 0,
        "first_seen": verdict.get("last_received_at") or now, "last_seen": now, "status": "new",
        "src_ips": [], "dst_ips": [], "mitre": [],
        "summary": (f"{feed['name']} ({feed['kind']}) has received nothing {silent_txt}, past its {int(cfg['stale_after_seconds'])} s window. "
                    "Counters can look healthy while a feed is silent, so treat data derived from it as stale until it resumes."),
        "sensor": {"name": feed["name"], "kind": feed["kind"], "state": verdict["state"],
                   "last_received_at": verdict.get("last_received_at"), "silent_for_seconds": silent,
                   "stale_after_seconds": int(cfg["stale_after_seconds"]), "counters": feed.get("counters") or {}},
    }


def sweep(db: Any, notifier: Any, collector: Any, cfg: dict[str, int], now: float | None = None) -> dict[str, Any]:
    """Record every feed's state and alert once per transition into ``stale``. Runs on the timer, no request needed."""
    now = time.time() if now is None else now
    out: dict[str, Any] = {"checked": 0, "watched": watched(cfg), "states": {}, "new_alerts": [], "resolved": [],
                           "delivered": 0, "failed_deliveries": 0}
    for feed in feeds(collector):
        stored = db.one("SELECT * FROM sensor_state WHERE name=?", (feed["name"],))
        # A restart loses the listener's in-process timestamp, so the stored one stands: a feed that was silent before
        # the restart is still silent after it, not "started, no data yet".
        if feed.get("last_received_at") is None and stored is not None and stored["last_received_at"] is not None:
            feed = {**feed, "last_received_at": stored["last_received_at"]}
        verdict = classify(feed, cfg, now)
        prev = stored["state"] if stored is not None else None
        since = float(stored["since"]) if stored is not None and prev == verdict["state"] else now
        alerted_at = stored["alerted_at"] if stored is not None else None
        resolved_at = stored["resolved_at"] if stored is not None else None
        if prev == "stale" and verdict["state"] != "stale":
            resolved_at = now
            out["resolved"].append(feed["name"])
        alerting = verdict["state"] == "stale" and prev != "stale"
        if alerting:
            # Recorded before delivery: a channel that is down must not turn one transition into an alert every sweep.
            alerted_at = now
            out["new_alerts"].append(feed["name"])
        with db.transaction() as c:
            c.execute("""INSERT INTO sensor_state(name, kind, state, since, last_received_at, alerted_at, resolved_at, detail)
                         VALUES (?,?,?,?,?,?,?,?)
                         ON CONFLICT(name) DO UPDATE SET kind=excluded.kind, state=excluded.state, since=excluded.since,
                           last_received_at=excluded.last_received_at, alerted_at=excluded.alerted_at,
                           resolved_at=excluded.resolved_at, detail=excluded.detail""",
                      (feed["name"], feed["kind"], verdict["state"], since, verdict.get("last_received_at"),
                       alerted_at, resolved_at, verdict["detail"]))
        out["states"][feed["name"]] = verdict["state"]
        out["checked"] += 1
        if alerting and notifier is not None:
            payload = alert_payload(feed, verdict, cfg, now)
            for ch in db.query("SELECT * FROM notification_channels WHERE enabled=1"):
                ok, detail = notifier.deliver(ch, "sensor", payload)
                db.execute("INSERT INTO notification_log(channel_id,incident_id,kind,ts,ok,detail) VALUES (?,NULL,'sensor',?,?,?)",
                           (ch["id"], time.time(), int(ok), detail[:300]))
                out["delivered" if ok else "failed_deliveries"] += 1
    return out


def report(db: Any, collector: Any, cfg: dict[str, int], now: float | None = None) -> dict[str, Any]:
    """What the endpoint shows: every feed's state now, plus the alerts already raised. Reads only."""
    now = time.time() if now is None else now
    stored = {r["name"]: r for r in db.query("SELECT * FROM sensor_state")}
    sensors = []
    for feed in feeds(collector):
        row = stored.get(feed["name"])
        if feed.get("last_received_at") is None and row is not None and row["last_received_at"] is not None:
            feed = {**feed, "last_received_at": row["last_received_at"]}
        verdict = classify(feed, cfg, now)
        sensors.append({"name": feed["name"], "kind": feed["kind"], "state": verdict["state"],
                        "last_received_at": verdict.get("last_received_at"), "seconds_since": verdict.get("seconds_since"),
                        "stale_after_seconds": int(cfg["stale_after_seconds"]), "detail": verdict["detail"],
                        "since": float(row["since"]) if row is not None else None,
                        "alerted_at": row["alerted_at"] if row is not None else None,
                        "resolved_at": row["resolved_at"] if row is not None else None,
                        "counters": feed.get("counters") or {}})
    alerts = [{"name": r["name"], "state": r["state"], "alerted_at": r["alerted_at"], "resolved_at": r["resolved_at"],
               "last_received_at": r["last_received_at"], "detail": r["detail"]}
              for r in db.query("SELECT * FROM sensor_state WHERE alerted_at IS NOT NULL ORDER BY alerted_at DESC LIMIT 50")]
    stale = [s["name"] for s in sensors if s["state"] == "stale"]
    return {"sensors": sensors, "alerts": alerts, "config": cfg, "stale": stale,
            "worst": "stale" if stale else ("failed" if any(s["state"] == "failed" for s in sensors) else "ok"),
            "not_watched": [{"feed": "file imports (PCAP, Zeek, Suricata logs)",
                             "why": "an import arrives when someone imports it, so a missing import is not a silence this can judge"}],
            "note": ("A feed's state comes from when data last arrived, not from a counter being zero: a large counter and "
                     "an hour of silence is stale, and a feed that was never started is never_started rather than stale. "
                     "One alert per transition into stale, delivered on the notification channels with event "
                     "netshield.sensor; recovery is recorded here and does not send a second message.")}
