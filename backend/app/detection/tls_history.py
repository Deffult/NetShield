"""TLS fingerprint inventory over time, and change alerts (NS-R015).

NS-R011 flags a fingerprint that is listed as bad or that no other host uses. This module answers a
different question, over time: for a host that already spoke TLS to a server it has spoken to before, has
the client fingerprint *changed*?

The inventory keeps one row per (device, server) with the JA3 it presented, when it was first and last seen,
how many handshakes and which captures. A change is a real, observed fact - the same host, the same server,
different client software - which is exactly the kind of thing that accompanies a swapped binary, a
man-in-the-middle proxy, or a legitimate browser update. The rule reports the change and says plainly that
both explanations exist.

What it cannot see: a ClientHello split across TCP segments, QUIC, ECH-hiding of the server name, or a
change that happened between two captures where the host never spoke to that server again.
"""
from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

from ..database.db import Database, dumps, loads
from ..processing.normalizer import ip_scope
from .context import AnalysisContext
from .rules.base import Finding, Rule, indicator
from .scoring import clamp, temporal_consistency


def server_key(dst: str, sni: str) -> str:
    """The server identity a fingerprint is compared on: the TLS server name when visible, else the address."""
    return (sni or "").strip().lower() or dst


def current_fingerprints(ctx: AnalysisContext) -> dict[tuple[str, str], dict[str, Any]]:
    """(device, server) -> {ja3, handshakes, first_seen, last_seen, sni, dst} for this capture."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for h in ctx.tls_hellos:
        if ip_scope(h.src) != "internal":
            continue
        key = (h.src, server_key(h.dst, h.sni))
        row = out.get(key)
        if row is None:
            out[key] = {"ja3": h.ja3, "handshakes": 1, "first_seen": h.ts, "last_seen": h.ts, "sni": h.sni, "dst": h.dst}
        else:
            row["handshakes"] += 1
            row["first_seen"] = min(row["first_seen"], h.ts)
            row["last_seen"] = max(row["last_seen"], h.ts)
            if row["ja3"] != h.ja3:
                row.setdefault("other_ja3", set()).add(h.ja3)
    return out


def load_inventory(db: Database, project_id: int, exclude_capture: int | None = None) -> dict[tuple[str, str], dict[str, Any]]:
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for r in db.query("SELECT device_ip, server, ja3, captures, first_seen, last_seen FROM tls_fingerprints WHERE project_id=?", (project_id,)):
        caps = [c for c in loads(r["captures"], []) if c != exclude_capture]
        if not caps:
            continue
        out[(r["device_ip"], r["server"])] = {"ja3": r["ja3"], "captures": caps, "first_seen": r["first_seen"], "last_seen": r["last_seen"]}
    return out


class TlsFingerprintChange(Rule):
    id = "NS-R015"
    name = "TLS fingerprint change on a known host"
    description = "A device presented a different TLS client fingerprint (JA3) to a server it had already spoken to in an earlier capture of this project."
    category = "TLS client anomaly"
    severity = "medium"
    default_params = {"min_handshakes": 1, "ignore_server_names": [], "ignore_ja3": []}
    limitations = ("Only ClientHellos that fit in one TCP segment are fingerprinted; QUIC and ECH-hiding server names are invisible. A browser or library update legitimately "
                   "changes JA3, and so does an interception proxy, so a change is a question ('was this expected?'), not a verdict. Servers and fingerprints can be "
                   "excluded with ignore_server_names / ignore_ja3. The comparison is against captures analysed for this project, so a fresh project has no history "
                   "and reports nothing.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        history: dict[tuple[str, str], dict[str, Any]] = getattr(ctx, "tls_history", {}) or {}
        if not history:
            return []
        ignore_servers = {str(s).lower() for s in p["ignore_server_names"]}
        ignore_ja3 = {str(j).lower() for j in p["ignore_ja3"]}
        out: list[Finding] = []
        for (device, server), cur in current_fingerprints(ctx).items():
            if server in ignore_servers or cur["ja3"] in ignore_ja3:
                continue
            old = history.get((device, server))
            if old is None or old["ja3"] == cur["ja3"]:
                continue
            if cur["handshakes"] < p["min_handshakes"]:
                continue
            ts = [h.ts for h in ctx.tls_hellos if h.src == device and server_key(h.dst, h.sni) == server]
            inds = [
                indicator("fingerprint_changed", 1, 1, True, "the JA3 presented now differs from the one recorded for this server"),
                indicator("handshakes_this_capture", cur["handshakes"], p["min_handshakes"], True, "handshakes carrying the new fingerprint"),
                indicator("earlier_captures", len(old["captures"]), 1, True, "captures in which this device used the old fingerprint with this server"),
                indicator("server_name_visible", int(bool(cur["sni"])), 1, bool(cur["sni"]), "the server was identified by its TLS server name rather than by address"),
            ]
            fnd = Finding(
                self.id, f"TLS fingerprint changed: {device} -> {server}", device, device, [cur["dst"]], cur["first_seen"], cur["last_seen"],
                f"{device} now presents JA3 {cur['ja3']} to {server}, where {len(old['captures'])} earlier capture(s) recorded {old['ja3']}. "
                "The same client software normally keeps its fingerprint, so this is either an update or a different client - including an interception proxy.",
                {"indicators": inds, "metrics": {"server": server, "old_ja3": old["ja3"], "new_ja3": cur["ja3"], "handshakes": cur["handshakes"],
                                                 "first_seen_old": old.get("first_seen"), "last_seen_old": old.get("last_seen"), "captures_old": old["captures"],
                                                 "server_name_visible": bool(cur["sni"])}},
                [], 0.35, 0.2, 0.6, 0.9, temporal_consistency(ts) if len(ts) >= 3 else 0.5,
            )
            fnd.rule_severity = self.severity
            out.append(fnd)
        return out


def update_inventory(db: Database, project_id: int, capture_id: int, ctx: AnalysisContext) -> tuple[int, int]:
    """Upsert the capture's fingerprints; record changes. Returns (rows written, changes recorded)."""
    now = time.time()
    written = changes = 0
    with db.transaction() as c:
        c.execute("DELETE FROM tls_changes WHERE capture_id=?", (capture_id,))
        for (device, server), cur in current_fingerprints(ctx).items():
            row = c.execute("SELECT ja3, captures, first_seen, last_seen FROM tls_fingerprints WHERE project_id=? AND device_ip=? AND server=?",
                            (project_id, device, server)).fetchone()
            if row is None:
                c.execute("""INSERT INTO tls_fingerprints(project_id,device_ip,server,ja3,first_seen,last_seen,handshakes,captures,updated_at)
                             VALUES (?,?,?,?,?,?,?,?,?)""",
                          (project_id, device, server, cur["ja3"], cur["first_seen"], cur["last_seen"], cur["handshakes"], dumps([capture_id]), now))
            else:
                if row["ja3"] != cur["ja3"]:
                    c.execute("INSERT INTO tls_changes(project_id,capture_id,device_ip,server,old_ja3,new_ja3,observed_at) VALUES (?,?,?,?,?,?,?)",
                              (project_id, capture_id, device, server, row["ja3"], cur["ja3"], cur["first_seen"]))
                    changes += 1
                caps = [x for x in loads(row["captures"], []) if x != capture_id] + [capture_id]
                c.execute("UPDATE tls_fingerprints SET ja3=?, last_seen=?, handshakes=handshakes+?, captures=?, updated_at=? WHERE project_id=? AND device_ip=? AND server=?",
                          (cur["ja3"], max(row["last_seen"] or 0, cur["last_seen"]), cur["handshakes"], dumps(caps[-20:]), now, project_id, device, server))
            written += 1
    return written, changes


def inventory_rows(db: Database, project_id: int) -> list[dict[str, Any]]:
    rows = [dict(r) | {"captures": loads(r["captures"], [])} for r in db.query(
        "SELECT * FROM tls_fingerprints WHERE project_id=? ORDER BY device_ip, server", (project_id,))]
    changes = db.query("SELECT device_ip, server, COUNT(*) AS n FROM tls_changes WHERE project_id=? GROUP BY device_ip, server", (project_id,))
    counts = {(c["device_ip"], c["server"]): c["n"] for c in changes}
    for r in rows:
        r["changes"] = counts.get((r["device_ip"], r["server"]), 0)
    return rows


def change_rows(db: Database, project_id: int, device_ip: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
    if device_ip:
        rows = db.query("SELECT * FROM tls_changes WHERE project_id=? AND device_ip=? ORDER BY observed_at DESC LIMIT ?", (project_id, device_ip, limit))
    else:
        rows = db.query("SELECT * FROM tls_changes WHERE project_id=? ORDER BY observed_at DESC LIMIT ?", (project_id, limit))
    return [dict(r) for r in rows]


def reset_inventory(db: Database, project_id: int, device_ip: str | None = None) -> int:
    with db.transaction() as c:
        if device_ip:
            c.execute("DELETE FROM tls_changes WHERE project_id=? AND device_ip=?", (project_id, device_ip))
            return c.execute("DELETE FROM tls_fingerprints WHERE project_id=? AND device_ip=?", (project_id, device_ip)).rowcount
        c.execute("DELETE FROM tls_changes WHERE project_id=?", (project_id,))
        return c.execute("DELETE FROM tls_fingerprints WHERE project_id=?", (project_id,)).rowcount
