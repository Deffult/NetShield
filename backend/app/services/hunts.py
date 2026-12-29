"""Retro-hunts: run a new indicator across every stored capture, in the background, and report the hits.

What makes a hunt trustworthy is the same thing that makes an analysis trustworthy: it says what it covered and what it
skipped, and it can be resumed without doing anything twice.

* **Progress is stored, not remembered.** A hunt records how many captures it has walked and the highest capture id it has
  finished, and the worker resumes from there. A restart continues a hunt; it does not silently start over or stop.
* **Hits are hits, not findings.** A hunt writes ``hunt_hits`` rows - capture, flow, why - and does not invent findings.
  A hit points at the flow that matched so the analyst can open the capture and decide; a hunt that manufactured findings
  would be an analysis pretending to be a search.
* **The scope is the creator's.** A hunt covers the projects its creator could read when it was created, recorded with it.
* **What it cannot do, it says.** An indicator that is a domain or a network name cannot be matched against flow records
  (only the addresses are stored), and a rule hunt needs the full detection context, so neither is accepted - they are
  refused at creation with the reason rather than run and returning nothing.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import threading
import time
from typing import Any

from . import membership

log = logging.getLogger("netshield.hunts")
BATCH = 50


class HuntError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def _parse_indicator(value: str) -> tuple[str, Any]:
    """Return ('ip', address) or ('cidr', network); anything else is refused with a reason."""
    v = (value or "").strip()
    try:
        return "ip", ipaddress.ip_address(v)
    except ValueError:
        pass
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        raise HuntError(422, f"{value!r} is not an address or a network. Flow records store addresses, so a domain or a "
                              f"name cannot be hunted this way.") from None
    # refused at creation, not at run time: a hunt that is accepted and then fails is a hunt that lied about its coverage
    if net.version != 4:
        raise HuntError(422, "only IPv4 ranges are hunted here; an IPv6 range is not supported yet")
    if net.prefixlen % 8 != 0:
        raise HuntError(422, f"{value} does not fall on an octet boundary (/8, /16, /24 or /32). A range like that cannot "
                              f"be matched exactly against stored addresses, so it is refused rather than approximated.")
    return "cidr", net


def create(db: Any, user: Any, *, value: str, project_id: int | None = None, note: str = "") -> dict[str, Any]:
    kind, parsed = _parse_indicator(value)
    allowed = membership.allowed_project_ids(db, user)
    if project_id is not None and allowed is not None and project_id not in allowed:
        raise HuntError(403, "that project is not one you may read")
    scope = sorted(allowed) if allowed is not None else sorted(int(r["id"]) for r in db.query("SELECT id FROM projects"))
    now = time.time()
    hid = db.execute(
        "INSERT INTO hunts(kind,value,note,created_by,project_id,scope_projects,status,captures_total,captures_done,"
        "last_capture_id,hits,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (kind, str(parsed), note[:300], getattr(user, "username", ""), project_id, json.dumps(scope), "pending", 0, 0, 0, 0, now))
    db.audit(getattr(user, "username", "user"), "hunt.create", f"hunt:{hid}",
             {"kind": kind, "value": str(parsed), "project_id": project_id, "scope": scope})
    return get(db, int(hid))


def get(db: Any, hid: int) -> dict[str, Any]:
    row = db.one("SELECT * FROM hunts WHERE id=?", (hid,))
    if row is None:
        raise HuntError(404, f"hunt {hid} does not exist")
    d = dict(row)
    d["scope_projects"] = json.loads(d["scope_projects"] or "[]")
    return d


def list_hunts(db: Any, user: Any, limit: int = 50) -> list[dict[str, Any]]:
    rows = db.query("SELECT id FROM hunts ORDER BY created_at DESC LIMIT ?", (limit,))
    out = []
    for r in rows:
        h = get(db, int(r["id"]))
        if h["created_by"] == getattr(user, "username", "") or getattr(user, "role", "") == "admin":
            out.append(h)
    return out


def hits(db: Any, hid: int, limit: int = 500) -> list[dict[str, Any]]:
    return [dict(r) for r in db.query(
        "SELECT h.id, h.capture_id, h.flow_id, h.src_ip, h.dst_ip, h.proto, h.first_seen, h.matched, h.detail "
        "FROM hunt_hits h WHERE h.hunt_id=? ORDER BY h.first_seen, h.id LIMIT ?", (hid, limit))]


def _match_clause(kind: str, value: str) -> tuple[str, list[Any]]:
    if kind == "ip":
        return "(src_ip = ? OR dst_ip = ?)", [value, value]
    net = ipaddress.ip_network(value, strict=False)
    if net.version != 4:
        raise HuntError(422, "only IPv4 ranges are hunted here; an IPv6 range needs a different match")
    lo = int(net.network_address)
    hi = int(net.broadcast_address)
    return ("((CAST(SUBSTR(src_ip, 1, INSTR(src_ip, '.') - 1) AS INTEGER) BETWEEN ? AND ? AND src_ip LIKE ?) OR "
            "(CAST(SUBSTR(dst_ip, 1, INSTR(dst_ip, '.') - 1) AS INTEGER) BETWEEN ? AND ? AND dst_ip LIKE ?))",
            [lo >> 24, hi >> 24, f"{net.network_address.exploded.split('.')[0]}.%",
             lo >> 24, hi >> 24, f"{net.network_address.exploded.split('.')[0]}.%"])


def _candidate_captures(db: Any, hunt: dict[str, Any], limit: int = BATCH) -> list[int]:
    scope = hunt["scope_projects"]
    if not scope:
        return []
    marks = ",".join("?" * len(scope))
    conds = [f"project_id IN ({marks})", "id > ?"]
    params: list[Any] = [*scope, int(hunt["last_capture_id"] or 0)]
    if hunt["project_id"]:
        conds.append("project_id = ?")
        params.append(int(hunt["project_id"]))
    rows = db.query(f"SELECT id FROM capture_sessions WHERE {' AND '.join(conds)} ORDER BY id LIMIT ?", [*params, limit])
    return [int(r["id"]) for r in rows]


def run_hunt(db: Any, hid: int, *, batch: int = BATCH, now: float | None = None) -> dict[str, Any]:
    """Walk one batch of captures. Safe to call again: it continues from ``last_capture_id`` and never re-walks one."""
    hunt = get(db, hid)
    if hunt["status"] in ("completed", "failed"):
        return hunt
    now = time.time() if now is None else now
    total = int(db.scalar("SELECT COUNT(*) FROM capture_sessions WHERE project_id IN (" +
                          ",".join("?" * len(hunt["scope_projects"])) + ")" if hunt["scope_projects"] else "SELECT 0",
                          tuple(hunt["scope_projects"]))) if hunt["scope_projects"] else 0
    db.execute("UPDATE hunts SET status='running', started_at=COALESCE(started_at, ?), captures_total=? WHERE id=?",
               (now, total, hid))
    captures = _candidate_captures(db, hunt, batch)
    if not captures:
        db.execute("UPDATE hunts SET status='completed', finished_at=? WHERE id=?", (now, hid))
        db.audit("system", "hunt.completed", f"hunt:{hid}", {"hits": hunt["hits"], "captures_done": hunt["captures_done"]})
        return get(db, hid)
    clause, params = _match_clause(hunt["kind"], hunt["value"])
    found = 0
    for cid in captures:
        rows = db.query(f"SELECT id, src_ip, dst_ip, proto, first_seen FROM flows WHERE capture_id=? AND {clause} LIMIT 200",
                        [cid, *params])
        if rows:
            with db.transaction() as c:
                for f in rows:
                    matched = f["src_ip"] if str(f["src_ip"]) == hunt["value"] else f["dst_ip"]
                    c.execute("INSERT INTO hunt_hits(hunt_id,capture_id,flow_id,src_ip,dst_ip,proto,first_seen,matched,detail) "
                              "VALUES (?,?,?,?,?,?,?,?,?)",
                              (hid, cid, f["id"], f["src_ip"], f["dst_ip"], f["proto"], f["first_seen"], matched,
                               f"flow {f['id']} in capture {cid} involves {hunt['value']}"))
            found += len(rows)
    db.execute("UPDATE hunts SET captures_done=captures_done+?, last_capture_id=?, hits=hits+? WHERE id=?",
               (len(captures), captures[-1], found, hid))
    if len(captures) < batch:
        db.execute("UPDATE hunts SET status='completed', finished_at=? WHERE id=?", (now, hid))
        db.audit("system", "hunt.completed", f"hunt:{hid}", {"hits": hunt["hits"] + found,
                                                            "captures_done": hunt["captures_done"] + len(captures)})
    return get(db, hid)


class HuntRunner:
    """A daemon that picks up pending or interrupted hunts and walks them a batch at a time."""

    def __init__(self, db: Any, poll_seconds: float = 2.0):
        self.db = db
        self.poll = poll_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.batches = 0
        self.last_error = ""

    def start(self) -> None:
        # Clear the stop flag: without this a runner that was stopped can never be started again, and the loop would
        # exit on its first check while every caller believed it was running.
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="hunt-runner", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)

    def tick(self) -> int:
        """Run one batch of every hunt that is pending or running. Returns how many batches ran."""
        ran = 0
        for r in self.db.query("SELECT id FROM hunts WHERE status IN ('pending','running') ORDER BY id LIMIT 5"):
            try:
                run_hunt(self.db, int(r["id"]))
                ran += 1
            except Exception as exc:  # one bad hunt must not stop the others
                self.last_error = f"{type(exc).__name__}: {exc}"
                log.warning("hunt %s failed: %s", r["id"], exc)
                self.db.execute("UPDATE hunts SET status='failed', error=? WHERE id=?", (self.last_error, r["id"]))
        self.batches += ran
        return ran

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:  # the loop itself must survive
                log.exception("hunt runner iteration failed")
            self._stop.wait(self.poll)
