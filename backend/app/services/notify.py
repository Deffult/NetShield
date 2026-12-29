"""Notifications for new high-risk incidents: signed webhook, syslog (CEF) and SMTP e-mail.

Design rules:
- Notify only; nothing here blocks traffic or changes any device.
- Each (channel, incident) is notified at most once (the log row is claimed before sending). A failed delivery is retried once, then stays
  visible in the notification log with its error; it is not silently dropped and not retried forever.
- Only incidents still in status 'new' whose risk is at or above the channel threshold are sent. An incident whose risk rises later is not re-sent.
- Secrets (webhook signing secret, SMTP password) are stored in the database and never returned by the API.
- Webhook redirects are not followed; link-local / unspecified / multicast destinations (cloud metadata addresses and the like) are refused.
  Loopback and private addresses are allowed on purpose, because an internal SIEM or chat bridge is the normal target. Only admins can configure channels.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import re
import smtplib
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from typing import Any

from ..database.db import Database, loads
from ..detection.mitre import merge, techniques_for
from .siem_export import to_cef

log = logging.getLogger("netshield.notify")
TIMEOUT = 5.0
MAX_PER_RUN = 20
MASK = "********"
_EMAIL = re.compile(r"^[^\s@<>\",;]{1,64}@[A-Za-z0-9.-]{1,190}$")
_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
SECRET_FIELDS = {"webhook": "secret", "email": "password"}


class ConfigError(ValueError):
    pass


def _check_host(host: str, allow_resolve: bool = True) -> None:
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        if not host or not _HOST.match(host):
            raise ConfigError("host is not a valid name or address") from None
        if not allow_resolve:
            return
        try:
            addrs = [ipaddress.ip_address(a[4][0]) for a in socket.getaddrinfo(host, None)]
        except OSError as exc:
            raise ConfigError(f"host does not resolve: {exc}") from None
    for a in addrs:
        if a.is_link_local or a.is_unspecified or a.is_multicast:
            raise ConfigError(f"destination {a} is not allowed (link-local, unspecified or multicast)")


def validate_config(kind: str, cfg: dict[str, Any], resolve: bool = True) -> dict[str, Any]:
    """Return a cleaned config or raise ConfigError. Unknown keys are dropped."""
    if kind == "webhook":
        u = urllib.parse.urlsplit(str(cfg.get("url", "")))
        if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
            raise ConfigError("url must be http(s)://host[:port]/path without embedded credentials")
        _check_host(u.hostname, resolve)
        secret = str(cfg.get("secret", ""))[:200]
        return {"url": u.geturl()[:500], "secret": secret}
    if kind == "syslog":
        host = str(cfg.get("host", ""))
        _check_host(host, resolve)
        port, proto = cfg.get("port", 514), str(cfg.get("protocol", "udp")).lower()
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 or proto not in ("udp", "tcp"):
            raise ConfigError("port must be 1-65535 and protocol udp or tcp")
        return {"host": host, "port": port, "protocol": proto}
    if kind == "email":
        host, port = str(cfg.get("host", "")), cfg.get("port", 25)
        _check_host(host, resolve)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ConfigError("port must be 1-65535")
        to = cfg.get("to")
        sender = str(cfg.get("from", ""))
        if not isinstance(to, list) or not 1 <= len(to) <= 10 or not all(isinstance(x, str) and _EMAIL.match(x) for x in to) or not _EMAIL.match(sender):
            raise ConfigError("from must be an address and to a list of 1-10 addresses")
        return {"host": host, "port": port, "starttls": bool(cfg.get("starttls", False)), "username": str(cfg.get("username", ""))[:200], "password": str(cfg.get("password", ""))[:200], "from": sender, "to": to}
    raise ConfigError("kind must be webhook, syslog or email")


def public_config(kind: str, cfg: dict[str, Any]) -> dict[str, Any]:
    out = dict(cfg)
    f = SECRET_FIELDS.get(kind)
    if f and out.get(f):
        out[f] = MASK
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a: Any, **k: Any) -> None:  # a 3xx then surfaces as an HTTPError, i.e. a failed delivery
        return None


def incident_payload(db: Database, iid: int) -> dict[str, Any] | None:
    r = db.one("SELECT * FROM incidents WHERE id=?", (iid,))
    if r is None:
        return None
    d = dict(r)
    for k in ("src_ips", "dst_ips"):
        d[k] = loads(d[k], [])
    d["mitre"] = merge([techniques_for(x["rule_id"], loads(x["evidence"], {})) for x in db.query("SELECT rule_id, evidence FROM findings WHERE incident_id=?", (iid,))])
    return d


def _slim(d: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "capture_id", "title", "category", "severity", "risk_score", "confidence_score", "first_seen", "last_seen", "src_ips", "dst_ips", "summary", "status")
    out = {k: d[k] for k in keys if k in d}
    out["mitre"] = [{"id": t["id"], "name": t["name"]} for t in d.get("mitre", [])]
    if "sensor" in d:  # a sensor alert travels in the incident envelope; the event name is what tells them apart
        out["sensor"] = d["sensor"]
    return out


class Notifier:
    def __init__(self, db: Database, settings: Any = None):
        self.db = db
        self.settings = settings  # needed to open sealed channel secrets at delivery time
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="notify")
        self._lock = threading.Lock()

    # -- triggers --------------------------------------------------------
    def after_analysis(self, capture_id: int) -> None:
        self._pool.submit(self._safe, capture_id)

    def _safe(self, capture_id: int) -> None:
        try:
            self._process(capture_id)
        except Exception:
            log.exception("notification run failed for capture %s", capture_id)

    def _process(self, capture_id: int) -> None:
        for ch in self.db.query("SELECT * FROM notification_channels WHERE enabled=1"):
            from .triage import suppressed_incident_ids

            quiet = suppressed_incident_ids(self.db, self.db.scalar("SELECT project_id FROM capture_sessions WHERE id=?", (capture_id,)) or 0)
            incs = [r for r in self.db.query("SELECT id FROM incidents WHERE capture_id=? AND status='new' AND risk_score>=? ORDER BY risk_score DESC", (capture_id, ch["min_risk"])) if r["id"] not in quiet]
            sent = 0
            suppressed = 0
            for r in incs:
                with self._lock, self.db.transaction() as c:  # claim first: concurrent analyses cannot both send the same incident
                    claimed = c.execute("INSERT OR IGNORE INTO notification_log(channel_id,incident_id,kind,ts,ok,detail) VALUES (?,?,?,?,0,'pending')", (ch["id"], r["id"], "incident", time.time())).rowcount == 1
                if not claimed:
                    continue
                if sent >= MAX_PER_RUN:
                    suppressed += 1
                    self.db.execute("UPDATE notification_log SET detail='not sent: per-analysis limit reached' WHERE channel_id=? AND incident_id=?", (ch["id"], r["id"]))
                    continue
                payload = incident_payload(self.db, r["id"])
                if payload is None:
                    continue
                ok, detail = self.deliver(ch, "incident", payload)
                self.db.execute("UPDATE notification_log SET ok=?, detail=?, ts=? WHERE channel_id=? AND incident_id=?", (int(ok), detail[:300], time.time(), ch["id"], r["id"]))
                sent += 1
            if suppressed:
                log.warning("channel %s: %d incident(s) not sent (per-analysis limit %d)", ch["name"], suppressed, MAX_PER_RUN)

    # -- delivery --------------------------------------------------------
    def send_test(self, ch: Any) -> tuple[bool, str]:
        now = time.time()
        sample = {"id": 0, "capture_id": 0, "title": "NetShield test notification", "category": "Test", "severity": "info", "risk_score": 0, "confidence_score": 0, "first_seen": now, "last_seen": now,
                  "src_ips": [], "dst_ips": [], "summary": "This is a test message from NetShield. No incident exists for it.", "status": "new", "mitre": []}
        ok, detail = self.deliver(ch, "test", sample)
        self.db.execute("INSERT INTO notification_log(channel_id,incident_id,kind,ts,ok,detail) VALUES (?,NULL,'test',?,?,?)", (ch["id"], time.time(), int(ok), detail[:300]))
        return ok, detail

    def _unseal(self, kind: str, cfg: dict[str, Any]) -> dict[str, Any]:
        """Stored secrets are sealed at rest; open the one this channel needs before using it."""
        field = SECRET_FIELDS.get(kind)
        if not field or not cfg.get(field):
            return cfg
        from ..core.secrets import box as secret_box

        settings = getattr(self, "settings", None)
        if settings is None:
            return cfg
        out = dict(cfg)
        out[field] = secret_box(settings).open(str(cfg[field]))
        return out

    def deliver(self, ch: Any, event: str, inc: dict[str, Any]) -> tuple[bool, str]:
        cfg = self._unseal(ch["kind"], json.loads(ch["config"]))
        err = ""
        for attempt in (1, 2):
            try:
                {"webhook": self._webhook, "syslog": self._syslog, "email": self._email}[ch["kind"]](cfg, event, inc)
                return True, "delivered" + (" (after retry)" if attempt == 2 else "")
            except Exception as exc:  # noqa: BLE001 - every failure is recorded in the log with its reason
                err = f"{type(exc).__name__}: {exc}"
                if attempt == 1:
                    time.sleep(0.5)
        return False, err

    def _webhook(self, cfg: dict[str, Any], event: str, inc: dict[str, Any]) -> None:
        validate_config("webhook", cfg)  # re-checked at send time: DNS may have changed since the channel was saved
        body = json.dumps({"event": "netshield." + event, "scores_are_heuristic": True, "incident": _slim(inc)}, separators=(",", ":")).encode()
        ts = str(int(time.time()))
        headers = {"Content-Type": "application/json", "User-Agent": "NetShield", "X-NetShield-Timestamp": ts}
        if cfg.get("secret"):
            headers["X-NetShield-Signature"] = "sha256=" + hmac.new(cfg["secret"].encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
        req = urllib.request.Request(cfg["url"], data=body, headers=headers, method="POST")
        opener = urllib.request.build_opener(_NoRedirect)
        with opener.open(req, timeout=TIMEOUT) as resp:
            if not 200 <= resp.status < 300:
                raise RuntimeError(f"HTTP {resp.status}")

    def _syslog(self, cfg: dict[str, Any], event: str, inc: dict[str, Any]) -> None:
        validate_config("syslog", cfg)
        sev = {"critical": 2, "high": 3, "medium": 4, "low": 5}.get(str(inc.get("severity")), 6)
        cef = to_cef([], [{**inc, "src_ips": inc.get("src_ips", []), "dst_ips": inc.get("dst_ips", [])}]).replace("\n", " ")
        msg = f"<{16 * 8 + sev}>1 {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} {socket.gethostname()} netshield - - - {cef}".encode("utf-8", "replace")[:8000]
        if cfg["protocol"] == "udp":
            with socket.socket(socket.AF_INET6 if ":" in cfg["host"] else socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(TIMEOUT)
                s.sendto(msg, (cfg["host"], cfg["port"]))
        else:
            with socket.create_connection((cfg["host"], cfg["port"]), timeout=TIMEOUT) as s:
                s.sendall(str(len(msg)).encode() + b" " + msg)  # RFC 6587 octet counting

    def _email(self, cfg: dict[str, Any], event: str, inc: dict[str, Any]) -> None:
        validate_config("email", cfg)
        m = EmailMessage()
        subject = "".join(ch for ch in f"[NetShield] {inc['severity']}: {inc['title']}" if ch.isprintable())[:200]
        m["Subject"], m["From"], m["To"] = subject, cfg["from"], ", ".join(cfg["to"])
        m.set_content("\n".join([inc["title"], "", f"Severity: {inc['severity']}   Risk: {inc['risk_score']}   Confidence: {inc['confidence_score']} (heuristic scores)",
                                 f"Category: {inc['category']}", f"Hosts: {', '.join(inc['src_ips'])}",
                                 "ATT&CK: " + (", ".join(t["id"] for t in inc.get("mitre", [])) or "none mapped"), "", inc["summary"], "",
                                 "Open NetShield to see the evidence. This message does not block anything."]))
        with smtplib.SMTP(cfg["host"], cfg["port"], timeout=TIMEOUT) as s:
            if cfg.get("starttls"):
                s.starttls(context=ssl.create_default_context())
            if cfg.get("username"):
                s.login(cfg["username"], cfg["password"])
            s.send_message(m)
