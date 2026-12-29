"""Syslog ingest: a bounded UDP listener that parses RFC 5424 and RFC 3164 messages and stores them.

A syslog port is unauthenticated, so the work here is mostly about what it refuses:

* **Off until an administrator turns it on**, and the bind address must be stated explicitly - loopback by default, and
  ``0.0.0.0`` only because someone wrote it down.
* **A datagram larger than the limit is dropped before it is parsed**, and the drop is counted. One packet cannot cost
  more memory than the limit.
* **The queue is bounded.** When the writer falls behind, datagrams are dropped and counted rather than growing a list
  until the process dies.
* **A message that is not syslog is refused and counted**, not stored as an empty row: a stored row that says nothing is
  worse than a counter that says "17 refused".
* **The stored message is truncated to a fixed length** and the original length is kept, so a 60 KB message cannot
  become a 60 KB row multiplied by whatever rate the sender chooses.
* **One bad message cannot stop the writer**: every store is inside a try, and a failure is counted.

What this does not do: it does not authenticate the sender (syslog has no authentication), it does not correlate stored
events with a capture or score them as alerts, and it does not implement TCP syslog or TLS. Those are named in
docs/LIMITATIONS.md rather than implied by the word "ingest".
"""
from __future__ import annotations

import logging
import re
import socket
import threading
import time
from collections import deque
from typing import Any

log = logging.getLogger("netshield.syslog")

DEFAULTS = {"enabled": False, "bind_host": "127.0.0.1", "port": 5514, "max_message_bytes": 8192,
            "queue_max": 5000, "keep_days": 7, "store_refused": False}
MAX_STORED_MESSAGE = 4096
MAX_STORED_STRUCTURED = 2048

PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$", re.S)
# RFC 5424: <PRI>VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP STRUCTURED-DATA [SP MSG]
RFC5424_RE = re.compile(
    r"^(?P<version>\d{1,2}) (?P<ts>\S+) (?P<host>\S{1,255}) (?P<app>\S{1,48}) (?P<procid>\S{1,128}) "
    r"(?P<msgid>\S{1,32}) (?P<sd>-|\[.*?\])(?: (?P<msg>.*))?$", re.S)
# RFC 3164: <PRI>MMM dd hh:mm:ss HOSTNAME TAG: MSG  (the day may be space-padded)
RFC3164_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2} [ 0-9]\d \d{2}:\d{2}:\d{2}) (?P<host>\S{1,255}) (?P<tag>[^:\s]{1,48})(?::\s?| )(?P<msg>.*)$",
    re.S)
# Control characters, and everything that could start a new line: one datagram is one event, and a sender must not be
# able to make one message look like two or to forge a field a downstream consumer would trust.
CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
MONTHS = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov",
                                      "Dec"), 1)}


class SyslogIngest:
    """A bounded UDP listener that turns syslog datagrams into rows in ``syslog_events``."""

    def __init__(self, db: Any, settings: Any):
        self.db, self.settings = db, settings
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._writer: threading.Thread | None = None
        self._sock: socket.socket | None = None
        self._queue: deque[tuple[str, bytes]] = deque()
        self.config: dict[str, Any] = dict(DEFAULTS)
        self.state = "off"
        self.error = ""
        self.bound_port: int | None = None
        self.started_at: float | None = None
        self.last_message_at: float | None = None
        self.purged_last_configure = 0
        self.counters: dict[str, int] = {k: 0 for k in ("received", "stored", "refused", "truncated", "sanitised",
                                                        "dropped_oversized", "dropped_overflow", "write_errors",
                                                        "receive_errors")}

    # ---------------------------------------------------------------- configuration
    def configure(self, cfg: dict[str, Any]) -> dict[str, Any]:
        """Apply a configuration and start or stop the listener. Off means stopped, not idle."""
        merged = {**DEFAULTS, **{k: v for k, v in (cfg or {}).items() if k in DEFAULTS}}
        merged["max_message_bytes"] = max(64, min(int(merged["max_message_bytes"]), 65_535))
        merged["queue_max"] = max(1, min(int(merged["queue_max"]), 1_000_000))
        merged["keep_days"] = max(0, min(int(merged["keep_days"]), 3650))
        merged["store_refused"] = bool(merged["store_refused"])
        self.stop()
        self.config = merged
        if merged["enabled"]:
            self.start()
        # the retention window is applied when the configuration is saved: there is no scheduled purge of its own
        self.purged_last_configure = self.purge()
        return self.status()

    def status(self) -> dict[str, Any]:
        kept = int(self.db.scalar("SELECT COUNT(*) FROM syslog_events") or 0)
        return {"state": self.state, "enabled": bool(self.config["enabled"]),
                "bind": f"{self.config['bind_host']}:{self.bound_port or self.config['port']}",
                "configured_port": self.config["port"], "bound_port": self.bound_port,
                "counters": dict(self.counters), "error": self.error, "stored": kept,
                "queue": {"depth": len(self._queue), "max": self.config["queue_max"]},
                "started_at": self.started_at, "last_message_at": self.last_message_at,
                "keep_days": self.config["keep_days"], "purged_last_configure": self.purged_last_configure,
                "note": ("An unauthenticated UDP port. It is off until an admin enables it, the bind address is what you "
                         "configured, the queue is bounded and drops are counted, an oversized datagram is refused "
                         "before it is parsed, and a message that is not syslog is refused rather than stored. Stored "
                         "events are not yet correlated with a capture or scored as alerts.")}

    # ---------------------------------------------------------------- lifecycle
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self.error = ""
        try:
            fam = socket.AF_INET6 if ":" in str(self.config["bind_host"]) else socket.AF_INET
            sock = socket.socket(fam, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.config["bind_host"], int(self.config["port"])))
            sock.settimeout(0.5)
        except OSError as exc:
            self.state, self.error = "error", f"{type(exc).__name__}: {exc}"
            log.error("syslog listener could not bind %s:%s: %s", self.config["bind_host"], self.config["port"], exc)
            return
        self._sock = sock
        self.bound_port = sock.getsockname()[1]
        self.state = "listening"
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._loop, name="syslog-listener", daemon=True)
        self._thread.start()
        self._writer = threading.Thread(target=self._write_loop, name="syslog-writer", daemon=True)
        self._writer.start()
        log.info("syslog listener on %s:%s", self.config["bind_host"], self.bound_port)

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        for t in (self._thread, self._writer):
            if t and t.is_alive():
                t.join(timeout=timeout)
        self._thread = self._writer = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self.state == "listening":
            self.state = "off"

    def _loop(self) -> None:
        limit = int(self.config["max_message_bytes"])
        while not self._stop.is_set():
            try:
                data, peer = self._sock.recvfrom(limit + 1)  # type: ignore[union-attr]
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop.is_set():
                    break
                self.counters["receive_errors"] += 1
                self.error = f"receive failed: {type(exc).__name__}: {exc}"
                time.sleep(0.2)
                continue
            if len(data) > limit:
                # refused before parsing: one packet cannot cost more memory than the limit
                self.counters["dropped_oversized"] += 1
                continue
            with self._lock:
                if len(self._queue) >= int(self.config["queue_max"]):
                    self.counters["dropped_overflow"] += 1
                    continue
                self._queue.append((str(peer[0]) if peer else "", data))
            self.counters["received"] += 1
            self.last_message_at = time.time()

    def _write_loop(self) -> None:
        while not self._stop.is_set() or self._queue:
            batch: list[tuple[str, bytes]] = []
            with self._lock:
                while self._queue and len(batch) < 200:
                    batch.append(self._queue.popleft())
            if not batch:
                time.sleep(0.05)
                continue
            for peer, data in batch:
                try:
                    self._store(peer, data)
                except Exception as exc:  # one bad message must not stop the writer
                    self.counters["write_errors"] += 1
                    log.warning("syslog store failed: %s: %s", type(exc).__name__, exc)

    def _store(self, peer: str, data: bytes) -> None:
        event, why = parse_message(data)
        if event is None:
            self.counters["refused"] += 1
            if self.config.get("store_refused"):
                # an administrator asked for the refused ones too: kept as the raw text, clearly marked, so a sender
                # that is not speaking syslog can be found rather than guessed at
                text, was = _clean(data.decode("utf-8", "replace"))
                text = text[:MAX_STORED_MESSAGE]
                if was:
                    self.counters["sanitised"] += 1
                now = time.time()
                self.db.execute(
                    "INSERT INTO syslog_events(received_at,ts,peer,rfc,facility,severity,host,app,procid,msgid,message,"
                    "structured,raw_length,refused_reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (now, now, peer[:64], "refused", -1, -1, "", "", "", "", text, "", len(data), why))
            return
        if event.get("sanitised"):
            # a newline or a control character was removed: the row is one event, and it cannot forge a field
            self.counters["sanitised"] += 1
        message = event["message"]
        if len(message) > MAX_STORED_MESSAGE:
            event["message"] = message[:MAX_STORED_MESSAGE]
            self.counters["truncated"] += 1
        structured = event["structured"]
        if len(structured) > MAX_STORED_STRUCTURED:
            event["structured"] = structured[:MAX_STORED_STRUCTURED]
        # received_at is when it arrived (retention and "when did we hear it"); ts is what the header claims, and that
        # is what a capture is correlated against, because an offline capture has its own clock
        self.db.execute(
            "INSERT INTO syslog_events(received_at,ts,peer,rfc,facility,severity,host,app,procid,msgid,message,"
            "structured,raw_length,refused_reason) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), float(event["ts"]), peer[:64], event["rfc"], event["facility"], event["severity"],
             event["host"], event["app"], event["procid"], event["msgid"], event["message"], event["structured"],
             len(data), ""))
        self.counters["stored"] += 1

    def purge(self, older_than_days: int | None = None) -> int:
        days = self.config["keep_days"] if older_than_days is None else int(older_than_days)
        if days <= 0:
            return 0
        cutoff = time.time() - days * 86400
        cur = self.db.query("DELETE FROM syslog_events WHERE received_at < ? RETURNING id", (cutoff,))
        return len(list(cur)) if cur is not None else 0


def _clean(value: str) -> tuple[str, bool]:
    """One line, no control characters. Returns the text and whether it had to be changed."""
    text = value.replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = CONTROL_RE.sub(" ", text)
    return cleaned, cleaned != value


def _priority(rest: str) -> tuple[int, str]:
    m = PRI_RE.match(rest)
    if not m:
        raise ValueError("no <PRI> at the start: this is not a syslog message")
    pri = int(m.group(1))
    if pri > 191:
        raise ValueError(f"PRI {pri} is out of range (0-191)")
    return pri, m.group(2)


def _rfc3164_time(text: str, now: float) -> float:
    """RFC 3164 carries no year: use the current one, and read a date in the future as last year's."""
    month, day, clock = text.split()
    hh, mm, ss = (int(x) for x in clock.split(":"))
    lt = time.localtime(now)
    year = lt.tm_year
    try:
        ts = time.mktime((year, MONTHS[month], int(day), hh, mm, ss, 0, 0, -1))
    except (KeyError, ValueError):
        raise ValueError(f"unreadable RFC 3164 timestamp {text!r}") from None
    if ts - now > 86400:  # a clock a day ahead is last year's date, not next year's
        ts = time.mktime((year - 1, MONTHS[month], int(day), hh, mm, ss, 0, 0, -1))
    return ts


def _rfc5424_time(text: str) -> float:
    if text == "-":
        return time.time()
    from datetime import datetime

    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        raise ValueError(f"unreadable RFC 5424 timestamp {text!r}") from None


def _event(rfc: str, facility: int, severity: int, host: str, app: str, procid: str, msgid: str, message: str,
           structured: str, ts: float) -> dict[str, Any]:
    """Build the stored event, with every field that comes from the datagram put on one line first.

    The host is whatever the sender wrote in the header - syslog has no way to verify it - so it is cleaned like the
    rest and never taken from anything else: a consumer that trusts ``host`` is trusting a parsed header field of known
    shape, not a free-form string.
    """
    fields = {"host": host, "app": app, "procid": procid, "msgid": msgid}
    cleaned: dict[str, str] = {}
    changed = False
    for name, value in fields.items():
        cleaned[name], was = _clean(value)
        changed = changed or was
    body, was = _clean(message.strip())
    changed = changed or was
    sd, was = _clean(structured)
    changed = changed or was
    return {"rfc": rfc, "facility": facility, "severity": severity, "host": cleaned["host"], "app": cleaned["app"],
            "procid": cleaned["procid"], "msgid": cleaned["msgid"], "message": body, "structured": sd, "ts": ts,
            "sanitised": changed}


def parse_message(data: bytes, now: float | None = None) -> tuple[dict[str, Any] | None, str]:
    """Parse one datagram. Returns (event, "") or (None, reason) - a reason, not an exception, because the caller counts."""
    now = time.time() if now is None else now
    if not data:
        return None, "empty datagram"
    text = data.decode("utf-8", "replace").rstrip("\r\n\x00")
    if not text:
        return None, "empty after stripping the line ending"
    try:
        pri, body = _priority(text)
    except ValueError as exc:
        return None, str(exc)
    facility, severity = pri // 8, pri % 8
    m = RFC5424_RE.match(body)
    if m:
        try:
            _rfc5424_time(m.group("ts"))
        except ValueError as exc:
            return None, str(exc)
        sd = m.group("sd")
        return _event("5424", facility, severity, m.group("host"), m.group("app"), m.group("procid"),
                      m.group("msgid"), m.group("msg") or "", "" if sd == "-" else sd,
                      _rfc5424_time(m.group("ts"))), ""
    m = RFC3164_RE.match(body)
    if m:
        try:
            ts = _rfc3164_time(m.group("ts"), now)
        except ValueError as exc:
            return None, str(exc)
        return _event("3164", facility, severity, m.group("host"), m.group("tag"), "", "", m.group("msg") or "",
                      "", ts), ""
    return None, "neither RFC 5424 nor RFC 3164: the header could not be read"
