"""Structured logs, request ids and metrics: the three things an operator needs when something goes wrong at 3 a.m.

* **Request ids.** Every API request gets an id (the caller's X-Request-Id when it sends one, otherwise a random one),
  it is put in a context variable so every log line written while handling the request carries it, and it is returned
  in the X-Request-Id response header so a user can quote it in a bug report.
* **JSON logs.** One JSON object per line with time, level, logger, message, request id, actor and route. Set
  NETSHIELD_LOG_FORMAT=text for the old human-readable format.
* **Metrics.** Counters and a few gauges in Prometheus text format, kept in-process. They are deliberately simple:
  request count and duration by route and status, analysis jobs by outcome, findings by severity, queue depth.
"""
from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from contextvars import ContextVar
from typing import Any

REQUEST_ID: ContextVar[str] = ContextVar("request_id", default="")
ACTOR: ContextVar[str] = ContextVar("actor", default="")


def current_request_id() -> str:
    """The id of the request being handled, or "" outside a request (a CLI, a worker thread, a test)."""
    return REQUEST_ID.get()


def new_request_id(supplied: str | None = None) -> str:
    rid = (supplied or "").strip()[:64]
    return rid or uuid.uuid4().hex[:16]


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        doc: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + f".{int(record.msecs):03d}Z",
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        rid = REQUEST_ID.get()
        if rid:
            doc["request_id"] = rid
        actor = ACTOR.get()
        if actor:
            doc["actor"] = actor
        for key in ("method", "path", "status", "duration_ms", "route"):
            value = getattr(record, key, None)
            if value is not None:
                doc[key] = value
        if record.exc_info:
            doc["exception"] = self.formatException(record.exc_info)
        return json.dumps(doc, separators=(",", ":"))


_INSTALLED_HANDLER: logging.Handler | None = None


def install_logging(fmt: str = "json", level: str = "INFO") -> None:
    """Configure the root logger once. Called from app startup, and safe to call twice.

    Only the handler this function installed is replaced. Removing every root handler would also remove handlers the
    embedding process added - a test harness capturing logs, a supervisor's handler - which silently loses records that
    were not ours to remove.
    """
    global _INSTALLED_HANDLER
    root = logging.getLogger()
    if _INSTALLED_HANDLER is not None and _INSTALLED_HANDLER in root.handlers:
        root.removeHandler(_INSTALLED_HANDLER)
    handler = logging.StreamHandler()
    _INSTALLED_HANDLER = handler
    if fmt == "text":
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    else:
        handler.setFormatter(JsonFormatter())
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))


class Metrics:
    """In-process counters and gauges in Prometheus text format. No dependency, no background thread."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._durations: dict[tuple[str, tuple[tuple[str, str], ...]], list[float]] = {}
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self.started_at = time.time()

    @staticmethod
    def _key(name: str, labels: dict[str, str] | None) -> tuple[str, tuple[tuple[str, str], ...]]:
        return name, tuple(sorted((labels or {}).items()))

    def inc(self, name: str, labels: dict[str, str] | None = None, value: float = 1.0) -> None:
        with self._lock:
            k = self._key(name, labels)
            self._counters[k] = self._counters.get(k, 0.0) + value

    def observe(self, name: str, seconds: float, labels: dict[str, str] | None = None) -> None:
        with self._lock:
            k = self._key(name, labels)
            bucket = self._durations.setdefault(k, [])
            bucket.append(seconds)
            if len(bucket) > 2000:  # keep memory bounded; the count stays exact in the counter
                del bucket[: len(bucket) - 2000]

    def gauge(self, name: str, value: float, labels: dict[str, str] | None = None) -> None:
        with self._lock:
            self._gauges[self._key(name, labels)] = float(value)

    @staticmethod
    def _fmt(k: tuple[str, tuple[tuple[str, str], ...]]) -> str:
        name, labels = k
        if not labels:
            return name
        inner = ",".join(f'{lk}="{lv}"' for lk, lv in labels)
        return f"{name}{{{inner}}}"

    def render(self) -> str:
        lines: list[str] = []
        with self._lock:
            for k, v in sorted(self._counters.items()):
                lines.append(f"{self._fmt(k)} {v:g}")
            for k, v in sorted(self._gauges.items()):
                lines.append(f"{self._fmt(k)} {v:g}")
            for k, samples in sorted(self._durations.items()):
                if not samples:
                    continue
                s = sorted(samples)
                total = sum(s)
                lines.append(f"{self._fmt(k)}_count {len(s)}")
                lines.append(f"{self._fmt(k)}_sum {total:.6f}")
                for q in (0.5, 0.9, 0.99):
                    idx = min(len(s) - 1, int(q * len(s)))
                    lines.append(f'{self._fmt(k)}{{quantile="{q}"}} {s[idx]:.6f}')
            lines.append(f"netshield_uptime_seconds {time.time() - self.started_at:.0f}")
        return "\n".join(lines) + "\n"


METRICS = Metrics()
