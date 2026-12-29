"""The jobs this app runs on its own timer: retention, and the escalation sweep.

A job that only happens when someone calls an endpoint stops happening when people get busy, and escalation that waits
for someone to open the board is not escalation. Both jobs share one shape:

* they are off unless an interval is configured (``retention_interval_hours``, ``escalation_sweep_seconds``);
* they do nothing when there is no work at all (every retention class off, no escalation step configured), and say so
  rather than writing an empty record every interval;
* they never run twice inside one interval, so a restart or a short poll cannot cause a burst;
* a failing run is logged and the timer keeps going, because a timer that stops on one error is the failure that matters;
* ``tick`` is separate from the loop, so the scheduling logic is tested without sleeping.

Two things are the job's own business, not the timer's. Retention decides for itself when it has work; the escalation
sweep does the same, and its safety under a repeated or concurrent run comes from the ``INSERT OR IGNORE`` claim in
``escalation.sweep``, not from the timer. Every process runs its own timer, and a step still fires once.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable


def policies_are_off(pol: dict[str, dict[str, int]]) -> bool:
    return not any(int(v.get("days", 0)) or int(v.get("keep", 0)) for v in pol.values())


class IntervalScheduler:
    """Runs ``run`` at most once per interval on a daemon thread. Subclasses answer ``anything_to_do``."""

    label = "job"

    def __init__(self, run: Callable[[], dict[str, Any]], interval_seconds: float, poll_seconds: float = 5.0,
                 clock: Callable[[], float] = time.time):
        self._run = run
        self.interval = float(interval_seconds)
        self.poll = float(poll_seconds)
        self.clock = clock
        self.last_run: float | None = None
        self.runs = 0
        self.last_result: dict[str, Any] | None = None
        self.last_error: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def enabled(self) -> bool:
        return self.interval > 0

    def anything_to_do(self) -> bool:
        """Whether there is work right now. False records the interval without running the job."""
        return True

    def tick(self, now: float | None = None) -> dict[str, Any] | None:
        """Run the job if it is due. Returns what it did, or None when it did nothing."""
        now = self.clock() if now is None else now
        if not self.enabled:
            return None
        if not self.anything_to_do():
            self.last_run = now  # do not look again until the next interval: there is nothing configured, not missing
            return None
        if self.last_run is not None and now - self.last_run < self.interval:
            return None
        self.last_run = now
        out = self._run()
        self.runs += 1
        self.last_result = out
        return out

    def set_interval(self, interval_seconds: float) -> None:
        """Change the cadence on a running scheduler, so an operator's change takes effect without a restart."""
        self.interval = float(interval_seconds)
        alive = self._thread is not None and self._thread.is_alive()
        if self.enabled and not alive:
            self.start()
        elif not self.enabled and alive:
            self.stop()
            self._thread = None

    def start(self) -> None:
        if not self.enabled:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name=f"{self.label}-scheduler", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # a failed run must not kill the timer
                self.last_error = f"{type(exc).__name__}: {exc}"
                logging.getLogger(f"netshield.{self.label}").exception("scheduled %s run failed", self.label)
            self._stop.wait(self.poll)


class RetentionScheduler(IntervalScheduler):
    """Applies the retention policy on an interval. Does nothing while every class policy is off."""

    label = "retention"

    def __init__(self, apply: Callable[[], dict[str, Any]], policy: Callable[[], dict[str, dict[str, int]]],
                 interval_seconds: float, poll_seconds: float = 5.0, clock: Callable[[], float] = time.time):
        super().__init__(apply, interval_seconds, poll_seconds, clock)
        self._policy = policy

    def anything_to_do(self) -> bool:
        return not policies_are_off(self._policy())


class DirectoryScheduler(IntervalScheduler):
    """The LDAP group sync on an interval. Off unless a directory is enabled and an interval is set."""

    label = "directory"

    def __init__(self, sweep: Callable[[], dict[str, Any]], active: Callable[[], bool], interval_seconds: float,
                 poll_seconds: float = 5.0, clock: Callable[[], float] = time.time):
        super().__init__(sweep, interval_seconds, poll_seconds, clock)
        self._active = active

    def anything_to_do(self) -> bool:
        return bool(self._active())


class SensorHealthScheduler(IntervalScheduler):
    """Watches the feeds for silence. Nothing to do when the operator set the window to 0."""

    label = "sensor_health"

    def __init__(self, sweep: Callable[[], dict[str, Any]], watched: Callable[[], bool], interval_seconds: float,
                 poll_seconds: float = 5.0, clock: Callable[[], float] = time.time):
        super().__init__(sweep, interval_seconds, poll_seconds, clock)
        self._watched = watched

    def anything_to_do(self) -> bool:
        return bool(self._watched())


class EscalationScheduler(IntervalScheduler):
    """The escalation sweep on a short interval: steps fire when nobody is looking, not when someone opens the board.

    Safe to run in every process at once. The claim on (incident, step) is taken before delivery is attempted, so two
    processes sweeping at the same moment page a channel once, and a restart in the middle of a sweep cannot page twice.
    """

    label = "escalation"

    def __init__(self, sweep: Callable[[], dict[str, Any]], has_steps: Callable[[], bool], interval_seconds: float,
                 poll_seconds: float = 5.0, clock: Callable[[], float] = time.time):
        super().__init__(sweep, interval_seconds, poll_seconds, clock)
        self._has_steps = has_steps

    def anything_to_do(self) -> bool:
        return bool(self._has_steps())
