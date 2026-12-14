"""Small helpers shared by the browser tests."""
from __future__ import annotations

import time
from collections.abc import Callable
from pathlib import Path
from typing import Any


def wait_until(pred: Callable[[], Any], timeout: float = 15.0, what: str = "condition") -> None:
    """Poll from Python. (Playwright's wait_for_function evals a string, which the app's strict CSP correctly blocks.)"""
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {what}")


def rows(pg: Any) -> list[str]:
    return list(pg.locator("main tbody tr").all_inner_texts())


def go(pg: Any, route: str) -> None:
    pg.goto(f"{pg.base}/#/{route}")
    pg.wait_for_selector("main:not(:has(.state-loading))", timeout=15000)


def upload(pg: Any, path: Path) -> None:
    go(pg, "capture")
    pg.set_input_files("#file", str(path))
    pg.wait_for_selector("tbody tr:has-text('analyzed')", timeout=60000)
