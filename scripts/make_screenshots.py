"""Regenerate the README screenshots (docs/screenshots/*.png) from the running application.
Starts a private server (sign-in off, temporary data dir, loopback only), uploads data/samples/10_mixed.pcap, and photographs each page.
Run from backend/:  python ../scripts/make_screenshots.py"""
from __future__ import annotations

import json
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import uvicorn
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.core.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

OUT = ROOT / "docs" / "screenshots"


def main() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    tmp = Path(tempfile.mkdtemp())
    settings = Settings(data_dir=tmp / "data", port=port, auth_enabled=False)
    srv = uvicorn.Server(uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=srv.run, daemon=True).start()
    while not srv.started:
        time.sleep(0.05)
    base = f"http://127.0.0.1:{port}"
    data = (ROOT / "data" / "samples" / "10_mixed.pcap").read_bytes()
    b = uuid.uuid4().hex
    body = (f"--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"10_mixed.pcap\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{b}--\r\n".encode()
    req = urllib.request.Request(f"{base}/api/v1/captures/upload", data=body, headers={"Content-Type": f"multipart/form-data; boundary={b}"})
    try:
        cid = json.load(urllib.request.urlopen(req))
    except urllib.error.HTTPError as e:
        raise SystemExit(f"upload refused: {e.code} {e.read().decode()[:300]}")
    for _ in range(300):
        caps = json.load(urllib.request.urlopen(f"{base}/api/v1/captures"))["items"]
        if caps and caps[0]["status"] == "analyzed":
            break
        time.sleep(0.2)
    else:
        raise SystemExit(f"analysis did not finish: {cid}")
    inc = json.load(urllib.request.urlopen(f"{base}/api/v1/incidents?page_size=100"))["items"]
    if not inc:
        raise SystemExit("no incidents were produced")
    top = max(inc, key=lambda i: i["risk_score"])["id"]
    pages = [("overview", "overview", False), ("incidents", "incidents", False), ("incident-detail", f"incidents/{top}", False), ("incident-detail-full", f"incidents/{top}", True),
             ("map", "map", False), ("traffic", "traffic", False), ("capture", "capture", False), ("detection", "detection", False)]
    with sync_playwright() as p:
        br = p.chromium.launch()
        pg = br.new_page(viewport={"width": 1360, "height": 860})
        problems: list[str] = []
        pg.on("console", lambda m: problems.append(m.text) if m.type == "error" else None)
        for name, route, full in pages:
            pg.goto(f"{base}/#/{route}")
            pg.wait_for_selector("main:not(:has(.state-loading))", timeout=20000)
            time.sleep(0.8)  # charts and the SVG map finish drawing
            pg.screenshot(path=str(OUT / f"{name}.png"), full_page=full)
            print("wrote", OUT / f"{name}.png")
        br.close()
    srv.should_exit = True
    if problems:
        raise SystemExit(f"console errors while photographing: {problems}")


if __name__ == "__main__":
    main()
