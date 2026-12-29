"""Shared fixtures: real uvicorn server on a free port (no mocks), synthetic scenario captures, tiny HTTP client."""
from __future__ import annotations

import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import uvicorn
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core.jwt import b64url_encode

from app.core.config import Settings
from app.main import create_app
from app.testdata.generator import SCENARIOS, write_scenario

ADMIN_PASSWORD = "correct-horse-battery-9"  # pragma: allowlist secret (a test fixture, not a real credential)
HELD_OUT_SEED = 101  # tuning used seed 1; tests/evaluation use unseen seeds


@pytest.fixture(scope="session")
def scenario_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    d = tmp_path_factory.mktemp("scenarios")
    for name, fn in SCENARIOS.items():
        write_scenario(fn(HELD_OUT_SEED), str(d / f"{name}.pcap"))
    return d


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class Headers(dict):
    """Case-insensitive header mapping (HTTP header names are case-insensitive)."""

    def __init__(self, items: Any = ()):
        super().__init__((k.lower(), v) for k, v in dict(items).items())

    def __getitem__(self, k: str) -> str:
        return super().__getitem__(k.lower())

    def get(self, k: str, default: Any = None) -> Any:
        return super().get(k.lower(), default)

    def __contains__(self, k: object) -> bool:
        return isinstance(k, str) and super().__contains__(k.lower())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Report the redirect instead of following it: a test that asserts on Location must not chase it off-host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


_no_redirect = urllib.request.build_opener(_NoRedirect()).open


class Client:
    def __init__(self, base: str):
        self.base = base
        self.headers: dict[str, str] = {}  # default headers (e.g. Authorization after login())

    def login(self, username: str, password: str) -> dict[str, Any]:
        st, body, _ = self.request("POST", "/api/v1/auth/login", {"username": username, "password": password})
        assert st == 200, body
        self.headers["Authorization"] = f"Bearer {body['token']}"
        return body  # type: ignore[no-any-return]

    def request(self, method: str, path: str, body: Any = None, raw: bytes | None = None, headers: dict[str, str] | None = None,
                follow: bool = True) -> tuple[int, Any, dict[str, str]]:
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        h = {**self.headers, **(headers or {})}
        if body is not None:
            h.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        opener = urllib.request.urlopen if follow else _no_redirect
        try:
            with opener(req, timeout=60) as r:
                payload, status, hdrs = r.read(), r.status, Headers(r.headers)
        except urllib.error.HTTPError as e:
            payload, status, hdrs = e.read(), e.code, Headers(e.headers)
        try:
            return status, json.loads(payload), hdrs
        except ValueError:
            return status, payload, hdrs

    def get(self, path: str) -> Any:
        return self.request("GET", path)

    def upload(self, path: str, content: bytes, filename: str = "x.pcap", fields: dict[str, str] | None = None,
               headers: dict[str, str] | None = None) -> tuple[int, Any, dict[str, str]]:
        b = uuid.uuid4().hex
        parts = []
        for k, v in (fields or {}).items():
            parts.append(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
        parts.append(f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode() + content + b"\r\n")
        parts.append(f"--{b}--\r\n".encode())
        return self.request("POST", path, raw=b"".join(parts),
                            headers={"Content-Type": f"multipart/form-data; boundary={b}", **(headers or {})})

    def wait_job(self, job_id: int, timeout: float = 60) -> dict[str, Any]:
        end = time.time() + timeout
        while time.time() < end:
            _, j, _ = self.get(f"/api/v1/analysis/{job_id}")
            if j["status"] in ("completed", "failed", "cancelled"):
                return j
            time.sleep(0.05)
        raise TimeoutError("job did not finish")

    def analyze_file(self, path: Path, project_id: int | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
        st, cap, _ = self.upload("/api/v1/captures/upload", path.read_bytes(), path.name, {"project_id": str(project_id)} if project_id else None)
        assert st == 201, cap
        job = self.wait_job(cap["job_id"])
        assert job["status"] == "completed", job
        return cap, job


@pytest.fixture()
def server(tmp_path: Path, request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch):
    """Fresh app + DB per test, served by a real uvicorn instance.
    `@pytest.mark.upload_limit(n)` overrides the upload cap. Authentication is OFF unless the test is marked `@pytest.mark.auth`
    (then the bootstrap admin password is ADMIN_PASSWORD and the client starts signed out)."""
    m = request.node.get_closest_marker("upload_limit")
    limit = int(m.args[0]) if m else 16 * 1024 * 1024
    auth = request.node.get_closest_marker("auth") is not None
    if auth:
        monkeypatch.setenv("NETSHIELD_ADMIN_PASSWORD", ADMIN_PASSWORD)
    settings = Settings(data_dir=tmp_path / "data", port=free_port(), max_upload_bytes=limit, workers=2, auth_enabled=auth)
    app = create_app(settings)
    cfg = uvicorn.Config(app, host="127.0.0.1", port=settings.port, log_level="warning", proxy_headers=False)
    srv = uvicorn.Server(cfg)
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    else:
        raise RuntimeError("server did not start")
    c = Client(f"http://127.0.0.1:{settings.port}")
    c.settings, c.app = settings, app  # type: ignore[attr-defined]
    yield c
    srv.should_exit = True
    t.join(timeout=15)


# ---------------------------------------------------------------- test evidence (opt-in)
# With NETSHIELD_EVIDENCE_DIR set, every test's outcome is recorded and every `pg.shot(...)` in a browser test saves a
# screenshot plus a caption. scripts/make_test_report.py turns that into docs/TEST_REPORT.md. Nothing here changes what a test
# asserts: screenshots are taken after the assertions that precede them, and a failing test is recorded as failed.
EVIDENCE_DIR = Path(os.environ["NETSHIELD_EVIDENCE_DIR"]) if os.environ.get("NETSHIELD_EVIDENCE_DIR") else None
STEPS: dict[str, list[dict[str, str]]] = {}
RESULTS: dict[str, dict[str, Any]] = {}


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]):  # type: ignore[no-untyped-def]
    rep = (yield).get_result()
    if rep.when == "call" or (rep.when == "setup" and rep.outcome != "passed"):
        RESULTS[item.nodeid] = {
            "outcome": rep.outcome, "duration": round(rep.duration, 3),
            "doc": (getattr(item, "function", None).__doc__ or "").strip() if hasattr(item, "function") else "",
            "error": str(rep.longrepr)[-1800:] if rep.outcome == "failed" else "",
            "markers": sorted(m.name for m in item.iter_markers() if m.name in ("auth", "live")),
        }


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if EVIDENCE_DIR is None or not RESULTS:
        return
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    out = {"generated_at": time.time(), "tests": {k: {**v, "steps": STEPS.get(k, [])} for k, v in sorted(RESULTS.items())}}
    (EVIDENCE_DIR / "results.json").write_text(json.dumps(out, indent=1))


@pytest.fixture(scope="module")
def browser():  # type: ignore[no-untyped-def]
    sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed")
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as e:  # pragma: no cover - environment dependent
            pytest.skip(f"chromium cannot launch here: {e}")
        yield b
        b.close()


@pytest.fixture()
def pg(request, browser, server):  # type: ignore[no-untyped-def]
    ctx = browser.new_context(viewport={"width": 1360, "height": 860})
    page = ctx.new_page()
    page.problems = []  # JS exceptions, console errors (incl. CSP violations), failed same-origin requests
    page.on("pageerror", lambda e: page.problems.append(f"pageerror: {e}"))
    page.on("console", lambda m: m.type == "error" and page.problems.append(f"console: {m.text}"))
    page.on("response", lambda r: r.status >= 500 and page.problems.append(f"http {r.status}: {r.url}"))
    page.base = server.base
    page.srv = server
    nodeid = request.node.nodeid
    steps = STEPS.setdefault(nodeid, [])

    def shot(label: str, note: str = "", full: bool = False, target: Any = None) -> None:
        """Save a screenshot of the current UI state with a caption (only when evidence recording is on)."""
        if EVIDENCE_DIR is None:
            return
        d = EVIDENCE_DIR / "shots" / re.sub(r"[^A-Za-z0-9_]+", "_", request.node.name)
        d.mkdir(parents=True, exist_ok=True)
        name = f"{len(steps) + 1:02d}-{re.sub(r'[^a-z0-9]+', '-', label.lower()).strip('-')}.png"
        if target is not None and hasattr(target, "bounding_box") and not hasattr(target, "goto"):
            target.screenshot(path=str(d / name))  # a Locator element screenshot has no full_page option
        else:
            (target or page).screenshot(path=str(d / name), full_page=full)
        steps.append({"label": label, "note": note, "file": str((d / name).relative_to(EVIDENCE_DIR))})

    page.shot = shot
    yield page
    ctx.close()


# ---------------------------------------------------------------- fake OpenID Connect provider
@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture()
def idp(signing_key):
    """A real HTTP provider: JWKS, token endpoint, and a record of what the app sent."""
    state = {"id_token": "", "last_form": {}, "jwks": None}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep the test output clean
            pass

        def do_GET(self):
            if self.path.startswith("/jwks.json"):
                body = json.dumps(state["jwks"]).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("content-length") or 0)
            raw = self.rfile.read(length).decode()
            state["last_form"] = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
            state["last_auth"] = self.headers.get("authorization", "")
            body = json.dumps({"id_token": state["id_token"], "token_type": "Bearer", "expires_in": 300}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    port = free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    pub = signing_key.public_key().public_numbers()

    def int_b64(i: int, length: int | None = None) -> str:
        return b64url_encode(i.to_bytes(length or (i.bit_length() + 7) // 8, "big"))

    state["jwks"] = {"keys": [{"kty": "RSA", "kid": "test-kid", "use": "sig", "alg": "RS256",
                               "n": int_b64(pub.n), "e": int_b64(pub.e)}]}
    state["issuer"] = f"http://127.0.0.1:{port}"
    state["base"] = f"http://127.0.0.1:{port}"
    state["port"] = port
    yield state
    srv.shutdown()


