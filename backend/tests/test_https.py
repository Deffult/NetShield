"""Built-in HTTPS: a real TLS handshake against a real uvicorn instance with a freshly generated self-signed certificate."""
from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import uvicorn

from app.core.config import Settings
from app.main import create_app
from conftest import ADMIN_PASSWORD, free_port

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None or shutil.which("sh") is None or os.name == "nt", reason="needs the openssl CLI and a POSIX shell (the certificate script is a shell script)")
SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "make_self_signed_cert.sh"


@pytest.fixture(scope="module")
def certs(tmp_path_factory) -> Path:
    d = tmp_path_factory.mktemp("certs")
    make_cert(d)
    return d


def make_cert(d: Path, *names: str) -> None:
    r = subprocess.run(["sh", str(SCRIPT), *names], capture_output=True, text=True, env={**os.environ, "NETSHIELD_CERT_DIR": str(d)})
    assert r.returncode == 0, f"certificate script failed ({r.returncode}):\n{r.stdout}\n{r.stderr}\nopenssl: {subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout}"


def start(tmp: Path, **kw):
    s = Settings(data_dir=tmp / "data", port=free_port(), auth_enabled=True, **kw)
    cfg = uvicorn.Config(create_app(s), host="127.0.0.1", port=s.port, log_level="warning", ssl_certfile=s.tls_cert or None, ssl_keyfile=s.tls_key or None)
    srv = uvicorn.Server(cfg)
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    return s, srv, t


def login(url: str, ctx: ssl.SSLContext | None):
    req = urllib.request.Request(f"{url}/api/v1/auth/login", data=json.dumps({"username": "admin", "password": ADMIN_PASSWORD}).encode(), headers={"Content-Type": "application/json"})
    return urllib.request.urlopen(req, context=ctx, timeout=10)


@pytest.fixture(autouse=True)
def _admin_pw(monkeypatch):
    monkeypatch.setenv("NETSHIELD_ADMIN_PASSWORD", ADMIN_PASSWORD)


def test_https_serves_the_app_with_hsts_and_secure_cookie(tmp_path, certs):
    s, srv, t = start(tmp_path, tls_cert=str(certs / "netshield.crt"), tls_key=str(certs / "netshield.key"))
    try:
        assert s.tls_enabled and s.secure_cookies
        ctx = ssl.create_default_context(cafile=str(certs / "netshield.crt"))  # trust exactly this certificate
        r = login(f"https://127.0.0.1:{s.port}", ctx)
        assert r.status == 200
        assert r.headers["Strict-Transport-Security"].startswith("max-age=")
        assert "Secure" in r.headers["Set-Cookie"] and "HttpOnly" in r.headers["Set-Cookie"]
        # what was actually negotiated (the client context's own minimum_version says nothing about the server and differs per OpenSSL build)
        with socket.create_connection(("127.0.0.1", s.port), timeout=10) as raw, ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
            assert tls.version() in ("TLSv1.2", "TLSv1.3"), tls.version()
        # a client limited to TLS 1.1 must not get a session (either the client build refuses to try, or the server refuses it)
        old = ssl.create_default_context(cafile=str(certs / "netshield.crt"))
        try:
            old.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            old.maximum_version = ssl.TLSVersion.TLSv1_1
        except (ValueError, ssl.SSLError):
            pass  # this OpenSSL cannot even offer TLS 1.1: nothing to refuse
        else:
            with pytest.raises((ssl.SSLError, OSError)):
                with socket.create_connection(("127.0.0.1", s.port), timeout=10) as raw, old.wrap_socket(raw, server_hostname="127.0.0.1"):
                    pass
        # a client that does not trust the certificate must be refused, not silently accepted
        with pytest.raises(urllib.error.URLError):
            login(f"https://127.0.0.1:{s.port}", ssl.create_default_context())
        # plain HTTP to the TLS port gets no application response
        with pytest.raises(Exception):
            urllib.request.urlopen(f"http://127.0.0.1:{s.port}/api/v1/health", timeout=5).read()
    finally:
        srv.should_exit = True
        t.join(timeout=15)


def test_plain_http_default_has_no_hsts_and_no_secure_cookie(tmp_path):
    s, srv, t = start(tmp_path)
    try:
        assert not s.tls_enabled and not s.secure_cookies
        r = login(f"http://127.0.0.1:{s.port}", None)
        assert "Strict-Transport-Security" not in r.headers and "Secure" not in r.headers["Set-Cookie"]
    finally:
        srv.should_exit = True
        t.join(timeout=15)


def test_cookie_secure_flag_alone_marks_cookie_secure_for_a_tls_proxy(tmp_path):
    s, srv, t = start(tmp_path, cookie_secure=True)
    try:
        assert "Secure" in login(f"http://127.0.0.1:{s.port}", None).headers["Set-Cookie"]
    finally:
        srv.should_exit = True
        t.join(timeout=15)


def test_bad_tls_configuration_refuses_to_start(tmp_path, certs):
    crt, key = str(certs / "netshield.crt"), str(certs / "netshield.key")
    for kw, text in (({"tls_cert": crt}, "must be set together"), ({"tls_key": key}, "must be set together"),
                     ({"tls_cert": str(tmp_path / "missing.crt"), "tls_key": key}, "not found"), ({"tls_cert": key, "tls_key": crt}, "rejected")):
        with pytest.raises(RuntimeError, match=text):
            create_app(Settings(data_dir=tmp_path / "d", port=1, auth_enabled=True, **kw))
    other = tmp_path / "other"
    other.mkdir()
    make_cert(other, "other.test")
    with pytest.raises(RuntimeError, match="rejected"):  # a key that does not belong to the certificate
        create_app(Settings(data_dir=tmp_path / "d2", port=1, auth_enabled=True, tls_cert=crt, tls_key=str(other / "netshield.key")))


def test_generated_key_file_is_private(certs):
    assert (certs / "netshield.key").stat().st_mode & 0o077 == 0