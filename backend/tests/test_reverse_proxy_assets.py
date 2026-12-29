"""Reverse-proxy examples: TLS termination that is checked against the application, not just written down.

No nginx, Caddy or Traefik binary exists in this environment, so nothing here is loaded by the real server - the roadmap
marker says so and names the command that finishes it on a machine that has one. What can be checked is the part that
matters for safety: every example terminates TLS 1.2 or newer, sends the security headers, allows at least the
application's upload limit, redirects plain HTTP, and passes the client address in a way the application can trust -
appending to X-Forwarded-For rather than trusting what the client sent, because the application reads the last entry.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PROXY = ROOT / "deploy" / "reverse-proxy"
FRONTEND_CONF = ROOT / "frontend" / "nginx.conf"

NGINX = PROXY / "nginx.conf"
CADDY = PROXY / "Caddyfile"
TRAEFIK_STATIC = PROXY / "traefik.yml"
TRAEFIK_DYNAMIC = PROXY / "traefik-dynamic.yml"

HEADERS = {
    "Strict-Transport-Security": ("strict-transport-security", "stsSeconds"),
    "X-Content-Type-Options": ("x-content-type-options", "contentTypeNosniff"),
    "X-Frame-Options": ("x-frame-options", "frameDeny"),
    "Referrer-Policy": ("referrer-policy", "referrerPolicy"),
}


def frontend_port() -> int:
    """The port the bundled frontend actually listens on: the examples must forward to it, not to a remembered number."""
    conf = FRONTEND_CONF.read_text()
    ports = re.findall(r"^\s*listen\s+(\d+)", conf, re.MULTILINE)
    assert ports, "frontend/nginx.conf declares no listen port"
    return int(ports[0])


def upload_limit_bytes() -> int:
    from app.core.config import Settings

    return Settings().max_upload_bytes


def parse_size(text: str) -> int:
    """'110m' / '110MB' / '115343360' -> bytes."""
    m = re.fullmatch(r"\s*(\d+)\s*(k|m|g|kb|mb|gb)?\s*", text.strip(), re.IGNORECASE)
    assert m, f"cannot read a size from {text!r}"
    n = int(m.group(1))
    unit = (m.group(2) or "").lower()[:1]
    return n * {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[unit]


# -- nginx ---------------------------------------------------------------------------------------------------------


def test_the_nginx_example_terminates_modern_tls_only():
    conf = NGINX.read_text()
    protocols = re.search(r"ssl_protocols\s+([^;]+);", conf)
    assert protocols, "nginx.conf sets no ssl_protocols, so the host default applies"
    enabled = protocols.group(1).split()
    assert "TLSv1.2" in enabled and "TLSv1.3" in enabled
    assert not {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"} & set(enabled), f"nginx.conf enables {enabled}"


def test_the_nginx_example_sends_the_security_headers_and_hsts():
    conf = NGINX.read_text().lower()
    for header in HEADERS:
        assert header.lower() in conf, f"nginx.conf does not send {header}"
    assert "max-age=31536000" in conf


def test_the_nginx_example_forwards_the_client_address_in_a_way_the_app_can_trust():
    conf = NGINX.read_text()
    assert "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;" in conf, (
        "nginx.conf must append to X-Forwarded-For; the application trusts the last entry"
    )
    directives = "\n".join(line for line in conf.splitlines() if not line.strip().startswith("#"))
    assert "$http_x_forwarded_for" not in directives.replace("$proxy_add_x_forwarded_for", ""), (
        "nginx.conf passes the client's own X-Forwarded-For through, which lets a client pick its address"
    )
    assert "proxy_set_header X-Forwarded-Proto $scheme;" in conf


def test_the_nginx_example_redirects_plain_http_and_forwards_to_the_real_frontend_port():
    conf = NGINX.read_text()
    assert re.search(r"return\s+301\s+https://", conf), "no HTTP to HTTPS redirect"
    upstream = re.findall(r"proxy_pass\s+http://127\.0\.0\.1:(\d+);", conf)
    assert upstream, "nginx.conf forwards nowhere"
    assert int(upstream[0]) == frontend_port(), f"nginx.conf forwards to {upstream[0]}, the frontend listens on {frontend_port()}"


def test_the_nginx_example_allows_at_least_the_application_upload_limit():
    conf = NGINX.read_text()
    size = re.search(r"client_max_body_size\s+([0-9]+[kKmMgG]?);", conf)
    assert size, "nginx.conf sets no client_max_body_size, so its 1 MB default rejects every capture"
    assert parse_size(size.group(1)) >= upload_limit_bytes(), (
        f"nginx.conf allows {size.group(1)}, the application accepts up to {upload_limit_bytes()} bytes"
    )


# -- caddy ---------------------------------------------------------------------------------------------------------


def test_the_caddy_example_carries_tls_the_headers_and_the_upload_limit():
    conf = CADDY.read_text()
    assert "tls " in conf, "the Caddyfile configures no certificate"
    for header in HEADERS:
        assert header.lower() in conf.lower(), f"the Caddyfile does not send {header}"
    size = re.search(r"max_size\s+([0-9]+[kKmMgG]?[bB]?)", conf)
    assert size, "the Caddyfile sets no request body limit"
    assert parse_size(size.group(1)) >= upload_limit_bytes()
    upstream = re.findall(r"reverse_proxy\s+127\.0\.0\.1:(\d+)", conf)
    assert upstream and int(upstream[0]) == frontend_port()


def test_the_caddy_example_does_not_set_the_forwarded_headers_by_hand():
    """Caddy appends X-Forwarded-For itself and only trusts an incoming one from trusted_proxies. Setting it by hand is
    how a client-supplied address gets promoted, so the example must leave it alone and say why."""
    conf = CADDY.read_text()
    code = "\n".join(line for line in conf.splitlines() if not line.strip().startswith("#"))
    assert "header_up X-Forwarded-For" not in code, "the Caddyfile sets X-Forwarded-For by hand, overwriting Caddy's append"
    assert "header_up X-Forwarded-Proto" not in code, "the Caddyfile sets X-Forwarded-Proto by hand; Caddy sets it"
    assert "X-Forwarded-For" in conf, "the Caddyfile should say why it relies on Caddy's own behaviour"


# -- traefik -------------------------------------------------------------------------------------------------------


def test_the_traefik_examples_parse_and_redirect_plain_http():
    static = yaml.safe_load(TRAEFIK_STATIC.read_text())
    assert static["entryPoints"]["web"]["address"] == ":80"
    redirect = static["entryPoints"]["web"]["http"]["redirections"]["entryPoint"]
    assert redirect["to"] == "websecure" and redirect["scheme"] == "https"
    assert static["providers"]["file"]["filename"].endswith("traefik-dynamic.yml")
    assert static.get("api", {}).get("dashboard") is False, "the dashboard must stay off: it is an admin surface"
    yaml.safe_load(TRAEFIK_DYNAMIC.read_text())  # must parse


def test_the_traefik_example_requires_tls_12_and_sends_the_headers():
    dyn = yaml.safe_load(TRAEFIK_DYNAMIC.read_text())
    options = dyn["tls"]["options"]["netshield"]
    assert options["minVersion"] == "VersionTLS12"
    headers = dyn["http"]["middlewares"]["netshield-headers"]["headers"]
    assert headers["stsSeconds"] >= 31536000
    for name, key in (("X-Content-Type-Options", "contentTypeNosniff"), ("X-Frame-Options", "frameDeny"), ("Referrer-Policy", "referrerPolicy")):
        assert headers.get(key), f"the Traefik headers middleware does not set {name}"
    assert headers["customRequestHeaders"]["X-Forwarded-Proto"] == "https"


def test_the_traefik_example_forwards_to_the_real_frontend_port_with_a_large_enough_body():
    dyn = yaml.safe_load(TRAEFIK_DYNAMIC.read_text())
    url = dyn["http"]["services"]["netshield"]["loadBalancer"]["servers"][0]["url"]
    assert int(url.rsplit(":", 1)[1]) == frontend_port(), f"Traefik forwards to {url}, the frontend listens on {frontend_port()}"
    limit = dyn["http"]["middlewares"]["netshield-body"]["buffering"]["maxRequestBodyBytes"]
    assert limit >= upload_limit_bytes()
    router = dyn["http"]["routers"]["netshield"]
    assert "netshield-headers" in router["middlewares"] and router["tls"]["options"] == "netshield"


# -- the examples as a set -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", [NGINX, CADDY, TRAEFIK_STATIC, TRAEFIK_DYNAMIC], ids=lambda p: p.name)
def test_every_example_says_it_was_not_run_here_and_names_its_validation_command(path):
    text = path.read_text()
    assert "NOT RUN" in text, f"{path.name} does not say it was never loaded by a real server"
    assert re.search(r"(nginx -t|caddy validate|traefik version|docker run)", text), (
        f"{path.name} does not name the command that validates it on a machine that has the binary"
    )


def test_the_readme_names_all_three_validation_commands():
    readme = (ROOT / "deploy" / "README.md").read_text()
    for command in ("nginx -t -c", "caddy validate --config", "traefik"):
        assert command in readme, f"deploy/README.md never mentions {command!r}"
    assert "deploy/reverse-proxy" in readme
