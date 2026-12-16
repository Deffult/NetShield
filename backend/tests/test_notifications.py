"""Notifications: config validation, signed webhook, syslog (UDP/TCP) and SMTP delivery against real local listeners, dedupe, thresholds, secrets, roles."""
from __future__ import annotations

import hashlib
import hmac
import json
import socket
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from app.services.notify import ConfigError, validate_config
from conftest import ADMIN_PASSWORD
from e2e_support import wait_until

A = "/api/v1"


# ------------------------------------------------------------ local listeners
class Hook(BaseHTTPRequestHandler):
    received: list[dict[str, Any]] = []
    status = 200

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        Hook.received.append({"body": self.rfile.read(n), "headers": {k.lower(): v for k, v in self.headers.items()}, "path": self.path})
        self.send_response(Hook.status)
        if Hook.status in (301, 302):
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
        self.end_headers()

    def log_message(self, *a):  # noqa: D102
        pass


@pytest.fixture()
def hook():
    Hook.received, Hook.status = [], 200
    srv = HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/hook", Hook
    srv.shutdown()


@pytest.fixture()
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(5)
    yield s
    s.close()


class FakeSmtp(socketserver.StreamRequestHandler):
    mails: list[str] = []

    def handle(self):
        w = lambda t: self.wfile.write((t + "\r\n").encode())  # noqa: E731
        w("220 fake")
        data = False
        buf: list[str] = []
        while True:
            line = self.rfile.readline().decode(errors="replace")
            if not line:
                return
            if data:
                if line.strip() == ".":
                    FakeSmtp.mails.append("".join(buf))
                    w("250 queued")
                    data = False
                else:
                    buf.append(line)
                continue
            cmd = line[:4].upper()
            if cmd in ("EHLO", "HELO"):
                w("250 fake")
            elif cmd in ("MAIL", "RCPT"):
                w("250 ok")
            elif cmd == "DATA":
                w("354 go")
                data, buf = True, []
            elif cmd == "QUIT":
                w("221 bye")
                return
            else:
                w("250 ok")


@pytest.fixture()
def smtp():
    FakeSmtp.mails = []
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), FakeSmtp)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], FakeSmtp
    srv.shutdown()


# ------------------------------------------------------------ validation
@pytest.mark.parametrize("kind,cfg,msg", [
    ("webhook", {"url": "ftp://x/y"}, "http"),
    ("webhook", {"url": "http://user:pw@127.0.0.1/x"}, "credentials"),
    ("webhook", {"url": "http://169.254.169.254/latest/meta-data"}, "not allowed"),
    ("webhook", {"url": "http://0.0.0.0/x"}, "not allowed"),
    ("webhook", {"url": "http://[fe80::1]/x"}, "not allowed"),
    ("syslog", {"host": "127.0.0.1", "port": 0}, "port"),
    ("syslog", {"host": "127.0.0.1", "port": 514, "protocol": "icmp"}, "protocol"),
    ("syslog", {"host": "bad host!", "port": 514}, "host"),
    ("email", {"host": "127.0.0.1", "port": 25, "from": "a@x.test", "to": []}, "to"),
    ("email", {"host": "127.0.0.1", "port": 25, "from": "a@x.test", "to": ["b@x.test\r\nBcc: evil@x.test"]}, "to"),
    ("email", {"host": "127.0.0.1", "port": True, "from": "a@x.test", "to": ["b@x.test"]}, "port"),
    ("pager", {}, "kind"),
])
def test_config_validation_rejects_bad_input(kind, cfg, msg):
    with pytest.raises(ConfigError, match=msg):
        validate_config(kind, cfg, resolve=False)


def test_valid_configs_are_normalised_and_unknown_keys_dropped():
    assert validate_config("webhook", {"url": "https://siem.internal:8443/in", "secret": "s", "junk": 1}, resolve=False) == {"url": "https://siem.internal:8443/in", "secret": "s"}
    assert validate_config("syslog", {"host": "10.0.0.5", "port": 6514, "protocol": "TCP"}, resolve=False)["protocol"] == "tcp"


# ------------------------------------------------------------ API + delivery
def _mk(server, name: str, kind: str, config: dict, **kw):
    st, body, _ = server.request("POST", f"{A}/notification-channels", {"name": name, "kind": kind, "config": config, **kw})
    assert st == 201, body
    return body


def test_webhook_end_to_end_signed_deduplicated_threshold_and_secret_masked(server, scenario_dir: Path, hook):
    url, H = hook
    ch = _mk(server, "siem-hook", "webhook", {"url": url, "secret": "topsecret"}, min_risk=60)
    assert ch["config"]["secret"] == "********" and "topsecret" not in json.dumps(server.get(f"{A}/notification-channels")[1])
    st, t, _ = server.request("POST", f"{A}/notification-channels/{ch['id']}/test")
    assert st == 200 and t["ok"] is True and len(H.received) == 1
    r = H.received[0]
    body = json.loads(r["body"])
    assert body["event"] == "netshield.test"
    sig = hmac.new(b"topsecret", r["headers"]["x-netshield-timestamp"].encode() + b"." + r["body"], hashlib.sha256).hexdigest()
    assert r["headers"]["x-netshield-signature"] == "sha256=" + sig

    server.analyze_file(scenario_dir / "10_mixed.pcap")
    incs = server.get(f"{A}/incidents?page_size=50")[1]["items"]
    expected = {i["id"] for i in incs if i["risk_score"] >= 60 and i["status"] == "new"}
    assert expected and len(expected) < len(incs) + 1
    wait_until(lambda: len([x for x in H.received if json.loads(x["body"])["event"] == "netshield.incident"]) >= len(expected), what="webhook deliveries")
    got = [json.loads(x["body"])["incident"] for x in H.received if json.loads(x["body"])["event"] == "netshield.incident"]
    assert {g["id"] for g in got} == expected and all(g["risk_score"] >= 60 for g in got)
    assert all("mitre" in g for g in got) and any(g["mitre"] for g in got)
    # a second analysis of the same capture does not send the same incidents again
    cap = server.get(f"{A}/captures?page_size=5")[1]["items"][0]
    job = server.request("POST", f"{A}/analysis/{cap['id']}/start")[1]
    server.wait_job(job["id"] if "id" in job else job["job_id"])
    time.sleep(1.0)
    assert len([x for x in H.received if json.loads(x["body"])["event"] == "netshield.incident"]) == len(expected)
    log = server.get(f"{A}/notification-log?channel_id={ch['id']}")[1]["items"]
    assert sum(1 for x in log if x["kind"] == "incident" and x["ok"]) == len(expected)


def test_failed_delivery_is_logged_with_reason_and_redirects_are_not_followed(server, hook):
    url, H = hook
    ch = _mk(server, "bad", "webhook", {"url": url})
    H.status = 500
    out = server.request("POST", f"{A}/notification-channels/{ch['id']}/test")[1]
    assert out["ok"] is False and "500" in out["detail"]
    H.status = 302
    n = len(H.received)
    out = server.request("POST", f"{A}/notification-channels/{ch['id']}/test")[1]
    assert out["ok"] is False and "302" in out["detail"] and len(H.received) == n + 2  # two attempts, never followed to the Location
    log = server.get(f"{A}/notification-log")[1]["items"]
    assert [x["ok"] for x in log[:2]] == [0, 0] and all(x["kind"] == "test" for x in log[:2])
    assert server.get(f"{A}/notification-channels")[1]["items"][0]["last_delivery"]["ok"] == 0


def test_syslog_udp_and_tcp_send_cef(server, udp):
    port = udp.getsockname()[1]
    ch = _mk(server, "sl", "syslog", {"host": "127.0.0.1", "port": port, "protocol": "udp"})
    assert server.request("POST", f"{A}/notification-channels/{ch['id']}/test")[1]["ok"] is True
    msg = udp.recvfrom(9000)[0].decode()
    assert msg.startswith("<134>1 ") and " netshield - - - CEF:0|" in msg and "NetShield test notification" in msg and "\n" not in msg
    tcp = socket.socket()
    tcp.bind(("127.0.0.1", 0))
    tcp.listen(1)
    tcp.settimeout(5)
    ch2 = _mk(server, "sl-tcp", "syslog", {"host": "127.0.0.1", "port": tcp.getsockname()[1], "protocol": "tcp"})
    threading.Thread(target=lambda: server.request("POST", f"{A}/notification-channels/{ch2['id']}/test"), daemon=True).start()
    conn, _ = tcp.accept()
    conn.settimeout(5)
    raw = conn.recv(9000).decode()
    length, _, rest = raw.partition(" ")
    assert int(length) == len(rest.encode()) and "CEF:0|" in rest  # RFC 6587 octet counting
    conn.close()
    tcp.close()


def test_email_delivery_and_header_injection_is_impossible(server, smtp):
    port, S = smtp
    ch = _mk(server, "mail", "email", {"host": "127.0.0.1", "port": port, "from": "netshield@corp.test", "to": ["soc@corp.test", "lead@corp.test"]})
    assert server.request("POST", f"{A}/notification-channels/{ch['id']}/test")[1]["ok"] is True
    assert len(S.mails) == 1
    m = S.mails[0]
    assert "Subject: [NetShield] info: NetShield test notification" in m and "To: soc@corp.test, lead@corp.test" in m and "does not block anything" in m
    bad = server.request("POST", f"{A}/notification-channels", {"name": "inj", "kind": "email", "config": {"host": "127.0.0.1", "port": port, "from": "a@corp.test", "to": ["x@corp.test\nBcc: evil@corp.test"]}})
    assert bad[0] == 422


def test_crud_patch_keeps_secret_and_audit(server, hook):
    url, _ = hook
    ch = _mk(server, "keep", "webhook", {"url": url, "secret": "s3"})
    st, p, _ = server.request("PATCH", f"{A}/notification-channels/{ch['id']}", {"config": {"url": url, "secret": "********"}, "min_risk": 90, "enabled": False})
    assert st == 200 and p["min_risk"] == 90 and p["enabled"] is False
    row = server.get(f"{A}/notification-channels")[1]["items"][0]
    assert row["config"]["secret"] == "********"
    assert server.request("POST", f"{A}/notification-channels", {"name": "keep", "kind": "webhook", "config": {"url": url}})[0] == 409
    assert server.request("PATCH", f"{A}/notification-channels/999", {"enabled": True})[0] == 404
    assert server.request("DELETE", f"{A}/notification-channels/{ch['id']}")[0] == 200
    assert server.get(f"{A}/notification-channels")[1]["items"] == []


@pytest.mark.auth
def test_only_admins_can_touch_channels_and_actions_are_audited(server, hook):
    from test_auth import make_user

    url, _ = hook
    server.login("admin", ADMIN_PASSWORD)
    ana = make_user(server, "ana", "analyst")
    for method, path, body in [("GET", "/notification-channels", None), ("POST", "/notification-channels", {"name": "x", "kind": "webhook", "config": {"url": url}}),
                               ("GET", "/notification-log", None), ("POST", "/notification-channels/1/test", None), ("DELETE", "/notification-channels/1", None)]:
        assert ana.request(method, A + path, body)[0] == 403, path
    ch = _mk(server, "aud", "webhook", {"url": url})
    server.request("POST", f"{A}/notification-channels/{ch['id']}/test")
    server.request("DELETE", f"{A}/notification-channels/{ch['id']}")
    acts = [x["action"] for x in server.get(f"{A}/audit-logs?page_size=100")[1]["items"]]
    assert {"notification_channel.create", "notification_channel.test", "notification_channel.delete"} <= set(acts)
