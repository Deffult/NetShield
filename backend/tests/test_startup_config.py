"""Start-up configuration: every unsafe or nonsensical setting is refused at once, with a message that says what to do.

The point of collecting them is that an operator should not discover the next problem after another restart, and the
point of refusing rather than warning is that a setting which silently means something other than what was written is
how a service ends up exposed.
"""
from __future__ import annotations

import pytest

from app.core.config import Settings
from app.main import create_app

from conftest import ADMIN_PASSWORD  # noqa: F401 - the shared fixture uses it; this module builds its own settings


def _settings(**over) -> Settings:
    base = {"data_dir": "/tmp/netshield-config-test", "auth_enabled": True}
    base.update(over)
    return Settings(**base)


def test_a_sane_configuration_has_nothing_to_report():
    assert _settings().problems() == []
    assert _settings().warnings() == []


def test_every_problem_is_reported_at_once_rather_than_one_per_restart():
    problems = _settings(port=0, session_hours=0, log_format="xml", queue_max=0, worker_count=0).problems()
    assert len(problems) == 5, problems
    joined = " | ".join(problems)
    for expected in ("NETSHIELD_PORT", "NETSHIELD_SESSION_HOURS", "NETSHIELD_LOG_FORMAT", "NETSHIELD_QUEUE_MAX",
                     "NETSHIELD_WORKER_COUNT"):
        assert expected in joined, expected


def test_authentication_off_on_a_reachable_address_is_refused_and_says_what_to_do():
    problems = _settings(auth_enabled=False, host="0.0.0.0").problems()
    assert len(problems) == 1 and "NETSHIELD_AUTH=off" in problems[0]
    assert "127.0.0.1" in problems[0] and "NETSHIELD_ALLOW_INSECURE_BIND" in problems[0]
    # the operator can accept the risk explicitly, and loopback needs no permission
    assert _settings(auth_enabled=False, host="0.0.0.0", allow_insecure_bind=True).problems() == []
    assert _settings(auth_enabled=False, host="127.0.0.1").problems() == []


def test_public_metrics_on_a_reachable_address_is_refused():
    problems = _settings(metrics_public=True, host="0.0.0.0").problems()
    assert len(problems) == 1 and "METRICS_PUBLIC" in problems[0]
    assert _settings(metrics_public=True, host="127.0.0.1").problems() == []


def test_a_half_configured_tls_pair_is_refused_rather_than_falling_back_to_plain_http():
    problems = _settings(tls_cert="/nonexistent/cert.pem").problems()
    assert len(problems) == 1 and "must be set together" in problems[0]
    both = _settings(tls_cert="/nonexistent/cert.pem", tls_key="/nonexistent/key.pem").problems()
    assert len(both) == 1 and "not found" in both[0]


def test_nonsense_limits_are_refused_rather_than_meaning_something_else():
    assert "at least 1" in _settings(max_upload_bytes=0).problems()[0]
    assert "cannot be negative" in _settings(rate_limit_read=-1).problems()[0]
    assert "cannot be negative" in _settings(live_max_bytes=-5).problems()[0]
    assert "between 1 and 720" in _settings(session_hours=100_000).problems()[0]


def test_create_app_refuses_with_every_problem_listed():
    with pytest.raises(RuntimeError) as err:
        create_app(_settings(port=0, queue_max=0))
    message = str(err.value)
    assert message.startswith("refusing to start:") and message.count("  - ") == 2, message
    assert "NETSHIELD_PORT" in message and "NETSHIELD_QUEUE_MAX" in message


def test_plain_http_on_a_reachable_address_starts_but_says_so_out_loud():
    """Refusing this would break every container that terminates TLS in front, so it is a warning that names the risk."""
    warnings = _settings(host="0.0.0.0").warnings()
    assert any("plain HTTP" in w and "clear text" in w for w in warnings), warnings
    assert any("Secure" in w for w in warnings), warnings
    assert _settings(host="0.0.0.0").problems() == [], "it is allowed to start: the operator may terminate TLS in front"
