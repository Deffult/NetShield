"""Secrets at rest: integration tokens, feed passwords and TOTP seeds are sealed with AES-GCM in the database."""
from __future__ import annotations

import json

import pytest

from app.core.secrets import SecretBox, SecretError

A = "/api/v1"


def test_seal_and_open_round_trip_and_the_format_is_marked(tmp_path):
    class S:
        data_dir = tmp_path

    b = SecretBox(S())
    sealed = b.seal("hunter2-not-the-password")
    assert sealed.startswith("enc:v1:") and "hunter2" not in sealed
    assert b.open(sealed) == "hunter2-not-the-password"


def test_a_plain_legacy_value_is_returned_unchanged(tmp_path):
    class S:
        data_dir = tmp_path

    assert SecretBox(S()).open("plain-text-from-an-old-install") == "plain-text-from-an-old-install"


def test_the_key_is_created_once_with_owner_only_permissions(tmp_path):
    class S:
        data_dir = tmp_path

    b1, b2 = SecretBox(S()), SecretBox(S())
    assert b1.key() == b2.key()
    assert oct((tmp_path / "secret.key").stat().st_mode & 0o777) == "0o600"
    assert b1.source().startswith("file:")


def test_a_different_key_cannot_open_the_value(tmp_path):
    class S1:
        data_dir = tmp_path / "one"

    class S2:
        data_dir = tmp_path / "two"

    sealed = SecretBox(S1()).seal("feed-password")
    with pytest.raises(SecretError):
        SecretBox(S2()).open(sealed)


def test_key_from_the_environment_is_used_and_validated(tmp_path, monkeypatch):
    class S:
        data_dir = tmp_path

    monkeypatch.setenv("NETSHIELD_SECRET_KEY", "a" * 64)
    assert SecretBox(S()).source() == "environment"
    monkeypatch.setenv("NETSHIELD_SECRET_KEY", "not-a-key")
    with pytest.raises(SecretError):
        SecretBox(S()).key()


def test_a_channel_secret_is_sealed_in_the_database_and_masked_by_the_api(server):
    st, body, _ = server.request("POST", f"{A}/notification-channels",
                                 {"name": "hook", "kind": "webhook", "config": {"url": "http://127.0.0.1:9/hook", "secret": "signing-secret-value"}})
    assert st == 201, body
    assert body["config"]["secret"] == "********"
    db = server.app.state.svc.db
    raw = db.scalar("SELECT config FROM notification_channels WHERE name='hook'")
    assert "signing-secret-value" not in raw
    assert "enc:v1:" in json.loads(raw)["secret"]


def test_a_taxii_source_password_is_sealed_and_still_usable(server):
    st, body, _ = server.request("POST", f"{A}/integrations/taxii",
                                 {"name": "feed", "api_root": "http://127.0.0.1:9/api1", "collection_id": "c", "username": "u", "secret": "feed-password"})
    assert st == 201, body
    assert body["secret"] == "********" and body["has_secret"] is True
    db = server.app.state.svc.db
    stored = db.scalar("SELECT secret FROM taxii_sources WHERE name='feed'")
    assert stored.startswith("enc:v1:") and "feed-password" not in stored


def test_reseal_all_seals_legacy_rows_once(server):
    db = server.app.state.svc.db
    svc = server.app.state.svc
    db.execute("INSERT INTO notification_channels(name,kind,config,min_risk,enabled,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?)",
               ("legacy", "webhook", json.dumps({"url": "http://127.0.0.1:9/x", "secret": "old-plain-secret"}), 70, 1, "system", 0, 0))
    first = SecretBox(svc.settings).reseal_all(db, "test")
    assert first["notification_channels"] == 1
    raw = db.scalar("SELECT config FROM notification_channels WHERE name='legacy'")
    assert "old-plain-secret" not in raw
    second = SecretBox(svc.settings).reseal_all(db, "test")
    assert second["notification_channels"] == 0, "resealing is idempotent"
