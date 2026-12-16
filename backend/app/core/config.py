"""Runtime configuration. All values can be overridden via NETSHIELD_* env vars."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "0.1.0"


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:  # fail loudly: misconfiguration must not be silent
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc


@dataclass(frozen=True)
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("NETSHIELD_DATA_DIR", "./data")).resolve())
    host: str = field(default_factory=lambda: os.environ.get("NETSHIELD_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _env_int("NETSHIELD_PORT", 8000))
    max_upload_bytes: int = field(default_factory=lambda: _env_int("NETSHIELD_MAX_UPLOAD_MB", 100) * 1024 * 1024)
    max_packets_per_job: int = field(default_factory=lambda: _env_int("NETSHIELD_MAX_PACKETS", 2_000_000))
    max_active_flows: int = field(default_factory=lambda: _env_int("NETSHIELD_MAX_ACTIVE_FLOWS", 200_000))
    flow_idle_timeout: int = field(default_factory=lambda: _env_int("NETSHIELD_FLOW_IDLE_TIMEOUT", 120))
    flow_active_timeout: int = field(default_factory=lambda: _env_int("NETSHIELD_FLOW_ACTIVE_TIMEOUT", 1800))
    workers: int = field(default_factory=lambda: _env_int("NETSHIELD_WORKERS", 2))
    cors_origins: tuple[str, ...] = field(
        default_factory=lambda: tuple(
            o.strip() for o in os.environ.get("NETSHIELD_CORS_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000").split(",") if o.strip()
        )
    )
    live_max_seconds: int = field(default_factory=lambda: _env_int("NETSHIELD_LIVE_MAX_SECONDS", 600))
    live_max_packets: int = field(default_factory=lambda: _env_int("NETSHIELD_LIVE_MAX_PACKETS", 200_000))
    live_rolling_seconds: int = field(default_factory=lambda: _env_int("NETSHIELD_LIVE_ROLLING_SECONDS", 30))  # 0 = off; values 1-4 are raised to 5
    live_max_bytes: int = field(default_factory=lambda: _env_int("NETSHIELD_LIVE_MAX_MB", 50) * 1024 * 1024)
    auth_enabled: bool = field(default_factory=lambda: os.environ.get("NETSHIELD_AUTH", "on").lower() not in ("off", "0", "false", "no"))
    session_hours: int = field(default_factory=lambda: _env_int("NETSHIELD_SESSION_HOURS", 12))
    cookie_secure: bool = field(default_factory=lambda: os.environ.get("NETSHIELD_COOKIE_SECURE", "off").lower() in ("on", "1", "true", "yes"))
    allow_insecure_bind: bool = field(default_factory=lambda: os.environ.get("NETSHIELD_ALLOW_INSECURE_BIND", "off").lower() in ("on", "1", "true", "yes"))
    trust_proxy: bool = field(default_factory=lambda: os.environ.get("NETSHIELD_TRUST_PROXY", "off").lower() in ("on", "1", "true", "yes"))  # only behind a proxy that appends the real client address to X-Forwarded-For
    tls_cert: str = field(default_factory=lambda: os.environ.get("NETSHIELD_TLS_CERT", ""))  # PEM certificate (chain); with tls_key turns on HTTPS
    tls_key: str = field(default_factory=lambda: os.environ.get("NETSHIELD_TLS_KEY", ""))
    internal_nets: tuple[str, ...] = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")

    @property
    def tls_enabled(self) -> bool:
        return bool(self.tls_cert and self.tls_key)

    @property
    def secure_cookies(self) -> bool:
        """The session cookie gets the Secure flag when HTTPS is served here or the operator says a proxy provides it."""
        return self.cookie_secure or self.tls_enabled

    def tls_problem(self) -> str | None:
        """Why the TLS configuration cannot be used, or None. Checked at start-up so a typo never silently falls back to plain HTTP."""
        if bool(self.tls_cert) != bool(self.tls_key):
            return "NETSHIELD_TLS_CERT and NETSHIELD_TLS_KEY must be set together"
        if not self.tls_enabled:
            return None
        import ssl

        for label, p in (("certificate", self.tls_cert), ("private key", self.tls_key)):
            if not Path(p).is_file():
                return f"TLS {label} file not found: {p}"
        try:
            ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(self.tls_cert, self.tls_key)
        except (ssl.SSLError, OSError) as exc:
            return f"TLS certificate/key rejected: {exc}"
        return None

    @property
    def db_path(self) -> Path:
        return self.data_dir / "netshield.db"

    @property
    def upload_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def report_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def live_dir(self) -> Path:
        return self.data_dir / "live"

    def ensure_dirs(self) -> None:
        for d in (self.data_dir, self.upload_dir, self.report_dir, self.live_dir):
            d.mkdir(parents=True, exist_ok=True)
            try:
                d.chmod(0o700)
            except OSError:
                pass


def get_settings() -> Settings:
    return Settings()
