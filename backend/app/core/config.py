"""Runtime configuration. All values can be overridden via NETSHIELD_* env vars."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "1.0.0"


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
    # How many finished flows one analysis keeps in memory to reason over. Beyond this the oldest are folded into a
    # per-source aggregate (see AnalysisContext.add_flow) and the capture records what was dropped.
    max_retained_flows: int = field(default_factory=lambda: _env_int("NETSHIELD_MAX_RETAINED_FLOWS", 200_000))
    # Wall-clock budget one detection rule may take on a capture before it is flagged. A measurement on this host for
    # this capture, not a benchmark: it exists to surface a rule that is orders of magnitude out of line.
    rule_budget_ms: int = field(default_factory=lambda: _env_int("NETSHIELD_RULE_BUDGET_MS", 2000))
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
    metrics_public: bool = field(default_factory=lambda: os.environ.get("NETSHIELD_METRICS_PUBLIC", "off").lower() in ("on", "1", "true", "yes"))
    log_format: str = field(default_factory=lambda: os.environ.get("NETSHIELD_LOG_FORMAT", "json"))
    worker_enabled: bool = field(default_factory=lambda: os.environ.get("NETSHIELD_WORKER", "on").lower() not in ("off", "0", "false", "no"))
    worker_count: int = field(default_factory=lambda: _env_int("NETSHIELD_WORKER_COUNT", 1))
    queue_max: int = field(default_factory=lambda: _env_int("NETSHIELD_QUEUE_MAX", 100))
    rate_limit_read: int = field(default_factory=lambda: _env_int("NETSHIELD_RATE_LIMIT_READ", 600))    # per caller per minute; 0 disables
    rate_limit_write: int = field(default_factory=lambda: _env_int("NETSHIELD_RATE_LIMIT_WRITE", 120))  # per caller per minute; 0 disables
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


    # ---------------------------------------------------------------- start-up validation
    LOOPBACK = ("127.0.0.1", "::1", "localhost")
    LOG_FORMATS = ("json", "text")

    def problems(self) -> list[str]:
        """Every reason this configuration must not start, in one list.

        One list rather than one exception: an operator fixing a configuration should see all of it, not discover the
        next problem after another restart. Each entry says what is wrong and what to do about it.
        """
        out: list[str] = []
        if not self.auth_enabled and self.host not in self.LOOPBACK and not self.allow_insecure_bind:
            out.append(f"authentication is off (NETSHIELD_AUTH=off) but the server would listen on {self.host!r}. "
                       "Bind to 127.0.0.1, turn authentication on, or set NETSHIELD_ALLOW_INSECURE_BIND=on if you "
                       "accept the risk.")
        tls = self.tls_problem()
        if tls:
            out.append(tls)
        if self.metrics_public and self.host not in self.LOOPBACK and not self.allow_insecure_bind:
            out.append(f"NETSHIELD_METRICS_PUBLIC=on publishes the metrics endpoint without authentication on "
                       f"{self.host!r}. Leave it off, bind to 127.0.0.1, or set NETSHIELD_ALLOW_INSECURE_BIND=on.")
        if not 1 <= int(self.port) <= 65535:
            out.append(f"NETSHIELD_PORT must be between 1 and 65535, got {self.port}")
        if not 1 <= int(self.session_hours) <= 720:
            out.append(f"NETSHIELD_SESSION_HOURS must be between 1 and 720, got {self.session_hours}")
        if not self.log_format or self.log_format.lower() not in self.LOG_FORMATS:
            out.append(f"NETSHIELD_LOG_FORMAT must be one of {', '.join(self.LOG_FORMATS)}, got {self.log_format!r}")
        for name, value in (("NETSHIELD_MAX_UPLOAD_MB", self.max_upload_bytes), ("NETSHIELD_MAX_PACKETS", self.max_packets_per_job),
                            ("NETSHIELD_MAX_ACTIVE_FLOWS", self.max_active_flows), ("NETSHIELD_WORKERS", self.workers),
                            ("NETSHIELD_MAX_RETAINED_FLOWS", self.max_retained_flows),
                            ("NETSHIELD_WORKER_COUNT", self.worker_count), ("NETSHIELD_QUEUE_MAX", self.queue_max),
                            ("NETSHIELD_RATE_LIMIT_READ", self.rate_limit_read),
                            ("NETSHIELD_RATE_LIMIT_WRITE", self.rate_limit_write),
                            ("NETSHIELD_LIVE_MAX_SECONDS", self.live_max_seconds),
                            ("NETSHIELD_LIVE_MAX_PACKETS", self.live_max_packets),
                            ("NETSHIELD_LIVE_MAX_MB", self.live_max_bytes)):
            if int(value) < 0:
                out.append(f"{name} cannot be negative, got {value}")
        if int(self.max_upload_bytes) == 0:
            out.append("NETSHIELD_MAX_UPLOAD_MB must be at least 1: an upload limit of zero refuses every upload")
        if int(self.queue_max) < 1:
            out.append(f"NETSHIELD_QUEUE_MAX must be at least 1, got {self.queue_max}")
        if int(self.worker_count) < 1:
            out.append(f"NETSHIELD_WORKER_COUNT must be at least 1, got {self.worker_count}")
        if not str(self.data_dir):
            out.append("NETSHIELD_DATA_DIR must name a directory")
        return out

    def warnings(self) -> list[str]:
        """Configuration that is allowed but worth saying out loud at start-up."""
        out: list[str] = []
        if self.host not in self.LOOPBACK and not self.tls_enabled:
            out.append(f"serving plain HTTP on {self.host}: passwords and session cookies cross the network in clear "
                       "text. Set NETSHIELD_TLS_CERT and NETSHIELD_TLS_KEY, or put a TLS proxy in front.")
        if self.host not in self.LOOPBACK and not self.secure_cookies:
            out.append("the session cookie is not marked Secure and the server is reachable from the network: a "
                       "downgrade to plain HTTP would send it in the clear. Set NETSHIELD_COOKIE_SECURE=on if a proxy "
                       "terminates TLS.")
        if not self.auth_enabled:
            out.append("authentication is off: this is a single-user local mode and every request is the administrator.")
        return out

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
