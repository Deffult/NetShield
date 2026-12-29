"""Container assets: what the Dockerfiles and the compose file promise, checked against the code they deploy.

No image is built here and no container is run - this environment has no Docker daemon, and pretending otherwise is
what the roadmap marker says it does not do. What a machine without a daemon can still prove is that the files are
consistent with the application: the health check probes a route the API serves, the port matches the app's default,
the data volume matches NETSHIELD_DATA_DIR, the containers cannot write their own root or keep capabilities, no secret
value is baked into a layer, and compose only sets variables the application actually reads.

The point is drift: a Dockerfile and a config module change for different reasons, and a container that starts with a
dead health check or a published admin port looks fine until it matters.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
BACKEND_DOCKERFILE = ROOT / "backend" / "Dockerfile"
FRONTEND_DOCKERFILE = ROOT / "frontend" / "Dockerfile"
COMPOSE = ROOT / "docker-compose.yml"
CONFIG = ROOT / "backend" / "app" / "core" / "config.py"

SECRET_KEY = re.compile(r"(PASSWORD|SECRET|TOKEN|PRIVATE_KEY|API_KEY|_KEY)$")
ENV_LINE = re.compile(r"^\s*(ENV|ARG)\s+(.+)$")
HEALTH_PATH = re.compile(r"/api/v1/[A-Za-z0-9/_{}.-]+")


def dockerfile(path: Path) -> dict[str, list[str]]:
    """Directives by keyword, with continuations joined. Not a Dockerfile parser: enough for the invariants here."""
    out: dict[str, list[str]] = {}
    current = ""
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        current = f"{current} {line}".strip() if current else line
        if current.endswith("\\"):
            continue
        keyword, _, rest = current.partition(" ")
        out.setdefault(keyword.upper(), []).append(rest.strip())
        current = ""
    return out


def env_pairs(spec: str) -> list[tuple[str, str]]:
    """ENV/ARG can carry one KEY=value or several space-separated pairs."""
    pairs = []
    for part in spec.split():
        if "=" in part:
            k, v = part.split("=", 1)
            pairs.append((k.strip(), v.strip().strip('"')))
        elif part.isupper():
            pairs.append((part, ""))
    return pairs


def compose() -> dict:
    return yaml.safe_load(COMPOSE.read_text())


# -- the images ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("path", [BACKEND_DOCKERFILE, FRONTEND_DOCKERFILE], ids=["backend", "frontend"])
def test_every_image_runs_as_a_non_root_user(path):
    df = dockerfile(path)
    users = df.get("USER", [])
    assert users, f"{path.name} never drops privileges: no USER directive"
    last = users[-1].split(":")[0].strip()
    assert last not in ("", "root", "0", "0:0"), f"{path.name} ends up running as root ({last!r})"
    # a numeric uid is better than a name: it cannot be shadowed by a passwd entry added later
    assert last.isdigit() or last == "nginx", f"{path.name} should name a numeric uid, got {last!r}"


@pytest.mark.parametrize("path", [BACKEND_DOCKERFILE, FRONTEND_DOCKERFILE], ids=["backend", "frontend"])
def test_no_secret_value_is_baked_into_a_layer(path):
    """An ENV or ARG that names a secret must not carry a value: anything baked into a layer stays in the image."""
    df = dockerfile(path)
    offenders = []
    for keyword in ("ENV", "ARG"):
        for spec in df.get(keyword, []):
            for key, value in env_pairs(spec):
                if SECRET_KEY.search(key) and value:
                    offenders.append(f"{keyword} {key}={value}")
    assert not offenders, f"{path.name} bakes a secret into the image: {offenders}"


@pytest.mark.parametrize("path", [BACKEND_DOCKERFILE, FRONTEND_DOCKERFILE], ids=["backend", "frontend"])
def test_the_base_image_is_pinned_to_a_version_not_latest(path):
    df = dockerfile(path)
    assert df.get("FROM"), f"{path.name} has no FROM"
    for image in df["FROM"]:
        ref = image.split()[0]
        assert "@sha256:" in ref or (":" in ref.split("/")[-1] and not ref.endswith(":latest")), (
            f"{path.name} uses an unpinned base image {ref!r}; pin a version tag or a digest"
        )


@pytest.mark.parametrize("path", [BACKEND_DOCKERFILE, FRONTEND_DOCKERFILE], ids=["backend", "frontend"])
def test_every_image_declares_a_health_check_on_a_route_the_api_serves(path):
    df = dockerfile(path)
    checks = df.get("HEALTHCHECK", [])
    assert checks, f"{path.name} has no HEALTHCHECK, so nothing notices a wedged container"
    text = " ".join(checks)
    paths = HEALTH_PATH.findall(text)
    assert paths, f"{path.name} health check probes no /api/v1 route: {text}"

    import app.main  # noqa: F401 - importing the app registers every route
    from app.api.v1.common import REGISTRY

    served = {"/api/v1" + rd.path for rd in REGISTRY}
    for probed in paths:
        assert probed in served, f"{path.name} health check probes {probed}, which the API does not serve"


def test_the_exposed_port_matches_the_application_default():
    df = dockerfile(BACKEND_DOCKERFILE)
    exposed = [line.split("/")[0] for line in df.get("EXPOSE", [])]
    assert exposed, "the backend image exposes no port, so compose has to guess"
    from app.core.config import Settings

    assert str(Settings().port) in exposed, f"EXPOSE {exposed} does not include the app's port {Settings().port}"
    env = {k: v for spec in df.get("ENV", []) for k, v in env_pairs(spec)}
    if "NETSHIELD_PORT" in env:
        assert env["NETSHIELD_PORT"] in exposed


# -- the compose file ----------------------------------------------------------------------------------------------


def test_the_backend_is_not_published_and_the_frontend_binds_loopback_only():
    svc = compose()["services"]
    assert "ports" not in svc["backend"], "publishing the backend bypasses the frontend proxy and its headers"
    published = svc["frontend"].get("ports") or []
    assert published, "the frontend publishes nothing, so nothing is reachable"
    for entry in published:
        assert str(entry).startswith("127.0.0.1:"), f"frontend publishes {entry!r}; bind loopback and put TLS in front"


def test_every_service_drops_capabilities_and_cannot_write_its_root():
    for name, svc in compose()["services"].items():
        assert "ALL" in (svc.get("cap_drop") or []), f"service {name} keeps capabilities"
        assert any("no-new-privileges" in str(o) for o in (svc.get("security_opt") or [])), f"service {name} allows privilege escalation"
        assert svc.get("read_only") is True, f"service {name} can write its own root filesystem"
        assert svc.get("restart"), f"service {name} has no restart policy"


def test_the_data_volume_is_the_configured_data_directory():
    df = dockerfile(BACKEND_DOCKERFILE)
    image_env = {k: v for spec in df.get("ENV", []) for k, v in env_pairs(spec)}
    data_dir = image_env.get("NETSHIELD_DATA_DIR")
    assert data_dir, "the backend image does not set NETSHIELD_DATA_DIR, so the volume path is a guess"
    backend = compose()["services"]["backend"]
    targets = [v.split(":")[1] for v in backend.get("volumes") or [] if ":" in str(v)]
    assert data_dir in targets, f"compose mounts {targets} but the app writes to {data_dir}"
    overrides = [k for k in (backend.get("environment") or {}) if k == "NETSHIELD_DATA_DIR"]
    assert not overrides, "compose overrides NETSHIELD_DATA_DIR, so the volume and the app disagree"


def test_compose_only_sets_variables_the_application_reads():
    """A variable nobody reads is configuration that looks like it does something."""
    source = CONFIG.read_text()
    known = set(re.findall(r"NETSHIELD_[A-Z0-9_]+", source))
    # secrets the app reads outside config.py (core/secrets.py, the bootstrap admin path)
    known |= {"NETSHIELD_SECRET_KEY", "NETSHIELD_ADMIN_PASSWORD"}
    for name, svc in compose()["services"].items():
        for key in (svc.get("environment") or {}):
            if str(key).startswith("NETSHIELD_"):
                assert str(key) in known, f"service {name} sets {key}, which the application never reads"


def test_compose_secrets_are_operator_supplied_not_literals():
    for name, svc in compose()["services"].items():
        for key, value in (svc.get("environment") or {}).items():
            if SECRET_KEY.search(str(key)):
                text = str(value)
                assert text.startswith("${") and (":?" in text or ":-" in text), (
                    f"service {name} sets {key} to a literal; it must come from the environment"
                )
                if ":?" in text:
                    continue
                assert text.strip() != "${" + str(key) + ":-}", f"service {name} gives {key} an empty default"


def test_the_proxy_trust_flag_is_on_only_because_the_bundled_proxy_is_the_only_way_in():
    svc = compose()["services"]
    backend_env = svc["backend"].get("environment") or {}
    if str(backend_env.get("NETSHIELD_TRUST_PROXY")) == "on":
        assert "ports" not in svc["backend"], (
            "the backend trusts X-Forwarded-For but is also published, so a client can set its own address"
        )
        assert svc["frontend"].get("depends_on"), "the frontend must be the documented way in"
