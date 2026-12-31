#!/usr/bin/env bash
# NetShield install from an offline bundle: no package index, no registry, no DNS.
#
#   sudo ./scripts/install-offline.sh --bundle netshield-offline-0.1.0.tar.gz            # full install
#   ./scripts/install-offline.sh --bundle ... --venv-only --prefix /tmp/ns            # just the runtime, offline
#   ./scripts/install-offline.sh --bundle ... --dry-run                                # print every step, change nothing
#
# The order is deliberate: the bundle is verified against its manifest and every pinned requirement is checked against the
# wheelhouse BEFORE a virtualenv is created or a directory is touched. A missing artifact is named, and nothing is left
# half-installed. The install itself uses `pip --no-index --find-links`, so pip cannot reach a network even if one exists.
set -euo pipefail

BUNDLE=""
PREFIX=${PREFIX:-/opt/netshield}
DATA_DIR=${DATA_DIR:-/var/lib/netshield}
ETC_DIR=${ETC_DIR:-/etc/netshield}
SERVICE_USER=${SERVICE_USER:-netshield}
DRY_RUN=0
VENV_ONLY=0
REQ=""
STAGE=${STAGE:-/var/tmp/netshield-bundle}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --bundle) BUNDLE=${2:-}; shift 2 ;;
    --prefix) PREFIX=${2:-}; shift 2 ;;
    --requirements) REQ=${2:-}; shift 2 ;;
    --venv-only) VENV_ONLY=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 64 ;;
  esac
done
[[ -n "$BUNDLE" ]] || { echo "--bundle is required (the .tar.gz built by scripts/offline_bundle.py)" >&2; exit 64; }

say() { printf '%s\n' "$*"; }
run() {
  if [[ $DRY_RUN -eq 1 ]]; then say "  would run: $*"; else say "  running: $*"; "$@"; fi
}
HERE=$(cd "$(dirname "$0")" && pwd)

say "NetShield offline install"
say "  bundle:      $BUNDLE"
say "  prefix:      $PREFIX"
say "  staging:     $STAGE"
say "  venv only:   $VENV_ONLY"
say "  dry run:     $DRY_RUN"

say "1/5 verifying the bundle against its manifest"
if [[ $DRY_RUN -eq 1 ]]; then
  say "  would run: python3 $HERE/offline_bundle.py verify --bundle $BUNDLE --extract-to $STAGE"
else
  python3 "$HERE/offline_bundle.py" verify --bundle "$BUNDLE" --extract-to "$STAGE" >/dev/null
  say "  every file matches MANIFEST.sha256"
fi

REQ=${REQ:-$STAGE/app/backend/requirements.txt}
say "2/5 checking every pinned requirement has a wheel (before anything is created): $REQ"
if [[ $DRY_RUN -eq 1 ]]; then
  say "  would run: python3 $HERE/offline_bundle.py check-wheelhouse --wheelhouse $STAGE/wheelhouse --requirements $REQ"
else
  python3 "$HERE/offline_bundle.py" check-wheelhouse --wheelhouse "$STAGE/wheelhouse" --requirements "$REQ"
fi

say "3/5 creating the virtualenv and installing from the wheelhouse, with no index"
if [[ $DRY_RUN -eq 1 ]]; then
  say "  would run: python3 -m venv $PREFIX/.venv"
  say "  would run: $PREFIX/.venv/bin/pip install --no-index --find-links $STAGE/wheelhouse -r $REQ"
else
  run python3 -m venv "$PREFIX/.venv"
  run "$PREFIX/.venv/bin/pip" install --no-cache-dir --no-index --find-links "$STAGE/wheelhouse" -r "$REQ"
fi

if [[ $VENV_ONLY -eq 1 ]]; then
  say "4/5 skipped (--venv-only): the service user, directories, environment file and systemd unit"
  say "5/5 skipped (--venv-only)"
  say "done. The runtime is installed at $PREFIX/.venv from the bundle, with no network access."
  exit 0
fi

say "4/5 installing the application and service"
run install -d -m 0755 "$PREFIX"
run rsync -a --delete "$STAGE/app/" "$PREFIX/"
# The unit runs as $SERVICE_USER with its data in $DATA_DIR and its secrets in $ETC_DIR/netshield.env: without these
# three steps systemd refuses to start it ("failed to determine user credentials"), so a full offline install has to
# create them exactly as scripts/install.sh does.
say "  service user, data directory and environment file"
run useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER" 2>/dev/null || say "  user $SERVICE_USER already exists"
run install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"
run install -d -m 0750 "$ETC_DIR"
if [[ $DRY_RUN -eq 1 ]]; then
  say "  would write: $ETC_DIR/netshield.env (NETSHIELD_ADMIN_PASSWORD and NETSHIELD_SECRET_KEY generated, mode 0640)"
elif [[ -f "$ETC_DIR/netshield.env" ]]; then
  say "  keeping the existing $ETC_DIR/netshield.env"
else
  ( umask 0077
    {
      printf 'NETSHIELD_ADMIN_PASSWORD=%s\n' "$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')"
      printf 'NETSHIELD_SECRET_KEY=%s\n' "$(python3 -c 'import os;print(os.urandom(32).hex())')"
      printf 'NETSHIELD_DATA_DIR=%s\n' "$DATA_DIR"
      printf 'NETSHIELD_HOST=127.0.0.1\n'
      printf 'NETSHIELD_COOKIE_SECURE=off\n'
    } > "$ETC_DIR/netshield.env" )
  chown "root:$SERVICE_USER" "$ETC_DIR/netshield.env"
  chmod 0640 "$ETC_DIR/netshield.env"
fi
run install -m 0644 "$PREFIX/deploy/systemd/netshield.service" /etc/systemd/system/netshield.service
say "5/5 starting the service"
run systemctl daemon-reload
run systemctl enable netshield.service
run systemctl restart netshield.service
say "done. Sign in at http://127.0.0.1:8000 with user 'admin' and the password in $ETC_DIR/netshield.env"
say "(the account must change it at first sign-in). For HTTPS, see docs/INSTALLATION.md."
