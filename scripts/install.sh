#!/usr/bin/env bash
# NetShield one-command install for a native (non-Docker) host.
#
#   sudo ./scripts/install.sh --dry-run     # print every step, change nothing
#   sudo ./scripts/install.sh               # do it
#
# It creates a service user, a virtualenv, the data directory, an environment file with generated secrets, and a
# systemd unit. It is written to be safe to read before you run it: every step is a single command you can see.
set -euo pipefail
# Everything below copies "the repository", so run from the repository root whatever directory the caller used:
# without this, `sudo /path/to/NetShield/scripts/install.sh` from elsewhere copied that other directory into $PREFIX.
cd "$(dirname "$0")/.."

PREFIX=${PREFIX:-/opt/netshield}
DATA_DIR=${DATA_DIR:-/var/lib/netshield}
ETC_DIR=${ETC_DIR:-/etc/netshield}
SERVICE_USER=${SERVICE_USER:-netshield}
DRY_RUN=0
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1

say() { printf '%s\n' "$*"; }
run() {
  if [[ $DRY_RUN -eq 1 ]]; then say "  would run: $*"; else say "  running: $*"; "$@"; fi
}

say "NetShield install"
say "  prefix:      $PREFIX"
say "  data:        $DATA_DIR"
say "  config:      $ETC_DIR"
say "  service user:$SERVICE_USER"
say "  dry run:     $DRY_RUN"

say "1/7 checking prerequisites"
for cmd in python3 systemctl rsync; do
  command -v "$cmd" >/dev/null 2>&1 || { say "  missing: $cmd (install it and re-run)"; exit 1; }
done
python3 - <<'EOF' || { echo "  Python 3.10 or newer is required"; exit 1; }
import sys
raise SystemExit(0 if sys.version_info >= (3, 10) else 1)
EOF

say "2/7 creating the service user and directories"
run useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER" 2>/dev/null || say "  user $SERVICE_USER already exists"
run install -d -m 0750 -o "$SERVICE_USER" -g "$SERVICE_USER" "$DATA_DIR"
run install -d -m 0750 "$ETC_DIR"
run install -d -m 0755 "$PREFIX"

say "3/7 copying the application to $PREFIX"
run rsync -a --delete --exclude .git --exclude .venv ./ "$PREFIX/"

say "4/7 creating the virtualenv and installing pinned dependencies"
run python3 -m venv "$PREFIX/.venv"
run "$PREFIX/.venv/bin/pip" install --no-cache-dir -r "$PREFIX/backend/requirements.txt"

say "5/7 writing $ETC_DIR/netshield.env (secrets are generated once and never printed)"
if [[ $DRY_RUN -eq 1 ]]; then
  say "  would write: NETSHIELD_ADMIN_PASSWORD=<generated>, NETSHIELD_SECRET_KEY=<generated>, NETSHIELD_DATA_DIR=$DATA_DIR"
else
  if [[ -f "$ETC_DIR/netshield.env" ]]; then
    say "  keeping the existing environment file (delete it to regenerate the secrets)"
  else
    umask 0077
    {
      printf 'NETSHIELD_ADMIN_PASSWORD=%s\n' "$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')"
      printf 'NETSHIELD_SECRET_KEY=%s\n' "$(python3 -c 'import os;print(os.urandom(32).hex())')"
      printf 'NETSHIELD_DATA_DIR=%s\n' "$DATA_DIR"
      printf 'NETSHIELD_HOST=127.0.0.1\n'
      printf 'NETSHIELD_COOKIE_SECURE=off\n'
    } > "$ETC_DIR/netshield.env"
    chown "root:$SERVICE_USER" "$ETC_DIR/netshield.env"
    chmod 0640 "$ETC_DIR/netshield.env"
  fi
fi

say "6/7 installing the systemd unit"
run install -m 0644 "$PREFIX/deploy/systemd/netshield.service" /etc/systemd/system/netshield.service
run systemctl daemon-reload
run systemctl enable netshield.service

say "7/7 starting the service"
run systemctl restart netshield.service
say "done. Sign in at http://127.0.0.1:8000 with user 'admin' and the password in $ETC_DIR/netshield.env."
say "The account is forced to change that password at first sign-in. For HTTPS, see docs/INSTALLATION.md."
