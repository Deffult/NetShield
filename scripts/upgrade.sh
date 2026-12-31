#!/usr/bin/env bash
# NetShield upgrade: back up first, then replace the code, then restart. Rolls back the code if the service does not
# come up healthy.
#
#   sudo ./scripts/upgrade.sh --dry-run
#   sudo ./scripts/upgrade.sh
set -euo pipefail
# Step 3 copies "the repository", so run from the repository root whatever directory the caller used.
cd "$(dirname "$0")/.."

PREFIX=${PREFIX:-/opt/netshield}
DATA_DIR=${DATA_DIR:-/var/lib/netshield}
BACKUP_DIR=${BACKUP_DIR:-/var/backups/netshield}
DRY_RUN=0
[[ "${1:-}" == "--dry-run" ]] && DRY_RUN=1

say() { printf '%s\n' "$*"; }
run() { if [[ $DRY_RUN -eq 1 ]]; then say "  would run: $*"; else say "  running: $*"; "$@"; fi; }

for cmd in python3 systemctl rsync curl; do
  command -v "$cmd" >/dev/null 2>&1 || { say "missing: $cmd (install it and re-run)"; exit 1; }
done

say "NetShield upgrade (dry run: $DRY_RUN)"
say "1/5 backup before touching anything"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
run install -d -m 0700 "$BACKUP_DIR"
run python3 "$PREFIX/scripts/backup.py" --data-dir "$DATA_DIR" --out "$BACKUP_DIR/netshield-$stamp.tar.gz"
say "  backup: $BACKUP_DIR/netshield-$stamp.tar.gz (the upgrade aborts if this fails)"

say "2/5 keeping the previous code for rollback"
run cp -a "$PREFIX" "$PREFIX.prev-$stamp"

say "3/5 installing the new code and dependencies"
run rsync -a --delete --exclude .git --exclude .venv ./ "$PREFIX/"
run "$PREFIX/.venv/bin/pip" install --no-cache-dir -r "$PREFIX/backend/requirements.txt"

say "4/5 restarting (schema migrations run on start and are forward-only)"
run systemctl restart netshield.service

say "5/5 checking readiness"
if [[ $DRY_RUN -eq 1 ]]; then
  say "  would poll http://127.0.0.1:8000/api/v1/ready for up to 60 s"
else
  ok=0
  for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:8000/api/v1/ready >/dev/null 2>&1; then ok=1; break; fi
    sleep 2
  done
  if [[ $ok -ne 1 ]]; then
    say "the new version did not become ready: rolling the code back to $PREFIX.prev-$stamp"
    rsync -a --delete --exclude .venv "$PREFIX.prev-$stamp/" "$PREFIX/"
    systemctl restart netshield.service
    say "rolled back. The database was not reverted; restore it from $BACKUP_DIR/netshield-$stamp.tar.gz if needed."
    exit 1
  fi
  say "ready. Keep $PREFIX.prev-$stamp until you are satisfied, then delete it."
fi
