# Upgrade guide

How to move a deployment from one version to the next, what happens to the database, and how to get back if it goes
wrong.

## Before you upgrade

1. **Back up.** `python scripts/backup.py` writes a consistent copy of the database, the data directory and the secret
   key.
2. **Read the changelog.** [CHANGELOG.md](../CHANGELOG.md) names any migration and whether a backup is required first.
3. **Note the version.** `GET /api/v1/system/info` reports it. The versioning rules are in [VERSIONING.md](VERSIONING.md).

## What happens on start

`Database.init_schema()` runs the pending numbered migrations from `app/database/migrations.py`, each in its own
transaction, and records it in `schema_migrations` with a checksum of its own source. So:

* An upgrade is applied by **starting the new version**. There is no separate migration command to remember.
* A database created by an older version is adopted: legacy steps find their change already present, do nothing, and are
  recorded.
* If a migration that already ran has been **edited**, the process refuses to start with `MigrationDrift`, naming the
  versions. Two databases with the same version number and different shapes is the failure this prevents. The fix is a
  new numbered migration, never an edit to a shipped one.
* Migrations are forward-only. There is no down migration, because an undo path never tested against real data is worse
  than a backup.
* If the database has a migration this build does not know - it was migrated by a newer version - the process refuses to
  start with `MigrationDowngrade`, naming the database's version and this build's, and changes nothing. An older binary
  running against a newer schema reads columns it does not know and writes rows the newer build will not expect, so the
  refusal is the safe answer: run the newer build, or restore the backup taken before the upgrade.
* If the recorded migrations are not the first N in order - a migration was removed or the record was edited - it
  refuses with `MigrationDowngrade` too, because applying the missing one now would run it on top of its successors.

Migration state can be inspected at any time:

```bash
cd backend && python -c "
from app.database.db import Database
from app.database import migrations
print(migrations.status(Database('../data/netshield.db')))"
```

## Steps

```bash
# 1. back up
python scripts/backup.py --out /var/backups/netshield-$(date +%F)

# 2. stop the service (systemd example; the container path is built but has not been exercised end to end)
sudo systemctl stop netshield

# 3. replace the code (release archive: unzip over the tree, keeping data/ and .env; git: fetch and checkout the tag)

# 4. install any new dependencies (they are pinned)
pip install -r backend/requirements.txt

# 5. start it; migrations run on boot
sudo systemctl start netshield

# 6. confirm
curl -s localhost:8000/api/v1/system/info
curl -s localhost:8000/api/v1/system/diagnostics   # admin: database integrity and queue state
```

`scripts/upgrade.sh` does steps 1-6 in that order for a systemd install, including the backup, and stops if the backup
fails.

## After the upgrade

* Check the queue drains: `curl -s localhost:8000/api/v1/metrics | grep analysis_queue`. A restart re-queues jobs whose
  lease expired, with `attempts + 1`, and fails any that have used their attempts.
* Check the service log for `MigrationDrift` and the audit log for gaps.
* Retention policies carry over unchanged. If a release adds a class, its policy starts off.

## If it goes wrong

1. Stop the service.
2. Restore: `python scripts/restore.py --from /var/backups/netshield-YYYY-MM-DD`. It restores the database and data
   directory and refuses to overwrite a database newer than the backup unless `--force` is passed.
3. Reinstall the previous version and start it. A database already migrated by a newer version will not open under an
   older one: the runner refuses it with `MigrationDowngrade` rather than running against a schema it does not
   understand. This is why the backup comes first.

## Zero-downtime upgrades

Not supported. There is one process and one SQLite file; a restart drops in-flight requests, and a queued analysis job is
recovered on start rather than continuing where it stopped.
