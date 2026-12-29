# Versioning and releases

NetShield uses [Semantic Versioning](https://semver.org/): `MAJOR.MINOR.PATCH`. The version lives in one place, the
`version()` method on the services container (`backend/app/services/container.py`), and is reported by
`GET /api/v1/system/info` and in the diagnostics bundle.

## What each number means here

* **MAJOR** - a change an existing deployment cannot take without action: a database migration that cannot be applied
  forward automatically, a removed or renamed API endpoint, a changed response shape that breaks a documented client,
  or a change to the authentication model that invalidates existing sessions or users.
* **MINOR** - new capability that a deployment can adopt by upgrading: new endpoints, new pages, new settings, new
  metrics, a new migration that runs automatically on start.
* **PATCH** - fixes and internal changes with no new capability and no schema change: bug fixes, documentation,
  performance, test-only changes.

## Rules the project follows

1. **Migrations are forward-only and numbered.** A release that needs a schema change adds a numbered migration; it
   never edits one that has shipped. Editing a shipped migration makes the runner refuse to start (`MigrationDrift`),
   and a database migrated by a newer build is refused with `MigrationDowngrade` for the same reason: the code and
   the schema must agree about which migrations exist.
   because databases in the field would silently disagree with the code.
2. **An upgrade is applied by starting the new version.** `init_schema()` runs the pending migrations on boot. A release
   notes in this changelog whether a backup is required first.
3. **Every release states its tests.** The changelog entry names the suite result (collected, passed, skipped) rather
   than claiming "tested".
4. **Removals are deprecated first.** An endpoint or setting scheduled for removal is marked deprecated in
   `docs/API.md` for at least one MINOR release before it goes.
5. **Pre-1.0.** While the version is `0.x`, a MINOR release may contain a breaking change, but it must say so in the
   changelog entry. PATCH releases never break anything.

## Release checklist

1. Full test suite green, with the exact count recorded.
2. `python scripts/make_sbom.py` regenerated and committed with any dependency change.
3. Changelog entry written under a new version heading, with the test result and any migration noted.
4. Version bumped in `version()`.
5. Tag the commit `vX.Y.Z`; the CI workflow must be green on the tagged commit.
