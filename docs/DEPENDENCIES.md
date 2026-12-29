# Dependencies and the vulnerability gate

A reviewer asks two questions about dependencies: *is what you run known-vulnerable?* and *when was that last checked,
against exactly which versions?* This document answers both, and states what the gate does not cover.

## The gate

```bash
python3 scripts/check_dependencies.py            # offline: pins vs the recorded audit; exit 1 on drift or an advisory
python3 scripts/check_dependencies.py --online   # re-query OSV now (needs network); reports without rewriting
python3 scripts/check_dependencies.py --record   # needs network: query OSV and write docs/dependency-audit.json
```

CI runs the offline form as its own step. It needs no network, so the gate works in an air-gapped build too, and it is
deterministic: the same commit gives the same answer.

## What the record holds

`docs/dependency-audit.json`:

| field | meaning |
| --- | --- |
| `recorded_at` | when the audit was made |
| `source` | OSV (`api.osv.dev`), PyPI ecosystem, queried per pinned version |
| `covers` | the dependencies pinned in `backend/requirements.txt` and `backend/requirements-dev.txt` |
| `does_not_cover` | transitive dependencies, stated in the file rather than only here |
| `packages` | per package: the version, `checked: true`, and every advisory that affects that version (id, aliases, summary, severity) |

## What the gate refuses

* **An unpinned requirement.** `requests>=2.31` is rejected: a range cannot be audited, because the version installed
  tomorrow is not the version checked today. Every line must be `name==version`.
* **Drift.** A dependency added, removed or bumped without re-recording is a failure naming the change. That is what
  stops the record going stale: it is a claim about a specific set, and the set is checked against it on every build.
* **An advisory.** Any recorded advisory fails the gate and is printed with its id, aliases and summary.
* **An empty record.** A record with no packages is refused rather than passing, because a gate that checks nothing
  passes everything.

## What it does not do

* **Transitive dependencies are not audited.** The requirements files pin direct dependencies; what an installer resolves
  underneath them is not pinned, so it cannot be audited here. A full lock file is the next step, and until then this
  gate covers exactly what is written down. The record says so in its own `does_not_cover` field.
* **It does not block a build on a new advisory appearing between records.** CI compares against the record, so a new
  advisory published after `recorded_at` is not seen until someone runs `--online` or re-records. The recorded timestamp
  is the honest statement of that; a scheduled job running `--online` is the way to narrow it, and is not built.
* **It does not cover the base image or the Python interpreter.** Only the Python packages listed in the two files.
* **OSV is a third-party feed.** An advisory missing from OSV is missing here too.

## Changing a dependency

1. Edit the pin in `backend/requirements.txt` or `backend/requirements-dev.txt`.
2. Run the suite.
3. `python3 scripts/check_dependencies.py --record` and commit `docs/dependency-audit.json` with the pin change. The
   diff of that file is the audit trail: it shows the version, the date and the verdict that changed.

## Compiled extensions and the offline bundle

`lxml` is the first pinned dependency that is a compiled extension rather than pure Python. It publishes prebuilt wheels
for CPython 3.13 on `manylinux_2_17`, `manylinux_2_28` and `musllinux_1_2` x86_64 (checked against PyPI for 6.2.1), so
`pip` installs a wheel rather than building from source, and the Dockerfile's `python:3.13-slim` base has what it needs
without a compiler.

The offline bundle is unaffected in shape: `scripts/offline_bundle.py build --download` fetches every pinned wheel on the
build machine, which is where the internet is. `build --wheelhouse` assembles from wheels someone already downloaded, and
a missing wheel is refused by name rather than producing a bundle that fails on the air-gapped host. The wheel is
platform-specific, so the wheelhouse must be built for the target's Python version and libc.

The first recording of this gate found a real advisory against the pinned `pytest==8.4.2` (GHSA-6w46-j5rx-g56g /
CVE-2025-71176, vulnerable tmpdir handling). The pin was moved to `9.1.1`, which is the version the suite had actually
been running on locally, and the record was re-made. That is the gate doing its job on its first run rather than
decorating the build.
