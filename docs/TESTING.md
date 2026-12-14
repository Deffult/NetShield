# Testing

```bash
make test          # everything (about 80 s)
make evidence      # everything, recording per-test results and UI screenshots, then writes docs/TEST_REPORT.md
make test-fast     # without the browser tests
make typecheck     # mypy
node --check ...   # cd frontend && npm run check   (JS syntax)
```

## What exists (274 tests at the time of writing)

The full, per-test record with 85 UI screenshots is in [TEST_REPORT.md](TEST_REPORT.md), generated from one real run (JUnit XML in `docs/test-evidence/junit.xml`).

| File | Tests | Covers |
|---|---|---|
| `test_parser_flows.py` | 33 | pcap/pcapng reading, truncation and corruption handling, link types, IPv6, malformed and duplicate packets, flow keys/states/timeouts, bounded memory |
| `test_detection.py` | 99 | each rule (positive, negative and benign look-alike cases), behavioural baselines, scoring formulas, correlation, capture filters (including injection attempts), generated scenarios on a held-out seed, regression tests for bugs found during development |
| `test_api.py` | 47 | full upload -> analysis -> incidents -> reports flow against a real uvicorn server; pagination/sort/filter; error schema; CORS and headers; rule/settings validation; upload security (bad magic, oversize, hostile names, malformed fields, corrupt/garbage captures); cancellation; retention; baseline reset; database constraints and rollback |
| `test_live.py` | 16 | interface listing, request validation, helper permission failure, loopback capture start/stop/limits/graceful shutdown, privilege drop, payload-free capture file |
| `test_frontend_e2e.py` | 17 | real Chromium against the real server: empty states, upload through the UI, dashboard numbers equal API numbers, filters/sorting, network map, incident workflow, note XSS, reports, rule editing, error state with retry, theme and mobile layout, no `null`/`undefined` text on any page |
| `test_auth.py` | 17 | login/logout, roles on every route class, CSRF header, throttle (incl. behind a trusted proxy), must-change-password gate, user management, session expiry, audit |
| `test_frontend_auth_e2e.py` | 8 | sign-in screen, wrong password, lockout message, expired session, viewer read-only UI, admin user management, forced password change (with screenshots) |
| `test_iocs.py` | 20 | indicator validation matrix, bulk import, role enforcement, indicator -> finding -> incident -> removed |
| `test_export.py` | 17 | CEF/JSONL output, escaping of hostile strings, filters, truncation header, audit |

Notes on method:

- **No mocks** for the server: tests start a real uvicorn instance on a free port with a temporary data directory (`tests/conftest.py`). The one injected failure is an HTTP 500 for the error-state UI test.
- Several tests were **mutation-checked** (temporarily breaking the code, confirming the test fails, then restoring): HTML escaping in reports, upload magic-byte validation, note rendering via `innerHTML`, a parser flow-state rule.
- Live-capture tests that need raw sockets are skipped, with a reason, where `AF_PACKET` is unavailable. They ran (not skipped) in the development sandbox, which runs as root.
- The browser tests are skipped if Chromium cannot launch. They poll from Python because the app's strict CSP correctly blocks Playwright's string-evaluating `wait_for_function`.
- Frontend unit tests with React Testing Library were not possible (there is no React); the browser tests cover the loading, empty, error, capture-control and incident-workflow states the task asked for.

## Evidence and screenshots

`make evidence` sets `NETSHIELD_EVIDENCE_DIR`; `tests/conftest.py` then records outcome, duration and the docstring (purpose) of every test, and the browser tests call `pg.shot(...)` at each step. `scripts/make_test_report.py` turns that into `docs/TEST_REPORT.md`. Screenshots are 1360x860 Chromium captures of the real UI.

## Reproducing the evaluation

```bash
make demo-data     # data/samples/*.pcap and manifest.json (seed 1)
make eval          # about 3 minutes; writes docs/evaluation_results.json and docs/EVALUATION.md
```

See EVALUATION.md for what the results do and do not show.
