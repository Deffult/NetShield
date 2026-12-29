# Test coverage

Measured, not estimated. The number below comes from tracing the whole test suite against `backend/app`.

## The number

| | |
| --- | --- |
| Measured line coverage of `backend/app` | **59.4%** |
| Files measured | 118 |
| CI threshold | **57%** (measured minus 2 points) |
| Date of measurement | 2026-12-28 |

The threshold sits two points under the measurement so an ordinary change does not fail the build while a real
regression does. It is a floor, not a target: the weakest files below are where the next tests should go.

## Method, so it can be repeated

Coverage is measured with `scripts/coverage_gate.py`, which uses the Python standard library's `trace` module. There is
no `coverage.py` in this environment, and a gate that cannot run where the tests run is decoration.

The whole suite cannot be traced in one pass within the per-call time limits of the environment it was measured in, so
it is measured in chunks and merged:

```bash
cd backend
python3 ../scripts/coverage_gate.py --source app --fast --min 0 --json-out /tmp/cov_a.json -- -q tests/test_api.py tests/test_assets.py
# ... one --json-out per chunk, until every test file has been traced once ...
python3 ../scripts/coverage_gate.py --source app --min 0 --merge /tmp/cov_*.json
```

`--merge` takes the highest executed count per file across the chunks. That is a lower bound on the true union (a line
covered in one chunk and missed in another still counts once), so the reported figure is if anything slightly
conservative, which is the right direction for a threshold.

`--fast` counts line events with a minimal tracer instead of `trace.Trace`; it yields the same line numbers and is
materially quicker on the slow detection tests.

## Machine and conditions

* Linux x86_64, Python 3.10.12, SQLite 3.37.2
* No network, no GPU. Tests run against a real uvicorn server on localhost with a temporary SQLite database per test.
* Browser tests run headless Chromium through Playwright.
* 12 traced chunk runs, every test file traced exactly once, merged into one figure.

## The ten weakest files at measurement time

| File | Covered |
| --- | --- |
| `services/project_io.py` | 8/84 (10%) |
| `processing/tls.py` | 7/68 (10%) |
| `investigation/case_file.py` | 14/114 (12%) |
| `reporting/html_report.py` | 8/58 (14%) |
| `services/retention.py` | 14/97 (14%) |
| `services/ticketing.py` | 20/119 (17%) |
| `services/rule_studio.py` | 30/162 (19%) |
| `services/membership.py` | 16/82 (20%) |
| `api/v1/endpoints/traffic_detection.py` | 40/202 (20%) |
| `reporting/json_report.py` | 7/35 (20%) |

These are honest gaps rather than accidents: report generation, the case file exporter, ticketing, rule studio, TLS
parsing and the traffic/detection endpoints are exercised mostly through their happy path. A file at 10% is a file whose
error paths have never run.
