# Contributing

1. `make install`, then `make test` and `make typecheck` must pass before and after your change.
2. Detection changes: add or update tests in `backend/tests/test_detection.py`, and if you change a threshold, say why and which data motivated it. Never tune on the seeds listed in `docs/EVALUATION.md` and then report those seeds as held-out.
3. Do not weaken a failing test to make it pass; fix the code or explain the test change in the PR.
4. Security-sensitive input handling (uploads, filters, query parameters) needs a negative test.
5. Keep the privacy defaults: no payload storage, no telemetry, no outbound requests.
