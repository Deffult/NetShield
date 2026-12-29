# Testing

```bash
make test          # the whole suite
make evidence      # the suite again, recording per-test results and UI screenshots under docs/test-evidence/
make test-fast     # without the two browser files
make typecheck     # mypy (not in the pinned development dependencies: see LIMITATIONS.md)
node --check ...   # cd frontend && npm run check   (JS syntax)
```

## What the suite measures now

One full run at commit `062b752`, Python 3.10.12, pytest 9.1.1, from `backend/requirements-dev.txt`:

```bash
cd backend && python -m pytest -q -rs
```

1083 collected, 1079 passed, 1 failed, 3 skipped, 0 errors. Both browser files ran against a real Chromium. The full run
takes about seven minutes, longer than one command may run in some sandboxes, so it was measured as eight groups of test
files and the JUnit counts summed; the per-group counts are in the report that produced this paragraph. The 3 skips are
the live-capture tests that need `CAP_NET_RAW`; their reasons are printed by `-rs`. The 1 failure is
`tests/test_roadmap.py::test_every_done_item_names_a_test_file_that_exists_and_holds_a_test`, which rejects the marker on
roadmap item #116: it is marked done and its marker continues past the two test files with ", and executed by the owner
on 2026-12-29: ..." and ", and the health route answered on 127.0.0.1:8080. Not covered by the suite", and the marker is
parsed as a comma-separated list of test files, so both fragments are reported as files that do not exist. Fixing it is
a one-line edit to that marker: leave the two test paths and move the sentence about the owner's run into the item's
description.

`make evidence` writes `docs/test-evidence/junit.xml` and `results.json`; `scripts/make_test_report.py` renders
[TEST_REPORT.md](TEST_REPORT.md) from `results.json` as a separate step. Nothing generates the report by itself.

## What exists

`backend/tests/` holds 114 test files. The table is a map of them, not a count: the collected number changes
with every parametrised case, so read it from the run (`pytest -q` prints it) or from CI rather than from this page.
[TEST_REPORT.md](TEST_REPORT.md) is the generated per-test record of one earlier run (2026-12-16, 374 tests over the 19
files that existed then); it is a snapshot, not the current suite.

### Capture reading, ingest and analysis

| File | Covers |
|---|---|
| `test_parser_flows.py` | PCAP/PCAPNG reading, the parser and normaliser, flow extraction: truncation, corruption, link types, IPv6, malformed and duplicate packets, flow keys and timeouts, bounded memory |
| `test_api.py` | The full upload -> analysis -> incidents -> reports flow against a real uvicorn server, plus input-security tests: pagination, filters, error schema, CORS and headers, upload validation, cancellation, retention, database constraints |
| `test_live.py` | Live capture: validation, permission errors, loopback capture, start/stop, graceful shutdown, privilege separation |
| `test_rolling_live.py` | Rolling analysis of a capture that is still running, driven by a growing pcap because raw capture needs `CAP_NET_RAW` |
| `test_incremental_analysis.py` | A capture that keeps growing is parsed from where the last pass stopped, not from byte 0 |
| `test_flow_retention.py` | Bounded flow retention: memory stops growing with the number of connections, and the result says what it lost |
| `test_eve_flows.py` | Suricata EVE flow mapping: what becomes a flow, and what happens to what does not |
| `test_zeek_flows.py` | Zeek `conn.log`: the header declares the columns, and a file without one is refused rather than guessed at |
| `test_flow_import.py` | Suricata EVE flows as a capture source: the import, what it keeps, and what the analysis can then say |
| `test_flow_only_source.py` | What a source carries, and what a rule does when it does not carry it |
| `test_netflow.py` | NetFlow v5 records: the uptime clock, the counters, the flags, and what is refused rather than misread |
| `test_netflow_collector.py` | The NetFlow listener as an unauthenticated UDP port: off by default, bounded, and loud about what it drops |
| `test_netflow_templates.py` | NetFlow v9 and IPFIX: templates are state, so what is remembered, refused and forgotten is the test |
| `test_syslog_ingest.py` | Syslog ingest over a real UDP socket: what the parser accepts, what the listener refuses, what a reader gets back |
| `test_syslog_correlation.py` | Stored syslog events imported into a capture become scored findings, within the bounds that stop abuse |
| `test_fuzz_pcap.py` | The fuzz harness can fail, and the readers survive a short mutation campaign |

### Detection

| File | Covers |
|---|---|
| `test_detection.py` | Each rule (positive, negative and benign look-alike cases), behavioural baselines, scoring formulas, correlation, capture filters, generated scenarios |
| `test_evasion_passes.py` | The slow / split / jittered passes added to NS-R003, NS-R004, NS-R007, NS-R008 and NS-R009: they catch the probes and stay quiet on benign look-alikes |
| `test_periodicity_dns.py` | Periodicity-scored beaconing (NS-R012) and DNS tunnelling with entropy and volume evidence (NS-R013) |
| `test_icmp_tunnel.py` | NS-R023, ICMP tunnelling: fires on the shape of a covert channel, quiet on ordinary ping traffic |
| `test_amplification.py` | NS-R024, UDP reflection and amplification, both directions, quiet on ordinary service traffic |
| `test_dhcp_anomaly.py` | NS-R025 rogue DHCP server and NS-R026 starvation / rapid lease change, from byte-built DHCP payloads through the real parser |
| `test_cloud_metadata_rule.py` | NS-R022: cloud instance metadata access from an internal host |
| `test_host_egress.py` | NS-R014 host egress: upload volume and out/in ratio per host, against the host's own history |
| `test_lateral_path.py` | NS-R016 lateral movement paths: chains of admin hops, and fan-outs named as fan-outs |
| `test_scan_class.py` | NS-R017 scan-type classification, with the flag evidence behind the call |
| `test_file_transfer_auth.py` | NS-R018 file transfer and NS-R019 authentication-protocol anomalies, both read from flow metadata only |
| `test_device_drift.py` | Per-device behaviour profiles and drift alerts (NS-R020): the cross-capture claim |
| `test_tls.py` | TLS ClientHello parsing and JA3, the NS-R011 rule, the SNI indicator match and the fingerprint inventory |
| `test_tls_history.py` | TLS fingerprint inventory over time and change alerts (NS-R015) |
| `test_mitre.py` | ATT&CK mapping: table integrity, propagation to findings, incidents, rules, SIEM export and the coverage view |
| `test_rule_dependencies.py` | Rule dependencies: declared, ordered, validated at import, every drop recorded |
| `test_rule_budget.py` | Per-rule timing and the budget that flags an outlier (a measurement, not a benchmark) |
| `test_threshold_profiles.py` | Threshold profiles: an explicit default, per-project selection, and a profile that changes detection |
| `test_dryrun.py` | Rule dry-run: real hits from stored flows, and provably no writes |
| `test_suppressions.py` | Suppressions: reason and author required, expiry evaluated on read, suppressed findings still findable |
| `test_rule_studio.py` | The NSL rule language, its harness and rule versioning (Detection Studio) |
| `test_corpus.py` | The detection regression corpus matches today, and fails loudly when a rule change moves a result |
| `test_regression_evidence.py` | Rule regression harness, signed evidence packs, and the evaluation endpoint |
| `test_finding_marks.py` | Analyst marks: a mark needs an author, a reason and the rule, and the raw counts never move |
| `test_external_alerts.py` | Suricata / Zeek alert import: parsing (including hostile input), API behaviour, correlation with NetShield's own findings, roles |

### Investigation and triage

| File | Covers |
|---|---|
| `test_case_file.py` | The case view: one incident as an ordered narrative with every line traceable to its source |
| `test_triage.py` | Triage queue: ownership, status, and time-boxed suppression that expires on its own |
| `test_sla_timers.py` | SLA timers: the deadline is stored once, a missed run or clock jump cannot extend it, acknowledging meets it |
| `test_escalation.py` | Escalation: steps fire once, the chain records who was paged, and "nobody answered" is a state |
| `test_escalation_schedule.py` | The escalation sweep on its own timer: a step fires with no request in flight, and a second sweep cannot page twice |
| `test_bulk_actions.py` | Bulk actions: explicit selection, an audit entry per item, partial failure reported, dry run writes nothing |
| `test_incident_merge_split.py` | Merge and split: a merge loses nothing, a split moves and can be undone, both refuse rather than half-apply |
| `test_search.py` | One search across findings, incidents, notes and indicators: what it finds, refuses and hides |
| `test_investigations.py` | Saved investigations: the query and the scope are recorded at save time, drift is reported rather than absorbed |
| `test_hunts.py` | Retro-hunts: an indicator walked across stored captures, with progress that survives a restart |
| `test_entity_timeline.py` | One host across every capture: the merged series, its paging, its refusals and its scoping |
| `test_flow_pivot.py` | Flow pivots: every advertised field actually filters, and the list is the API's own |
| `test_assets.py` | Asset inventory: first/last seen across captures, ownership tagging, annotations that survive refreshes |
| `test_deep_links.py` | A link to one entity opens that entity, and the UI offers the link |
| `test_analysis_cancel.py` | A cancel stops the work, rather than returning 200 while packets are still being read |
| `test_setup_wizard.py` | First-run setup: the app says what is still unconfigured, and the last step really analyses a capture |

### Identity, sign-in and security

| File | Covers |
|---|---|
| `test_auth.py` | Sign-in, sign-out, roles on every route class, CSRF, throttle, must-change-password, user management, session expiry, audit |
| `test_membership_sessions.py` | Per-project membership, sessions, sign-out-everywhere, lockout, and the route/role matrix |
| `test_mfa.py` | TOTP: RFC 6238 vectors, enrolment, login, replay, recovery codes, throttling, admin reset, old-database migration |
| `test_https.py` | A real TLS handshake against a real uvicorn instance with a freshly generated certificate |
| `test_hardening.py` | Rate limiting on every API route, secure headers, and the security model page |
| `test_security_model.py` | The security model page: every decision names who may change it, and the page cannot drift from the code |
| `test_session_hardening.py` | Session cookie flags, and the rule that a session id is never adopted from a request |
| `test_startup_config.py` | Every unsafe or nonsensical setting is refused at once, with a message that says what to do |
| `test_schema_compat.py` | A database made by a newer build is refused, with the reason, and nothing changes |
| `test_api_tokens.py` | API tokens: scoped, project-bound, revocable, hashed at rest, never admin |
| `test_webhooks.py` | Inbound webhooks: signature, freshness, replay, and what a verified delivery does not do |
| `test_oidc.py` | OIDC sign-in: the state claim is atomic, the binding fails closed, roles never escalate |
| `test_oidc_linking.py` | Account linking: a matching name at the IdP never hands over an existing local account |
| `test_jwt_verify.py` | ID-token verification, each check with its own negative case |
| `test_saml_verification.py` | SAML assertion verification against the attacks that make a wrong check worse than none |
| `test_saml_sp.py` | SAML sign-in end to end: metadata, the request store, the consumer service, the role map |
| `test_sso_refusal_and_email.py` | What a refused sign-in shows the person, and who may change the email an SSO link compares against |
| `test_ldap_client.py` | The minimal LDAP client against a real socket: bind, search, the refusals, the limits |
| `test_directory_sync.py` | LDAP group sync: the mapping, the default role, the departure, the failed run, the credential |
| `test_secrets_at_rest.py` | Integration tokens, feed passwords and TOTP seeds are sealed with AES-GCM in the database |
| `test_shared_rate_limit.py` | The rate-limit budget is shared across processes, not counted per process |

### Indicators, output and integrations

| File | Covers |
|---|---|
| `test_iocs.py` | The indicator list: validation, import, role enforcement, and the path from list to incident |
| `test_threat_feeds.py` | Threat-intelligence feed import: parsers (text / CSV / MISP / STIX), hostile input, replace/expiry/limits |
| `test_export.py` | SIEM export: format correctness, escaping against log injection, filters, roles and audit |
| `test_export_redaction.py` | Exports are redacted by default, the opt-out is recorded, the database is never altered |
| `test_export_redaction_formats.py` | Redaction holds in every format, on the fields that carry identifiers, recomputed at run time |
| `test_interop.py` | Sigma and STIX 2.1 export, and syslog/CEF forwarding |
| `test_integrations.py` | TAXII 2.1 pulls and ticketing pushes against real local HTTP servers |
| `test_opensearch_export.py` | OpenSearch export: stable ids so a re-run does not duplicate, and a partial export that cannot look like success |
| `test_notifications.py` | Notification channels: validation, signed webhook, syslog (UDP/TCP) and SMTP against real local listeners, dedupe, thresholds |

### Operations and reliability

| File | Covers |
|---|---|
| `test_observability.py` | Request ids on every response, structured logs, Prometheus metrics and the diagnostics bundle |
| `test_audit.py` | The audit log: append-only, before/after, filterable, exposed to the UI |
| `test_queue.py` | The durable queue: exclusive claim, lease and heartbeat, resume after a restart, backpressure |
| `test_migrations.py` | The numbered migration runner: a record of what ran, adoption of an older database, drift detection |
| `test_data_lifecycle.py` | Project export/import, retention dry-run, and the backup/restore pair |
| `test_retention_classes.py` | Per-class retention: a policy per data class, a per-class dry run, a purge that only touches what the policy says |
| `test_retention_schedule.py` | The scheduled retention job: fires once per interval, does nothing when disabled or when no policy is on |
| `test_daemons.py` | Work that has to happen with no request in flight, and loops that must survive a bad iteration |
| `test_sensor_health.py` | A feed that went quiet while the counters still look healthy, kept apart from one that never started |
| `test_query_plans.py` | The indexes the list endpoints depend on, checked by the query planner rather than a stopwatch |
| `test_pagination.py` | Every list route pages or is declared single-row or aggregate, gated over the route registry |
| `test_error_reference.py` | Every error carries the id of the request that produced it, in the body as well as the header |
| `test_dashboard.py` | The Grafana dashboard, held against the live `/api/v1/metrics` output in both directions |

### Deployment and quality gates

| File | Covers |
|---|---|
| `test_deploy_assets.py` | The systemd unit, the Kubernetes manifests, the install/upgrade scripts and the backup tool |
| `test_container_assets.py` | What the Dockerfiles and the compose file promise, checked against the code they deploy (no image is built here) |
| `test_reverse_proxy_assets.py` | The nginx, Caddy and Traefik examples: TLS termination checked against the application, not just written down |
| `test_offline_install.py` | The offline bundle: built, verified, and installed into a fresh virtualenv with no network at all |
| `test_ci_assets.py` | The CI assets point at things that exist, and the coverage gate enforces the documented threshold |
| `test_sbom_and_versioning.py` | The SBOM, the changelog and the versioning policy describe this repository |
| `test_load_script.py` | The load script produces a real report, so the published numbers stay attributable |
| `test_dependency_gate.py` | The dependency gate can fail, refuses an unpinned set, and its record cannot go stale quietly |
| `test_secret_scan.py` | The secret scanner catches what it must, stays quiet about what it must, and never prints a value |
| `test_roadmap.py` | The roadmap's markers: a closed item names the test that proves it, and the list is the 200 it claims |
| `test_docs_set.py` | The documentation set exists, covers the operations it claims, and stays honest about what is not built |
| `test_labeled_eval.py` | Plumbing for the labelled-capture harness (formats, time-zone offset, interval merging); not evidence of real-world accuracy |

### Browser (Playwright + Chromium)

| File | Covers |
|---|---|
| `test_frontend_e2e.py` | The real UI against the real server: empty states, upload, dashboard numbers equal API numbers, filters, map, incident workflow, note XSS, reports, rule editing, error state, theme, mobile layout |
| `test_frontend_auth_e2e.py` | Sign-in, wrong password, lockout, expired session, viewer read-only UI, admin user management, forced password change |

Notes on method:

- **No mocks** for the server: tests start a real uvicorn instance on a free port with a temporary data directory
  (`tests/conftest.py`). The one injected failure is an HTTP 500 for the error-state UI test.
- The **detection regression corpus** (`corpus/manifest.json`, run by `backend/tests/test_corpus.py` and as its own CI step)
  pins small generated captures against the findings they must produce, with a `why` per capture and a pinned SHA-256
  of the bytes. It fails when a rule goes blind or becomes noisy; see [CORPUS](CORPUS.md).
- Several tests were **mutation-checked** (temporarily breaking the code, confirming the test fails, then restoring): HTML escaping in reports, upload magic-byte validation, note rendering via `innerHTML`, a parser flow-state rule.
- Three live-capture tests need raw sockets and `CAP_NET_RAW`; without it they skip with a reason. CI grants the
  capability to the interpreter best effort and runs pytest with `-rs`, so every skip reason is printed.
- The browser tests are skipped if Chromium cannot launch. They poll from Python because the app's strict CSP correctly blocks Playwright's string-evaluating `wait_for_function`.
- Frontend unit tests with React Testing Library were not possible (there is no React); the browser tests cover the loading, empty, error, capture-control and incident-workflow states the task asked for.

## Evidence and screenshots

`make evidence` sets `NETSHIELD_EVIDENCE_DIR`; `tests/conftest.py` then records outcome, duration and the docstring
(purpose) of every test, and the browser tests call `pg.shot(...)` at each step. `scripts/make_test_report.py` turns that
into `docs/TEST_REPORT.md`. Screenshots are 1360x860 Chromium captures of the real UI.

## Reproducing the evaluation

```bash
make demo-data     # data/samples/*.pcap and manifest.json (seed 1)
make eval          # about 3 minutes; writes docs/evaluation_results.json and docs/EVALUATION.md
```

See EVALUATION.md for what the results do and do not show.

