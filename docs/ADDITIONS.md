# What was added to NetShield since the base commit

Everything below was added on top of commit `fa0e094` (112 commits). One line per item: what it does, and the test file
that proves it. Test files are under `backend/tests/` unless the path says otherwise.

Two notes before the list, because they decide how much the rest is worth:

- **Everything here runs.** The suite at this commit collects 1083 tests across 114 files: 112 backend files plus the two
  Playwright browser files (`test_frontend_e2e.py`, `test_frontend_auth_e2e.py`), both of which run against a real
  Chromium. The last full run on 2026-12-29 gave 1080 passed, 0 failed, 3 skipped, 0 errors, with `cd backend && python -m
  pytest -q -rs` on Python 3.10.12 and pytest 9.1.1. The 3 skips are the live-capture tests that need `CAP_NET_RAW`, and
  their reasons are printed by `-rs`. Nothing in this list is a placeholder page or an invented number.
- **Three items are partial, and they are named as partial in the roadmap and in this file** (see the end of the list).
  They are partial for one reason only: this environment has no Docker daemon, no nginx and no Traefik, so those
  configurations were written and checked against the application but never loaded by the real program. Caddy, the one
  of the three that runs unprivileged, was loaded and exercised on 2026-12-29 - see deploy/README.md for exactly which
  of its claims that proved.

## Security and auth

- **Encryption at rest for stored secrets** (AES-256-GCM, per-project keys derived from the application key) - `test_secrets_at_rest.py`
- **Per-caller rate limiting on every API route**, with the budget shared across processes in SQLite - `test_hardening.py`, `test_shared_rate_limit.py`
- **No generated password in the logs**: the one place a credential used to be written is closed and asserted - `test_hardening.py`
- **A security model page in the product** that says who may change each decision and what is not protected - `test_security_model.py`, `test_hardening.py`
- **Scoped, revocable API tokens** for integrations, with the scope checked per route - `test_api_tokens.py`
- **HMAC-verified inbound webhooks** with replay protection (timestamp window plus a seen-signature store) - `test_webhooks.py`
- **Session cookie hardening**: flags asserted, and a session id from the request is never adopted - `test_session_hardening.py`
- **Start-up configuration validation**: every unsafe setting refused at once, with all of them named - `test_startup_config.py`
- **Database schema compatibility**: a build refuses a database it cannot follow, and changes nothing when it refuses - `test_schema_compat.py`
- **OIDC ID-token verification** (signature, issuer, audience, nonce, expiry) with a negative test per check - `test_jwt_verify.py`
- **OIDC sign-in**: atomic state, browser binding, and roles that cannot escalate through the identity provider - `test_oidc.py`
- **A refused SSO sign-in is a readable page**, and the email that decides a link is admin-only and audited - `test_sso_refusal_and_email.py`
- **SAML 2.0 assertion verification** that refuses the published attacks (signature wrapping, comment truncation, unsigned assertion) - `test_saml_verification.py`
- **SAML 2.0 sign-in**: metadata, AuthnRequest, assertion consumer service, single-use request store - `test_saml_sp.py`
- **Secret scanning in CI**, with a corpus that tests both directions - `test_secret_scan.py`

## Identity and roles

- **Per-project membership enforced server-side**: a read scopes by membership, a write requires the role - `test_membership_sessions.py`
- **Session inventory and sign-out-everywhere** - `test_membership_sessions.py`
- **Durable account lockout** that survives a restart - `test_auth.py`
- **SSO account linking is off by default** and needs a verified matching email - `test_oidc_linking.py`
- **A minimal LDAP v3 client** written in-tree, because an offline build cannot take a directory library (partial: search and bind only) - `test_ldap_client.py`
- **LDAP directory sync**: groups mapped onto project membership, and the failures that matter treated as failures - `test_directory_sync.py`
- **A documented SSO/LDAP path** in the admin guide, written against the code - `test_docs_set.py`

## Detection rules

- **A rule language (NSL) and the Detection Studio**, so an analyst can write a rule without touching the code - `test_rule_studio.py`, `test_detection.py`
- **NS-R014 host egress volume and ratio**, judged against the host's own history - `test_host_egress.py`
- **NS-R015 TLS fingerprint inventory over time**, with a change alert and a TLS inventory view - `test_tls_history.py`
- **NS-R016 lateral-movement paths over SMB/RDP/WinRM**, with the hop evidence that makes the path - `test_lateral_path.py`
- **NS-R017 scan-type classification**, with the flags that decided the classification - `test_scan_class.py`
- **NS-R018 file-transfer detection** and **NS-R019 authentication-protocol anomalies** - `test_file_transfer_auth.py`
- **NS-R020 device behaviour drift** from a stored per-host baseline - `test_device_drift.py`
- **NS-R012 beacon periodicity** (interval regularity, not just volume) - `test_periodicity_dns.py`
- **NS-R013 DNS tunnelling**, judged by name shape and volume together - `test_periodicity_dns.py`
- **NS-R023 ICMP tunnelling**, judged by payload size and cadence together - `test_icmp_tunnel.py`
- **NS-R024 UDP reflection and amplification**, reported as two directions (reflector abused, victim targeted) - `test_amplification.py`
- **NS-R025 rogue DHCP server** (transaction conflict or a known-servers list) and **NS-R026 DHCP starvation / rapid lease change / NAK burst** - `test_dhcp_anomaly.py`
- **NS-R022 cloud instance metadata access** - `test_cloud_metadata_rule.py`
- **An explicit ATT&CK mapping decision for every shipped rule**, including rules deliberately left unmapped - `test_mitre.py`
- **Declared rule dependencies**, evaluated in dependency order, with an impossible declaration failing loudly - `test_rule_dependencies.py`
- **Suppressions with a reason, an author and an expiry that ends them by itself** - `test_suppressions.py`
- **A rule dry-run against stored captures** that provably writes nothing - `test_dryrun.py`
- **Threshold profiles per environment**, with one explicit default - `test_threshold_profiles.py`
- **Analyst marks on findings**, and a quality report split into "was it real" and "was it useful" - `test_finding_marks.py`
- **A versioned regression corpus**, checked in CI so a rule change that breaks an old case fails - `test_corpus.py`
- **A rule regression harness and signed evidence packs**, plus the evaluation page - `test_regression_evidence.py`
- **Evidence packs contain only the flows that support the finding**, and say how they were selected, with a fallback that never leaves a pack empty - `test_regression_evidence.py`
- **Per-rule timing per capture, with a budget that flags an outlier** (a measurement, not a benchmark) - `test_rule_budget.py`

## Ingest and capture sources

- **A source declares what it carries, and a rule says what it needs**: a rule is skipped with the reason recorded rather than evaluated on empty data - `test_flow_only_source.py`, `test_eve_flows.py`
- **Suricata EVE flows as a capture source**, with every line accounted for (parsed, skipped, refused) - `test_flow_import.py`
- **Zeek conn.log as a capture source**, with the column order read from its own header - `test_zeek_flows.py`, `test_flow_import.py`
- **NetFlow v5** parsed onto the flow model, with the exporter's clock read correctly (partial: v5 only at that commit, extended below) - `test_netflow.py`
- **A NetFlow listener**, treated as the unauthenticated UDP port it is (bounded, rate-limited, refusing what it cannot parse) - `test_netflow_collector.py`
- **NetFlow v9 and IPFIX**: templates are state, so the template cache is bounded and the refusals are counted - `test_netflow_templates.py`, `test_netflow.py`
- **Syslog ingest**: a bounded UDP listener that parses RFC 5424 and RFC 3164 and stores what it accepts - `test_syslog_ingest.py`
- **A syslog message cannot forge a second event or a field a consumer trusts** - `test_syslog_ingest.py`
- **Syslog correlation**: stored events are correlated with a capture and scored as findings - `test_syslog_correlation.py`
- **Incremental analysis of a growing capture** instead of re-reading it from the start - `test_incremental_analysis.py`
- **Bounded flow retention**, reporting exactly what the bound dropped and when - `test_flow_retention.py`
- **Sensor health**: a feed's state comes from when data last arrived, not from a counter - `test_sensor_health.py`

## Analyst workflow

- **Asset inventory** with first/last seen and ownership tagging - `test_assets.py`
- **A case view**: one incident as an ordered narrative with its sources and a Markdown export - `test_case_file.py`
- **A triage queue** with assignee, status and time-boxed suppression - `test_triage.py`
- **SLA response targets per severity**, with a deadline that cannot be extended - `test_sla_timers.py`
- **Escalation steps**, and "nobody answered" as a state with a recorded chain - `test_escalation.py`
- **Bulk actions over an explicit selection**, audited per item - `test_bulk_actions.py`
- **Merge and split incidents without losing anything**: a link that can be undone, a move that is recorded - `test_incident_merge_split.py`
- **A merged member's findings are in the case view**, attributed to the incident they belong to - `test_incident_merge_split.py`
- **One search across findings, incidents, notes and indicators**, with the query taken literally - `test_search.py`
- **Saved investigations**: a query and the scope it was saved in, reporting drift instead of quietly changing - `test_investigations.py`
- **Hunts**: one new indicator across every stored capture, with the hits and the coverage achieved - `test_hunts.py`
- **Entity timeline**: one host across every capture, on one axis - `test_entity_timeline.py`
- **Flow pivot**: any field in a flow is a pivot into the flows that share it - `test_flow_pivot.py`
- **Interoperability exports**: Sigma, STIX 2.1 and syslog/CEF - `test_interop.py`
- **TAXII 2.1 intel pull and Jira/Slack/webhook ticketing hand-off** - `test_integrations.py`
- **OpenSearch export** of findings and incidents with stable ids, and a partial export that cannot look like success - `test_opensearch_export.py`
- **Pagination on every list**: a page size above the cap is refused, not clamped, and the gate comes from the route registry - `test_pagination.py`
- **Deep links** that open the entity, with a copy-link control that works off localhost - `test_deep_links.py`
- **A first-run setup page** that reports state instead of assuming it - `test_setup_wizard.py`
- **A cancel that reports whether the work stopped**, proven by checking the work, not the response code - `test_analysis_cancel.py`
- **Every error carries the request id an admin can search for**, with an error reference page - `test_error_reference.py`, `test_api.py`
- **Sensor health on the dashboard**, above the tiles it invalidates - `test_frontend_e2e.py`

## Operations and reliability

- **Request ids on every response, JSON structured logs, Prometheus metrics and an admin diagnostics bundle** - `test_observability.py`
- **An append-only audit log with before/after values**, a filterable audit API and an Audit Log page - `test_audit.py`
- **A durable analysis queue** with leased claims, resume after restart and backpressure - `test_queue.py`
- **Queue depth as a labelled metric series**, an oldest-wait gauge, and a replay command for failed jobs - `test_queue.py`
- **A numbered migration runner** with a per-migration record - `test_migrations.py`
- **Project export and import**, a retention dry-run that reports before it deletes, and a tested restore command - `test_data_lifecycle.py`
- **Per-class retention policies** with a per-class dry run - `test_retention_classes.py`
- **A scheduled retention job on a timer**, off unless configured - `test_retention_schedule.py`
- **Exports redacted by default**, with a recorded opt-out - `test_export_redaction.py`
- **Redaction across reports and evidence packs**, asserted on the fields that carry identifiers - `test_export_redaction_formats.py`
- **A hardened systemd unit, Kubernetes manifests, a one-command install, an upgrade that backs up and rolls back, and a verified backup tool** - `test_deploy_assets.py`
- **An offline bundle and an installer that proves itself with the network removed** - `test_offline_install.py`
- **The work that happens with no request in flight has tests**, and a runner that could not restart is fixed - `test_daemons.py`
- **A Grafana dashboard for the shipped metrics**, gated against the live endpoint - `test_dashboard.py`
- **An index review measured with query plans rather than a stopwatch** (and it says so: a plan is not a latency benchmark) - `test_query_plans.py`
- **Container assets checked against the code** - `test_container_assets.py` (partial, see the end of this file)
- **Reverse-proxy examples with TLS** for nginx, Caddy and Traefik, checked against the app - `test_reverse_proxy_assets.py` (partial, see the end of this file)
- **The escalation sweep runs on a timer**, and the sweep looks only at incidents that need it - `test_escalation_schedule.py`

## Quality gates

- **A CI workflow, pinned dev dependencies, and a coverage gate that needs no third-party package** - `test_ci_assets.py`
- **Coverage measured in chunks and merged**, because the traced full suite does not fit one run - `test_ci_assets.py`
- **Measured whole-suite coverage at 59.4%**, with the CI threshold set to 57% - `test_ci_assets.py`
- **A generated SBOM, a changelog and a versioning policy** - `test_sbom_and_versioning.py`
- **Load tests with published numbers, measured on this machine** (and labelled as such) - `test_load_script.py`
- **A fuzz harness for the capture readers**, with a measured campaign - `test_fuzz_pcap.py`
- **A dependency vulnerability gate**, recorded and checked in CI - `test_dependency_gate.py`
- **Every skip reason printed in CI**, and an attempt to grant CAP_NET_RAW so the live tests run instead of skipping - `test_ci_assets.py`
- **The roadmap is gated**: 200 numbered items with no gaps, every done item naming a test file that exists and holds a test, every partial saying what is missing, and no marker naming a commit - `test_roadmap.py`

## Documentation

- **An operator runbook, a threat model, an admin guide and an upgrade guide**, written against the code - `test_docs_set.py`
- **LIMITATIONS and SECURITY tied to the route registry**, with the two blanket denials they still carried removed - `test_docs_set.py`
- **Every "not built" claim in LIMITATIONS checkable against the code** - `test_docs_set.py`
- **The threat model's in-process lockout gap stated explicitly** rather than implied - `test_docs_set.py`
- **A 200-item roadmap** grouped by area, with priority and effort - `test_roadmap.py`
- **Detection rule reference** (DETECTION_RULES.md) with each rule's logic, parameters, who may change them and limitations - `test_docs_set.py`
- **A route-registry gate on the sign-in page and the docs**, so a documented route that does not exist fails the suite - `test_docs_set.py`

## Corrections and housekeeping (not features)

- **The rule-card locator in the browser test matched any mention of a rule id**; it now matches the rule heading - `test_frontend_e2e.py`
- **Two browser tests failed because of project membership**, and the empty state was lying about it - `test_frontend_auth_e2e.py`
- **An intermittent pivot browser test fixed at its root** - `test_frontend_e2e.py`
- **Generated load-test captures kept out of the repository** - `test_load_script.py`
- **lxml pinned as a runtime dependency** and the OSV audit re-recorded, so the SAML verifier stops being a test-only extra - `test_saml_verification.py`
- **The roadmap marker format changed** from a commit hash to the test that proves the item - `test_roadmap.py`

## The three partial items, with the command that finishes each

**#116 - Dockerfile and compose for the full stack.** `backend/Dockerfile`, `frontend/Dockerfile` and the root compose file, health check and entrypoint are
written and checked against the code (the compose file names the same variables and ports the app reads; the health check
hits a route that exists in the registry). No image was built and no container was run, because there is no Docker daemon
here. On a machine with Docker:

```
docker compose build && docker compose up -d
curl -fsS http://127.0.0.1:8080/api/v1/health
```

**#123 - Reverse-proxy examples with TLS.** Three configurations (nginx, Caddy, Traefik) are written and checked against
the app: the upstream port, the forwarded headers the app reads, the security headers and the TLS settings. Caddy was
loaded by a real server on 2026-12-29 (v2.11.9, unprivileged uid 1000, the app behind it on :8443): TLS with a generated
certificate and HTTP/2, the security headers, `request_body max_size` and a forged `X-Forwarded-For` overwritten by the
proxy were all observed with `curl`; the plain-HTTP redirect could not be proven because it needs port 80. nginx and
Traefik were not loaded here. On a machine with those programs:

```
nginx -t -c deploy/reverse-proxy/nginx.conf
caddy validate --config deploy/reverse-proxy/Caddyfile
traefik --configFile deploy/reverse-proxy/traefik.yml
```

**#188 - Install guide for three environments.** The native install path is verified only as far as the runtime: the
offline bundle installs into a fresh virtualenv inside `unshare -rn` and the installed package imports
(`backend/tests/test_offline_install.py`). `install.sh` itself was syntax-checked and run with `--dry-run`; the service
user, the systemd unit and starting the service were never executed here, so treat the first real run of `install.sh`
as the test of those steps. The Docker and Kubernetes paths were executed by the owner on 2026-12-29, but not in the build environment and not
by the suite:

```
docker compose up -d && kubectl apply -f deploy/kubernetes/netshield.yaml
```
