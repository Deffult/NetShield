# Changelog

All notable changes to NetShield. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning
follows [docs/VERSIONING.md](docs/VERSIONING.md).

## [1.0.0] - 2026-12-29

First complete build. Everything below is the state of this release, not a plan.

### Added
- Detection, investigation and output as one product: 29 rules across 16 families, incidents with visible risk and
  confidence, triage with SLA and escalation, case view, entity timeline, flow pivots and retro-hunts, JSON/HTML
  reports, CEF and JSONL, OpenSearch, Sigma and STIX 2.1, HMAC webhooks and TAXII 2.1.
- Ingest from PCAP/PCAPNG, authorised live capture, Suricata eve.json, Zeek conn.log, NetFlow v5/v9, IPFIX and syslog.
- Identity and access: local accounts, OIDC, SAML 2.0 and LDAP group import, three roles enforced on every route,
  TOTP two-step verification, scoped API tokens, encryption at rest for stored secrets.

### Changed
- CI reaches the test suite for the first time: the dependency pins install, `ruff` is clean, and the type check is a
  gate. Every workflow run before this release failed before the tests started.
- `make install` installs the runtime set as well as the development set, so a clean checkout can actually run.

### Fixed
- A SAML assertion signed by a non-RSA certificate raised a TypeError and returned 500; it is now skipped like any
  other certificate that does not verify, and the sign-in ends in a clean refusal.
- The secret-scanner corpus fixture `key.pem` was excluded by the `*.pem` ignore rule, so the scanner test could not
  find it.

## [Unreleased]

### Added
- Every list route pages and refuses a page size above the cap rather than clamping it: the IOC feed list and the
  detection rule list now page like the rest, the TLS fingerprint inventory reads under a stated row cap and says
  when the answer is partial, and a test walks the route registry so a new list handler cannot be added without
  appearing in the audit.
- The migration runner refuses a database it cannot follow: one migrated by a newer build (a version the code
  does not have) or one whose recorded migrations are not the first N in order (a removed migration or an edited
  record). It names both versions, says what to do, and changes nothing - an older binary running against a newer
  schema is how data gets written in a shape the newer build cannot read.
- Start-up configuration validation: every unsafe or nonsensical setting is collected and reported at once, so
  an operator fixes a configuration in one pass instead of one restart per typo. Refused: authentication off on a
  reachable address, a half-configured TLS pair, public metrics on a reachable address, an out-of-range port or
  session lifetime, an unknown log format, and zero or negative limits. Plain HTTP on a reachable address starts but
  is logged as a warning that names the risk, because terminating TLS in front is a legitimate deployment.
- Session hardening tests: the session cookie's HttpOnly, SameSite=Strict, Path and Max-Age flags are asserted on
  the rendered Set-Cookie header, Secure is asserted when the operator says a proxy terminates TLS, a session id the
  caller chose is proved never to be adopted (fixation), each sign-in mints a new session, logout clears the cookie
  and kills only that session, and a session id in a query string is refused.
### Changed
- Every limitation that names an absent capability now carries a machine-checkable key in docs/LIMITATIONS.md, with the
  routes and modules that would exist if it were built. `backend/tests/test_docs_set.py` fails the build if any of them
  does exist, or if a claim is not visible in the page's own prose. Four times a page denied something that had shipped;
  the claims are now data rather than sentences.

### Added
- NetFlow v9 and IPFIX: the collector decodes template-based flow records per exporter and per source id, with a
  bounded, expiring template cache, a refusal (counted) for data whose template has not arrived, unknown fields
  skipped by their declared length, IPFIX absolute timestamps and v9 uptime-relative ones, and the sampling interval
  recorded on the flow rather than multiplied into its counts.
- Syslog events are correlated with a capture and scored: `POST /api/v1/captures/{id}/syslog-alerts` imports the
  stored events whose header timestamp falls in the capture's window and re-analyzes, and rule `NS-X003` turns them
  into findings alongside Suricata's and Zeek's, so they carry a risk score and join incidents. Migration 28 adds the
  event timestamp and widens the alerts table to accept the source.
- Syslog ingest stores every field on one line with control characters removed, so a message cannot look like two
  events or forge a field a consumer trusts, and counts the messages it had to change. The host field is the parsed
  header and nothing else; syslog cannot verify it, which LIMITATIONS states.
- Syslog ingest: a bounded UDP listener that parses RFC 5424 and RFC 3164 messages into a searchable table,
  refusing anything that is not syslog, dropping an oversized datagram before it is parsed, truncating a long message
  and keeping its original length, and counting every refusal and drop. Off until an administrator enables it, and
  audited with the previous state. Not yet correlated with a capture or scored as alerts.
- SAML 2.0 sign-in: SP metadata, an AuthnRequest over the HTTP-Redirect binding, and an assertion consumer
  service, with a single-use request store claimed atomically, a browser-binding cookie, an explicit group-to-role
  map defaulting to viewer, and the assertion verifier in front of all of it. Single logout, IdP-initiated sign-in,
  encrypted assertions and account linking are not built and are named in docs/LIMITATIONS.md.
- `lxml` pinned as a runtime dependency and the OSV audit record re-made against all ten pins, so the SAML verifier's
  canonical XML is a supported dependency rather than a test-only extra; the verifier's tests now fail instead of
  skipping when it is missing.
- SAML 2.0 assertion verifier (not wired to a sign-in flow yet): signature wrapping, signature exclusion, XXE and DOCTYPE,
  comment truncation, algorithm downgrade, audience, recipient and expiry are all refused with their own tests.
- LDAP/AD group sync: directory groups mapped onto project membership through an explicit map with viewer as the
  default, a departed user losing directory-granted access on the next run, a failed run changing nothing, a bind
  credential sealed at rest and never returned, and a minimal LDAP v3 client written in the repository because an
  offline install cannot fetch a directory library.
- Flow pivots: every field in a flow is a way into the other flows that share it - the addresses in the table, and every
  field in the flow drawer. `GET /flows/pivotable` serves the fields and the parameter each one filters with, and the
  flow list gained a `src_port` filter so the advertised list is true.
- Entity timeline (`/timeline/{ip}`): one address across every capture the caller can read - flows, findings and
  incidents merged onto one time axis, with the asset record as context, paged, scoped by membership, and a page to
  read it on. The entity is an address, not a person, and the note on the response says so.
- The roadmap marks every closed item with the test file that proves it, and a test keeps those markers honest: a marker naming a file that does not exist or holds no test, a partial that does not say what is missing, or a numbering gap fails the build. The proof is a path rather than a commit id because a hash means nothing in a repository it was not created in.
- Project membership with roles and per-project scoping of captures, findings and incidents (`project_members`).
- Sessions: list and revoke, sign out everywhere, account lockout after repeated failures.
- Encryption at rest for stored secrets (AES-256-GCM, `enc:v1:`), with a re-seal path and a key-file fallback.
- Rate limiting for reads and writes, configurable per deployment.
- Deployment assets: systemd unit, Kubernetes manifest, install and upgrade scripts, backup script.
- Project export and import bundles, plus a restore script.
- Request-scoped logging with request ids, Prometheus metrics and a diagnostics bundle.
- Append-only audit log with before/after values, a filterable audit API and an Audit Log page.
- Durable analysis queue: leased claims, heartbeat, resume after restart, backpressure, replay of failed jobs,
  and queue depth and oldest-wait metrics.
- Numbered migration runner with a per-migration record and drift detection.
- Per-class retention policies (captures, findings, audit, reports) with a dry run, and a scheduled retention job.
- SSO account linking is off by default and requires an admin to enable it plus a verified email that matches the
  local account exactly, so a matching username at the IdP cannot take over an existing account.
- Single sign-on through one OpenID Connect provider: authorization-code flow with PKCE, single-use state bound to
  the browser, ID-token verification against the provider's JWKS, and roles from an explicit claim map (default
  viewer, never admin). `docs/ADMIN_GUIDE.md` lists what it refuses; interop with a real IdP is untested.
- Secret scanning in CI with a two-sided corpus: strings it must catch and strings it must not flag, findings that
  never echo the value, and an explicit per-line allowlist marker (`docs/SECRET_SCANNING.md`).
- Dependency vulnerability gate: every pinned dependency is checked against OSV advisories, the verdict is recorded
  in `docs/dependency-audit.json`, and CI fails when the pins and the record disagree or an advisory applies
  (`docs/DEPENDENCIES.md`). Recording the first time caught a real advisory in the pinned pytest and it was bumped.
- Detection regression corpus: versioned captures with the findings each must produce and why, checked in CI so a
  rule or threshold change that blinds a rule or makes it noisy fails by name (`docs/CORPUS.md`).
- Analyst marks on findings (benign or confirmed, with a reason) and a detection-quality report that keeps the
  detector's raw counts separate from the marked view.
- Bulk actions on the triage queue (assign, status, suppress, tag) with an audit entry per item.
- Threshold profiles per environment with an explicit default, and time-boxed suppressions with a reason.
- Response targets per severity with a deadline computed once from the incident's own start, so a missed run or a
  clock jump cannot extend it; acknowledging meets the target, closing does not.
- Escalation steps per severity, fired by a timer inside the process (`escalation_sweep_seconds`, default 60) rather
  than by someone opening the board: each step claimed once before delivery, `unanswered` as a state the system
  reaches by itself, and the chain of who was paged and when kept as the record.
- Zeek `conn.log` on the same path, reading the column order from the log's own `#fields` header: a file without one is
  refused with `missing_header` rather than guessed at, because a wrong guess mislabels every column silently.
- Suricata EVE flows as a capture source (`POST /captures/import-flows`): flows with `origin=suricata`, traffic buckets
  from the sensor's counters, and every line accounted for - records that cannot be mapped are kept with a reason and
  reported by count rather than dropped. Rules that need packets, payload, DNS or TLS declare it and are skipped with a
  reason (`stats.rule_coverage`), and rules that can only partly check mark their findings.
- OpenSearch/Elasticsearch export (`POST /export/opensearch`): findings and incidents as bulk documents with stable ids
  (`finding:<id>`, `incident:<id>`) so a re-run rewrites rather than duplicates, a served index mapping, dry run by
  default, and per-item results - a partial export comes back as a failure with written/failed counts, never as a 200.
- Air-gapped install: `scripts/offline_bundle.py` builds a bundle (application, wheelhouse, per-file checksum manifest)
  and refuses to build when a pinned requirement has no wheel; `scripts/install-offline.sh` verifies the bundle, checks the
  wheelhouse before creating anything, and installs with `pip --no-index`. Tested inside a network namespace with no route.
- One search across findings, incidents, analyst notes and indicators (`GET /search`): project-scoped by membership,
  explainable ranking, per-kind counts and snippets, and a literal query - `%` and `_` are escaped rather than acting as
  wildcards.
- Saved investigations (`/investigations`): a named search that stores the query and the project scope resolved when it
  was saved, plus the items pinned to it. Opening one replays the saved query against the saved scope and reports drift -
  a project the reader lost, a pin that was deleted - instead of silently returning something different.
- Incident merge and split (`/incidents/{id}/merge`, `/incidents/{id}/split`): a merge is a link that moves nothing and can
  be undone, a split moves findings with each move recorded under a `split_id` and an undo that restores them, and both
  refuse rather than half-apply - every precondition is checked before the first write.
- The case view and its Markdown export include a merged member's findings and notes, attributed to the incident they
  belong to, with counts that keep own and merged findings apart - a merged incident does not look emptier than it is.
- NetFlow listener (`/netflow/collector`, `/netflow/flush`): off by default, bound where an admin says, an oversized datagram
  refused before parsing, a bounded queue with visible drop counters, failures logged and counted rather than fatal, and a
  flush that turns what arrived into a capture analysed through the flow-only path.
- NetFlow v5 parsing onto the flow model, with the exporter's uptime clock converted to absolute time, the flags read as
  the only connection state a record can honestly report, and v9/IPFIX refused by version instead of misread. The UDP
  collector and the ingest endpoint are **not built yet**; `netflow` and `sflow` are valid capture sources in the schema.
- Sensor health (`/sensor-health`): each continuous feed's state from when data last arrived rather than from a counter
  being zero, with `never_started` kept apart from `stale`, one alert per transition into stale on the notification
  channels, stored state so a restart does not forget a silent feed, the same summary inside `/overview`, and a
  Sensor health panel on the Overview page that shows the state before the tiles.
- Retro-hunts (`/hunts`): an indicator (an address or an octet-aligned network) walked across every stored capture in the
  background, with stored progress so a restart resumes, coverage reported (`captures_total` vs `captures_done`), and hits
  that point at the flow which matched instead of manufacturing findings. Domain and non-octet ranges are refused at
  creation rather than approximated at run time.
- CI workflow, pinned development dependencies, a dependency-free coverage gate, and this changelog with a
  versioning policy.

## [0.1.0]
- Initial application: capture upload and live capture, detection rules, correlation into incidents, investigation
  notes, reports, triage, indicators and rule management, and a browser client.
