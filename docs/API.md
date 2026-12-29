# NetShield REST API (v1.0.0)

Generated from the route registry by `scripts/make_reference_docs.py`. The same data is served live at `/api/v1/openapi.json` and `/api/v1/docs`.

Base path: `/api/v1`. Bodies are JSON unless noted. Every endpoint except those marked `public` requires sign-in: a browser session cookie (state-changing requests then also need the header `X-NetShield-CSRF: 1`) or `Authorization: Bearer <token>` from `POST /auth/login`. The *Role* column is the minimum role: viewer < analyst < admin (see SECURITY.md). The schema and docs pages (`/api/v1/openapi.json`, `/api/v1/docs`) are public.

## Conventions

- **Errors** always use one schema: `{"error": {"code": "...", "message": "...", "details": ..., "request_id": "..."}}`. `request_id` is the same id the response carries in `X-Request-Id` and the JSON log line carries in `request_id`, so a user who reports a failure can quote it and an admin can `grep` the server log for it. It is present on every error raised inside a request and absent when there is no request to name (a background job building an error, a CLI). Codes seen: `validation_error` (422), `not_found` (404), `conflict` (409), `payload_too_large` (413), `invalid_capture` (422), `capture_error` (409), `bad_multipart` (400), `internal_error` (500), `unauthenticated` (401), `invalid_credentials` (401), `too_many_attempts` (429, with `Retry-After`), `forbidden` (403), `csrf_check_failed` (403), `password_change_required` (403).
- **Pagination**: list endpoints take `page` (from 1) and `page_size` (1-200) and return `{items, total, page, page_size, pages}`.
- **Sorting**: `sort` (whitelisted per endpoint, anything else is a 422) and `order` (`asc`|`desc`). SQL is always parameterised.
- **Times** are epoch seconds (UTC, float).
- **Heuristic scores**: `risk_score` and `confidence_score` are 0-100 heuristics, not probabilities, and always come with a `score_breakdown`.

### List filters and sort keys

| Endpoint | Filters | `sort` keys |
|---|---|---|
| `GET /captures` | `project_id`, `status`, `source` (pcap/live) | created, name, packets, status |
| `GET /flows` | `capture_id`, `project_id`, `proto`, `src_ip`, `dst_ip`, `dst_port`, `state`, `app_proto`, `ip` (src or dst), `port`, `q` (text), `time_from`, `time_to` | time, bytes, packets, src, dst, dport, proto, duration |
| `GET /devices` | `capture_id`, `project_id`, `scope` | ip, bytes_out, bytes_in, packets, last_seen |
| `GET /findings` | `capture_id`, `project_id`, `rule_id`, `severity`, `src_ip`, `incident_id`, `min_risk` | time, risk, confidence, severity, rule |
| `GET /incidents` | `capture_id`, `project_id`, `status`, `severity`, `category` | time, risk, confidence, severity, status, updated |
| `GET /reports` | - | created |

### Main request bodies

- `POST /projects`, `PATCH /projects/{id}`: `{name, description}`
- `POST /captures/upload`: `multipart/form-data` with `file` (required), `project_id`, `auto_analyze` (default true). Size-limited, magic-byte validated, stored under a server-generated name.
- `POST /captures/live/start`: `{interface, authorized: true, capture_filter?, name?, max_seconds?, max_packets?, project_id?}`. `authorized` must be `true`.
- `POST /captures/live/stop`: `{capture_id}`
- `PATCH /incidents/{id}`: `{status: new|investigating|resolved|closed}`; `POST /incidents/{id}/notes`: `{body, author?}` (with sign-in on, the author is always the signed-in user and `author` is ignored)
- `POST /auth/login`: `{username, password}` returns `{token, role, must_change, expires_in}` and sets the cookie; `POST /auth/change-password`: `{current_password, new_password}`; `GET|POST /users`, `PATCH|DELETE /users/{id}`: admin only (`{username, password, role}` / `{role?, enabled?, password?}`)
- `PATCH /detection-rules/{id}`: `{enabled?, severity?, params?, reset_params?}`; unknown or out-of-range params are rejected with 422.
- `POST /reports`: `{capture_id | incident_id, format: json|html}`; download with `GET /reports/{id}/download` (add `?inline=1` to view HTML in the browser).
- `PATCH /settings`: `{live_max_seconds?, live_max_packets?, retention_days?}`; `POST /maintenance/purge`; `GET|DELETE /baselines` (`?device_ip=` to reset one device).

## Endpoints

| Method | Path | Summary | Tag | Role |
|---|---|---|---|---|
| POST | `/api/v1/analysis/{capture_id}/start` | Start (or re-run) analysis of a capture | Analysis | analyst |
| GET | `/api/v1/analysis/{job_id}` | Get analysis job status | Analysis | viewer |
| POST | `/api/v1/analysis/{job_id}/cancel` | Cancel a queued or running job | Analysis | analyst |
| POST | `/api/v1/analysis/{job_id}/replay` | Put a failed job back in the queue with a fresh attempt count | Analysis | analyst |
| GET | `/api/v1/assets` | Asset inventory: internal addresses with first/last seen, MACs, ownership and tags | Assets | viewer |
| POST | `/api/v1/assets/sync` | Rebuild the asset inventory from the analysed captures (annotations are kept) | Assets | analyst |
| GET | `/api/v1/assets/{ip}` | One asset with its findings and incidents | Assets | viewer |
| PATCH | `/api/v1/assets/{ip}` | Set the owner, tags, criticality or notes of an asset | Assets | analyst |
| GET | `/api/v1/audit` | Audit log: every state-changing action with actor, time, target and the prior value where one applies | System | analyst |
| GET | `/api/v1/audit-logs` | Administrative audit log | System | admin |
| GET | `/api/v1/audit/actions` | The distinct audit actions recorded on this instance, with counts | System | analyst |
| POST | `/api/v1/auth/change-password` | Change your own password (other sessions are signed out) | Auth | viewer |
| POST | `/api/v1/auth/login` | Sign in (sets an HttpOnly session cookie and returns a bearer token for API clients) | Auth | public |
| POST | `/api/v1/auth/logout` | Sign out (invalidates the session) | Auth | viewer |
| POST | `/api/v1/auth/logout-all` | Sign out everywhere: revoke every session of this account (optionally keeping this one) | Auth | viewer |
| GET | `/api/v1/auth/me` | Current user (401 when signed out; auth_enabled=false in single-user local mode) | Auth | viewer |
| GET | `/api/v1/auth/mfa` | Whether MFA is enabled for the current user and how many recovery codes remain | Auth | viewer |
| POST | `/api/v1/auth/mfa/disable` | Disable MFA (needs the password and a current code or recovery code) | Auth | viewer |
| POST | `/api/v1/auth/mfa/enable` | Confirm enrolment with a code; returns single-use recovery codes (shown once) | Auth | viewer |
| POST | `/api/v1/auth/mfa/setup` | Start TOTP enrolment: returns the secret and an otpauth:// URI (not active until confirmed) | Auth | viewer |
| GET | `/api/v1/auth/oidc/callback` | Finish a single sign-on attempt: exchanges the code, verifies the ID token, starts a session | Auth | public |
| GET | `/api/v1/auth/oidc/provider` | Whether single sign-on is configured, and what a sign-in page needs to start it (no secret) | Auth | public |
| PUT | `/api/v1/auth/oidc/provider` | Configure the OpenID Connect provider (fetches and stores its JWKS) | Auth | admin |
| DELETE | `/api/v1/auth/oidc/provider` | Remove the OpenID Connect provider and any pending sign-in attempts | Auth | admin |
| POST | `/api/v1/auth/oidc/start` | Start a single sign-on attempt: returns the provider URL and sets the browser binding cookie | Auth | public |
| GET | `/api/v1/auth/sessions` | Active sessions of this account: address, creation, last use, and which one is current | Auth | viewer |
| DELETE | `/api/v1/auth/sessions/{session_id}` | Revoke one of this account's sessions by its short id | Auth | viewer |
| GET | `/api/v1/auth/tokens` | List your API tokens (never the secret; an admin sees every token) | Auth | viewer |
| POST | `/api/v1/auth/tokens` | Create a scoped API token; the secret is returned once and cannot be shown again | Auth | analyst |
| DELETE | `/api/v1/auth/tokens/{id}` | Revoke an API token; it stops working on the next request | Auth | analyst |
| GET | `/api/v1/baselines` | Per-device behavioural baseline summary for a project | Baselines | viewer |
| DELETE | `/api/v1/baselines` | Reset behavioural baselines (all devices in a project, or one with ?device_ip=) | Baselines | admin |
| GET | `/api/v1/captures` | List capture sessions in the projects this account may read | Captures | viewer |
| POST | `/api/v1/captures/import-flows` | Import flow records (Suricata eve.json or Zeek conn.log) as a capture source, without a PCAP | Captures | analyst |
| GET | `/api/v1/captures/interfaces` | List network interfaces and capture permission | Captures | viewer |
| POST | `/api/v1/captures/live/start` | Start an authorised live capture (separate privileged helper process) | Captures | admin |
| POST | `/api/v1/captures/live/stop` | Stop a live capture (graceful) and analyse it through the standard pipeline | Captures | admin |
| POST | `/api/v1/captures/upload` | Upload a PCAP/PCAPNG file (multipart: file, project_id, auto_analyze) | Captures | analyst |
| GET | `/api/v1/captures/{id}` | Get capture session | Captures | viewer |
| DELETE | `/api/v1/captures/{id}` | Delete a capture session, its file and derived data | Captures | admin |
| POST | `/api/v1/captures/{id}/external-alerts` | Import Suricata eve.json or Zeek notice/intel log alerts for a capture, then re-analyze it (analyst) | Detection | analyst |
| GET | `/api/v1/captures/{id}/external-alerts` | Summary of imported external alerts for a capture | Detection | viewer |
| DELETE | `/api/v1/captures/{id}/external-alerts` | Remove imported external alerts for a capture (admin); optional ?source=suricata\|zeek. Re-analyzes the capture. | Detection | admin |
| GET | `/api/v1/captures/{id}/statistics` | Capture statistics (protocols, traffic over time, parser diagnostics) | Captures | viewer |
| GET | `/api/v1/cases` | Incidents that can be opened as a case, newest and riskiest first | Case | viewer |
| GET | `/api/v1/cases/{id}` | One case: incident, findings and every event in time order with its source | Case | viewer |
| GET | `/api/v1/cases/{id}/export` | The case as a Markdown document (timeline, summary, next steps, limits) | Case | viewer |
| GET | `/api/v1/detection-dependencies` | Declared rule dependencies: which rule's findings require or are explained by another's, and why | Detection | viewer |
| GET | `/api/v1/detection-quality` | Detection quality: raw counts per rule, and the analyst-marked view reported separately with the marks used | Detection | viewer |
| GET | `/api/v1/detection-rules` | List detection rules with their parameters | Detection | viewer |
| PATCH | `/api/v1/detection-rules/{id}` | Enable/disable a rule or change its severity/thresholds | Detection | admin |
| POST | `/api/v1/detection-rules/{id}/dry-run` | Evaluate a rule against stored captures and report hits without writing anything | Detection | analyst |
| GET | `/api/v1/devices` | List observed devices | Traffic | viewer |
| GET | `/api/v1/devices/{id}` | Device detail with related flows, findings and incidents | Traffic | viewer |
| GET | `/api/v1/directory` | The directory sync: its configuration (credential masked), its last run and the memberships it grants | Security | admin |
| PATCH | `/api/v1/directory` | Configure the LDAP group sync: url, bind, the group-to-role map and how often it runs (admin) | Security | admin |
| POST | `/api/v1/directory/sync` | Read the directory now and apply the group mapping; a run that fails changes nothing | Security | admin |
| GET | `/api/v1/drift` | Behaviour drift events across captures | Behaviour | viewer |
| GET | `/api/v1/escalation/incidents/{id}` | One incident's escalation state and the chain of who was paged and when | Triage | viewer |
| GET | `/api/v1/escalation/policies` | Escalation steps per severity: how long before each channel is paged | Triage | viewer |
| PUT | `/api/v1/escalation/policies` | Replace the escalation steps (all of them, in one decision) | Triage | admin |
| POST | `/api/v1/escalation/sweep` | Fire every escalation step that is due and has not fired, recording each outcome | Triage | analyst |
| GET | `/api/v1/escalation/unanswered` | Incidents where nobody answered, with the chain that shows who was paged | Triage | viewer |
| GET | `/api/v1/evaluation/latest` | The recorded evaluation run: corpus, device-level result, per-rule recall and the nine evasion probes | Detection | viewer |
| POST | `/api/v1/evidence/verify` | Verify an evidence pack's signature against this install's key | Detection | analyst |
| GET | `/api/v1/export/events` | Download findings and/or incidents as CEF or JSON lines for a SIEM (filters: capture_id, project_id, min_risk, kind, format) | Export | viewer |
| POST | `/api/v1/export/opensearch` | Export findings and incidents to an OpenSearch/Elasticsearch index, with stable document ids and per-item results | Export | analyst |
| GET | `/api/v1/export/sigma` | Sigma rules generated from the shipped detections (format=json lists them with notes) | Export | viewer |
| GET | `/api/v1/export/stix` | STIX 2.1 bundle of findings, incidents and indicators (deterministic ids) | Export | viewer |
| GET | `/api/v1/export/syslog` | Findings and incidents as RFC 5424 syslog with CEF payloads (download, or send=1 to forward) | Export | viewer |
| GET | `/api/v1/finding-marks` | Analyst marks on findings: benign or confirmed, with reason and author | Detection | viewer |
| POST | `/api/v1/finding-marks` | Mark a finding benign or confirmed, with a reason; the rule comes from the finding | Detection | analyst |
| DELETE | `/api/v1/finding-marks/{id}` | Revoke a mark; the row stays as history and stops applying | Detection | analyst |
| GET | `/api/v1/findings` | List findings | Detection | viewer |
| GET | `/api/v1/findings/{id}` | Get finding with evidence and score breakdown | Detection | viewer |
| GET | `/api/v1/findings/{id}/evidence-pack` | Signed evidence pack for one finding: rule, parameters, flows, capture hash, HMAC | Detection | viewer |
| GET | `/api/v1/flows` | List flows (filter, search, sort, paginate) | Traffic | viewer |
| GET | `/api/v1/flows/pivotable` | The flow fields a pivot can filter on, with the query parameter each one uses | Traffic | viewer |
| GET | `/api/v1/flows/{id}` | Get flow details (with related findings) | Traffic | viewer |
| GET | `/api/v1/health` | Liveness probe | System | public |
| POST | `/api/v1/hunts` | Hunt a new indicator (an address or a /8, /16, /24 network) across every stored capture, in the background | Search | analyst |
| GET | `/api/v1/hunts` | The hunts this account may see, newest first, with their progress and hit counts | Search | viewer |
| GET | `/api/v1/hunts/{id}` | One hunt: its progress, its hits, and whether it has finished | Search | viewer |
| GET | `/api/v1/incidents` | List incidents | Incidents | viewer |
| GET | `/api/v1/incidents/{id}` | Incident detail: findings, evidence, timeline, notes, related devices | Incidents | viewer |
| PATCH | `/api/v1/incidents/{id}` | Update incident status/title | Incidents | analyst |
| POST | `/api/v1/incidents/{id}/ack` | Acknowledge an incident, which is what meets its response target | Incidents | analyst |
| POST | `/api/v1/incidents/{id}/merge` | Merge other incidents into this one: they keep their findings, notes and history, and the link can be undone | Triage | analyst |
| DELETE | `/api/v1/incidents/{id}/merge/{member}` | Undo a merge: the member incident becomes standalone again, with everything it had | Triage | analyst |
| GET | `/api/v1/incidents/{id}/merged` | The incidents merged into this one, and whether this one is itself merged elsewhere | Triage | viewer |
| POST | `/api/v1/incidents/{id}/notes` | Add an investigation note | Incidents | analyst |
| POST | `/api/v1/incidents/{id}/split` | Split findings out of this incident into a new one; each move is recorded and can be undone | Triage | analyst |
| POST | `/api/v1/incidents/{id}/undo-split` | Undo a split: move its findings back and remove the incident it created | Triage | analyst |
| GET | `/api/v1/integrations/taxii` | Configured TAXII 2.1 intel sources and their last pull result | Integrations | viewer |
| POST | `/api/v1/integrations/taxii` | Add or replace a TAXII 2.1 intel source | Integrations | analyst |
| DELETE | `/api/v1/integrations/taxii` | Remove a TAXII intel source (indicators it imported stay until they expire) | Integrations | analyst |
| POST | `/api/v1/integrations/taxii/discover` | Read a TAXII server's discovery document and collection list | Integrations | analyst |
| POST | `/api/v1/integrations/taxii/poll` | Pull one source into the indicator list now | Integrations | analyst |
| GET | `/api/v1/integrations/tickets` | Configured ticketing targets (Jira, Slack, webhook) and recent pushes | Integrations | viewer |
| POST | `/api/v1/integrations/tickets` | Add or replace a ticketing target | Integrations | analyst |
| DELETE | `/api/v1/integrations/tickets` | Remove a ticketing target | Integrations | analyst |
| POST | `/api/v1/integrations/tickets/push` | Push a finding or incident to a ticketing target | Integrations | analyst |
| GET | `/api/v1/investigations` | Saved investigations you can open: your own, and those saved against a project you may read | Search | viewer |
| POST | `/api/v1/investigations` | Save a search as a named investigation, with the scope it was saved in | Search | analyst |
| GET | `/api/v1/investigations/{id}` | Open a saved investigation: re-run its query against the scope it was saved with, and report drift | Search | viewer |
| DELETE | `/api/v1/investigations/{id}` | Delete a saved investigation (its owner, or an admin) | Search | analyst |
| GET | `/api/v1/iocs` | List indicators of compromise (IPs, networks, domains) | Detection | viewer |
| POST | `/api/v1/iocs` | Add one indicator (admin). Applies to the next analysis | Detection | admin |
| POST | `/api/v1/iocs/feeds` | Import a threat-intelligence feed file (text, CSV, MISP JSON or STIX 2 bundle). Replaces the previous import of the same feed name (admin) | Detection | admin |
| GET | `/api/v1/iocs/feeds` | List imported feeds with their live indicator counts | Detection | viewer |
| DELETE | `/api/v1/iocs/feeds/{name}` | Remove a feed and all of its indicators (admin) | Detection | admin |
| POST | `/api/v1/iocs/import` | Import indicators from text, one per line: 'value[,note]'; kind is detected (admin) | Detection | admin |
| DELETE | `/api/v1/iocs/{id}` | Remove an indicator (admin) | Detection | admin |
| POST | `/api/v1/maintenance/purge` | Delete captures older than the configured retention period now | System | admin |
| GET | `/api/v1/maintenance/retention` | What the per-class retention policy would delete (nothing is deleted) | System | admin |
| POST | `/api/v1/maintenance/retention` | Apply the per-class retention policy, or report what it would do with ?dry_run=1 | System | admin |
| GET | `/api/v1/metrics` | Prometheus metrics (counters, request durations, job outcomes, queue depth) | System | public |
| GET | `/api/v1/mitre/coverage` | MITRE ATT&CK techniques the shipped rules are consistent with (not a claim of matrix coverage) | Detection | viewer |
| GET | `/api/v1/netflow/collector` | The NetFlow listener: whether it is on, where it is bound, and what it has dropped | Captures | viewer |
| PATCH | `/api/v1/netflow/collector` | Turn the NetFlow listener on or off, and set where it binds (admin) | Captures | admin |
| POST | `/api/v1/netflow/flush` | Close the current NetFlow capture and queue its analysis; a new capture starts for what arrives next | Captures | analyst |
| GET | `/api/v1/syslog/ingest` | The syslog listener: whether it is on, where it is bound, and what it has refused | Captures | viewer |
| PATCH | `/api/v1/syslog/ingest` | Turn the syslog listener on or off, and set where it binds (admin) | Captures | admin |
| GET | `/api/v1/syslog/events` | Read stored syslog events, newest first, paged and filterable by host, severity and time | Captures | viewer |
| DELETE | `/api/v1/syslog/events` | Delete stored syslog events older than a number of days, or all of them (admin) | Captures | admin |
| POST | `/api/v1/captures/{id}/syslog-alerts` | Import the stored syslog events in this capture's window as alerts, then re-analyze it | Detection | analyst |
| GET | `/api/v1/notification-channels` | List notification channels (secrets are masked) | Notifications | admin |
| POST | `/api/v1/notification-channels` | Create a notification channel | Notifications | admin |
| PATCH | `/api/v1/notification-channels/{id}` | Change a channel (a secret sent as ******** or omitted is kept) | Notifications | admin |
| DELETE | `/api/v1/notification-channels/{id}` | Delete a channel and its delivery log | Notifications | admin |
| POST | `/api/v1/notification-channels/{id}/test` | Send a test message through a channel now and report the result | Notifications | admin |
| GET | `/api/v1/notification-log` | Delivery log (newest first); optional channel_id | Notifications | admin |
| GET | `/api/v1/overview` | Dashboard aggregates computed from stored analysis data | System | viewer |
| GET | `/api/v1/profiles` | Per-device behaviour profiles: the features each internal device has shown so far | Behaviour | viewer |
| DELETE | `/api/v1/profiles` | Forget learned behaviour profiles (all devices, or one with ?device_ip=) | Behaviour | analyst |
| GET | `/api/v1/profiles/{ip}` | One device profile: features, capture history and drift events | Behaviour | viewer |
| POST | `/api/v1/projects` | Create project | Projects | analyst |
| GET | `/api/v1/projects` | List projects this account is a member of (administrators see every project) | Projects | viewer |
| POST | `/api/v1/projects/import` | Import a project bundle as a new project (name it with ?name= to avoid a clash) | Projects | analyst |
| GET | `/api/v1/projects/{id}` | Get project (members only) | Projects | viewer |
| PATCH | `/api/v1/projects/{id}` | Update project | Projects | analyst |
| DELETE | `/api/v1/projects/{id}` | Delete project and all its data | Projects | admin |
| GET | `/api/v1/projects/{id}/export` | Export one project's results as a single JSON bundle (no capture bytes, no secrets) | Projects | viewer |
| GET | `/api/v1/projects/{id}/members` | Who is a member of this project and with which role | Projects | viewer |
| POST | `/api/v1/projects/{id}/members` | Add or re-role a project member (project admin or global admin) | Projects | analyst |
| DELETE | `/api/v1/projects/{id}/members` | Remove a project member (project admin or global admin) | Projects | analyst |
| GET | `/api/v1/projects/{id}/threshold-profile` | The threshold profile this project analyses with (the explicit default when none is chosen) | Detection | viewer |
| PUT | `/api/v1/projects/{id}/threshold-profile` | Choose the threshold profile for a project; null restores the default | Detection | admin |
| GET | `/api/v1/ready` | Readiness probe (database + data directories) | System | public |
| GET | `/api/v1/regression/baselines` | Saved rule baselines, newest first | Detection | viewer |
| POST | `/api/v1/regression/baselines` | Replay a capture and save the finding set as a baseline | Detection | analyst |
| DELETE | `/api/v1/regression/baselines` | Delete a saved baseline | Detection | analyst |
| POST | `/api/v1/regression/compare` | Replay the baseline's capture now and diff it against the baseline | Detection | analyst |
| POST | `/api/v1/reports` | Generate a JSON or HTML report for a capture or an incident | Reports | analyst |
| GET | `/api/v1/reports` | List generated reports | Reports | viewer |
| GET | `/api/v1/reports/{id}` | Report metadata | Reports | viewer |
| GET | `/api/v1/reports/{id}/download` | Download a report (add ?inline=1 to view/print in the browser) | Reports | viewer |
| POST | `/api/v1/saml/acs` | Consume an assertion posted by the identity provider: verify it, spend its request id, start a session | Auth | public |
| GET | `/api/v1/saml/config` | The SAML identity provider's configuration, as an administrator sees it | Auth | admin |
| PUT | `/api/v1/saml/config` | Configure the SAML identity provider, its attribute and the role map | Auth | admin |
| DELETE | `/api/v1/saml/config` | Remove the SAML identity provider and every pending sign-in attempt | Auth | admin |
| GET | `/api/v1/saml/login` | Start a SAML sign-in: redirects to the identity provider and sets the browser binding cookie | Auth | public |
| GET | `/api/v1/saml/metadata` | The service provider metadata to hand to the identity provider | Auth | public |
| GET | `/api/v1/saml/provider` | Whether SAML single sign-on is configured, for a sign-in page (no configuration detail) | Auth | public |
| GET | `/api/v1/search` | Search findings, incidents, analyst notes and indicators in one call (filters: q, kinds, project_id, limit) | Search | viewer |
| GET | `/api/v1/security/model` | The security model: what NetShield protects, what it does not, and where the boundaries are | System | viewer |
| POST | `/api/v1/security/reseal` | Re-seal every stored secret with the current key (run after rotating NETSHIELD_SECRET_KEY) | System | admin |
| GET | `/api/v1/sensor-health` | Every continuous feed, when it last received data, and the alerts raised when one went quiet | System | viewer |
| PATCH | `/api/v1/sensor-health` | How long a feed may be silent before it is stale, and how often that is checked (admin) | System | admin |
| GET | `/api/v1/settings` | Application settings and effective runtime limits | System | viewer |
| PATCH | `/api/v1/settings` | Update live-capture defaults, data retention and how often the escalation sweep runs | System | admin |
| GET | `/api/v1/setup` | First-run setup: which steps remain, and what a wizard cannot change | System | admin |
| POST | `/api/v1/setup/sample` | Analyse a bundled sample capture (the last step of first-run setup) | System | admin |
| GET | `/api/v1/sla/policy` | Response targets per severity, in minutes | Triage | viewer |
| PUT | `/api/v1/sla/policy` | Set the response target per severity, in minutes | Triage | admin |
| GET | `/api/v1/sla/status` | Every incident's SLA state, worst first: computed from the stored deadline when you ask | Triage | viewer |
| GET | `/api/v1/studio/export` | Export every custom rule as a portable bundle (source text, versions, hashes) | Detection Studio | viewer |
| GET | `/api/v1/studio/grammar` | The NSL rule language: keys, streams, operators, functions, aggregates and an example | Detection Studio | viewer |
| GET | `/api/v1/studio/rules` | List custom detection rules with their version, test count and last harness result | Detection Studio | viewer |
| POST | `/api/v1/studio/rules` | Create a custom detection rule from its source document | Detection Studio | analyst |
| GET | `/api/v1/studio/rules/{id}` | One custom rule with its versions, tests and recent harness runs | Detection Studio | viewer |
| PUT | `/api/v1/studio/rules/{id}` | Save a new version of a custom rule (unchanged text does not create a version) | Detection Studio | analyst |
| PATCH | `/api/v1/studio/rules/{id}` | Enable or disable a custom rule | Detection Studio | analyst |
| DELETE | `/api/v1/studio/rules/{id}` | Delete a custom rule, its versions and its tests | Detection Studio | analyst |
| POST | `/api/v1/studio/rules/{id}/run` | Run every harness test case of a rule | Detection Studio | analyst |
| GET | `/api/v1/studio/rules/{id}/tests` | List the harness test cases of a rule | Detection Studio | viewer |
| POST | `/api/v1/studio/rules/{id}/tests` | Add a harness test case (capture, expected finding count, expected source) | Detection Studio | analyst |
| POST | `/api/v1/studio/run` | Run unsaved rule source against a capture and report what it would produce | Detection Studio | analyst |
| GET | `/api/v1/studio/scenarios` | Demo captures a rule can be tested against without uploading anything | Detection Studio | viewer |
| DELETE | `/api/v1/studio/tests/{id}` | Delete a harness test case | Detection Studio | analyst |
| POST | `/api/v1/studio/tests/{id}/run` | Run one harness test case now and record the result | Detection Studio | analyst |
| POST | `/api/v1/studio/validate` | Validate a rule document without storing it | Detection Studio | analyst |
| GET | `/api/v1/suppressions` | List suppressions with their reason, author, expiry and whether they are active | Detection | viewer |
| POST | `/api/v1/suppressions` | Suppress a rule's findings for an entity, or one finding, with a reason and optional expiry | Detection | analyst |
| DELETE | `/api/v1/suppressions/{id}` | Revoke a suppression before its expiry | Detection | analyst |
| GET | `/api/v1/system/diagnostics` | Diagnostics bundle for a bug report: versions, redacted settings, database health, queue state, disk usage (admin) | System | admin |
| GET | `/api/v1/threshold-profiles` | List threshold profiles, the explicit default first, with the projects using each | Detection | viewer |
| POST | `/api/v1/threshold-profiles` | Create a named threshold profile of per-rule parameter overrides | Detection | admin |
| GET | `/api/v1/threshold-profiles/{id}` | One profile, with the projects that use it | Detection | viewer |
| PATCH | `/api/v1/threshold-profiles/{id}` | Change a profile's overrides or description | Detection | admin |
| DELETE | `/api/v1/threshold-profiles/{id}` | Delete a profile no project uses | Detection | admin |
| GET | `/api/v1/timeline/{ip}` | One host across every capture: its flows, findings and incidents on one time axis, newest first | Search | viewer |
| GET | `/api/v1/tls/changes` | Recorded TLS fingerprint changes (device, server, old and new JA3) | Behaviour | viewer |
| GET | `/api/v1/tls/fingerprints` | TLS client fingerprint (JA3) inventory: which hosts use which fingerprint and which server names they contact | Traffic | viewer |
| GET | `/api/v1/tls/inventory` | TLS fingerprint inventory over time: which device presented which JA3 to which server | Behaviour | viewer |
| DELETE | `/api/v1/tls/inventory` | Forget the TLS fingerprint inventory (all devices, or one with ?device_ip=) | Behaviour | analyst |
| GET | `/api/v1/topology` | Observed communication graph (nodes = devices, edges = aggregated flows) | System | viewer |
| GET | `/api/v1/triage` | Triage queue: findings and incidents with assignee, status and active suppression | Triage | viewer |
| POST | `/api/v1/triage/bulk` | Apply one action (assign, status, suppress, tag, untag) to a selection of findings or incidents, with an audit entry per item | Triage | analyst |
| PATCH | `/api/v1/triage/{kind}/{id}` | Set the assignee, status or a time-boxed suppression on one item | Triage | analyst |
| DELETE | `/api/v1/triage/{kind}/{id}` | Clear the triage state of one item (back to 'new', no assignee, no suppression) | Triage | analyst |
| GET | `/api/v1/users` | List users (admin) | Users | admin |
| POST | `/api/v1/users` | Create a user; they must change the password at first sign-in (admin) | Users | admin |
| PATCH | `/api/v1/users/{id}` | Change role, enable/disable or reset the password of a user (admin) | Users | admin |
| DELETE | `/api/v1/users/{id}` | Delete a user (admin) | Users | admin |
| POST | `/api/v1/users/{id}/mfa/reset` | Remove a user's MFA (lost device) and sign them out (admin) | Users | admin |
| POST | `/api/v1/users/{id}/sign-out` | End every session of another user (admin) | Users | admin |
| POST | `/api/v1/users/{id}/unlock` | Clear a lockout caused by repeated failed sign-ins (admin) | Users | admin |
| GET | `/api/v1/version` | Version information | System | public |
| GET | `/api/v1/webhooks` | List inbound webhook endpoints with their delivery counts (admin) | Integrations | admin |
| POST | `/api/v1/webhooks` | Create an inbound webhook endpoint; the signing secret is returned once (admin) | Integrations | admin |
| DELETE | `/api/v1/webhooks/{id}` | Delete a webhook endpoint and its delivery record (admin) | Integrations | admin |
| POST | `/api/v1/webhooks/{id}/receive` | Receive one signed webhook delivery (HMAC over timestamp and body, replay-protected) | Integrations | public |

## Capture analysis progress (`analysed_offset`)

`capture_sessions.analysed_offset` records the byte offset in the capture file up to which packets have been parsed and
stored. It is written by the analysis service only: inside the same transaction as the rows it describes, so it can
never claim bytes the database does not hold. It is not accepted from a request, and no endpoint lets a caller set it.

Who may change it: only the analysis code paths (`analysis.rolling` for a capture that is still running,
`analysis.completed` for the final analysis), both of which write an audit entry naming the capture, the byte the pass
started at and whether it resumed. A person with direct database access can of course change the column, and that is
not audited - there is no trigger on the table - so treat the value as the application's claim, not a signature.

## Flow retention on a capture (`stats.flow_retention`)

`GET /api/v1/captures/{id}` returns the capture's `stats`. When an analysis had to bound flow retention, `stats` carries
a `flow_retention` object: `limit`, `retained_flows`, `dropped_flows`, `dropped_packets`, `dropped_bytes`,
`dropped_from_ts`, `dropped_to_ts`, `top_dropped_sources` and a `policy` sentence. Its presence means per-flow detail
before `dropped_to_ts` is not available for that capture; its absence means nothing was folded away.

Findings from such a capture carry the same fact in `evidence.not_checked`, so a single finding cannot be read as if it
had examined every flow.

Who may change it: nobody through the API - the field is written by the analysis service inside the analysis
transaction, and the setting behind it (`NETSHIELD_MAX_RETAINED_FLOWS`) is read from the environment at startup, which
needs root on the host and is not audited because it is not a stored setting.

## Cancelling an analysis (`POST /api/v1/analysis/{job_id}/cancel`)

The response reports the outcome, not the request. It waits up to three seconds for the worker to reach a terminal
state and then returns the job's real status:

```json
{"job_id": 7, "capture_id": 3, "status": "cancelled", "stopped": true, "waited_ms": 412,
 "note": "cancelled and stopped", "was_running": true}
```

`stopped` is true only when the job row left `queued`/`running`. If the worker has not reached its next checkpoint inside
the wait, the response says `stopped: false` with a note explaining that the cancellation is recorded and will take
effect at the next checkpoint (the pipeline checks every 1024 packets and at each stage boundary) - it never reports a
cancel that has not happened. A job that had already finished answers `409` naming its real status.

Every cancellation writes an audit entry, `analysis.cancel`, naming the actor, the job, the capture, the final status,
whether it stopped and how long the wait was - because a cancellation that did not take effect is exactly what someone
will look up later. Who may cancel: the same roles that may start an analysis (analyst and administrator); a viewer gets
the usual `403`.

## UI deep links

The interface is a hash router, so every entity has a URL that can be pasted into a ticket or a chat message:

| Entity | Link |
|---|---|
| Incident | `#/incidents/<id>` |
| Finding | `#/detection/<id>` |
| Asset | `#/assets/<address>` |
| Capture | `#/capture/<id>` |

Each page opens the entity named in the URL rather than the list, and says so plainly when the id no longer exists (an
incident removed by retention shows "Incident not found ... it may have been removed by re-analysis or retention" with a
way back). "Copy link" buttons on the incident page, the finding panel and the asset panel put the absolute URL on the
clipboard; the app is normally served from `http://127.0.0.1`, which is not a secure context, so the button uses the
clipboard API when it exists and falls back to a hidden textarea otherwise - and if both fail it shows the link instead
of failing silently.

Scope is carried in the app rather than in the link: opening a link sets the capture scope the entity belongs to, so a
shared link shows the same evidence the sender saw.

