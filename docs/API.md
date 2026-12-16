# NetShield REST API (v0.1.0)

Generated from the route registry by `scripts/make_reference_docs.py`. The same data is served live at `/api/v1/openapi.json` and `/api/v1/docs`.

Base path: `/api/v1`. Bodies are JSON unless noted. Every endpoint except those marked `public` requires sign-in: a browser session cookie (state-changing requests then also need the header `X-NetShield-CSRF: 1`) or `Authorization: Bearer <token>` from `POST /auth/login`. The *Role* column is the minimum role: viewer < analyst < admin (see SECURITY.md). The schema and docs pages (`/api/v1/openapi.json`, `/api/v1/docs`) are public.

## Conventions

- **Errors** always use one schema: `{"error": {"code": "...", "message": "...", "details": ...}}`. Codes seen: `validation_error` (422), `not_found` (404), `conflict` (409), `payload_too_large` (413), `invalid_capture` (422), `capture_error` (409), `bad_multipart` (400), `internal_error` (500), `unauthenticated` (401), `invalid_credentials` (401), `too_many_attempts` (429, with `Retry-After`), `forbidden` (403), `csrf_check_failed` (403), `password_change_required` (403).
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
| GET | `/api/v1/audit-logs` | Administrative audit log | System | admin |
| POST | `/api/v1/auth/change-password` | Change your own password (other sessions are signed out) | Auth | viewer |
| POST | `/api/v1/auth/login` | Sign in (sets an HttpOnly session cookie and returns a bearer token for API clients) | Auth | public |
| POST | `/api/v1/auth/logout` | Sign out (invalidates the session) | Auth | viewer |
| GET | `/api/v1/auth/me` | Current user (401 when signed out; auth_enabled=false in single-user local mode) | Auth | viewer |
| GET | `/api/v1/auth/mfa` | Whether MFA is enabled for the current user and how many recovery codes remain | Auth | viewer |
| POST | `/api/v1/auth/mfa/disable` | Disable MFA (needs the password and a current code or recovery code) | Auth | viewer |
| POST | `/api/v1/auth/mfa/enable` | Confirm enrolment with a code; returns single-use recovery codes (shown once) | Auth | viewer |
| POST | `/api/v1/auth/mfa/setup` | Start TOTP enrolment: returns the secret and an otpauth:// URI (not active until confirmed) | Auth | viewer |
| GET | `/api/v1/baselines` | Per-device behavioural baseline summary for a project | Baselines | viewer |
| DELETE | `/api/v1/baselines` | Reset behavioural baselines (all devices in a project, or one with ?device_ip=) | Baselines | admin |
| GET | `/api/v1/captures` | List capture sessions | Captures | viewer |
| GET | `/api/v1/captures/interfaces` | List network interfaces and capture permission | Captures | viewer |
| POST | `/api/v1/captures/live/start` | Start an authorised live capture (separate privileged helper process) | Captures | admin |
| POST | `/api/v1/captures/live/stop` | Stop a live capture (graceful) and analyse it through the standard pipeline | Captures | admin |
| POST | `/api/v1/captures/upload` | Upload a PCAP/PCAPNG file (multipart: file, project_id, auto_analyze) | Captures | analyst |
| GET | `/api/v1/captures/{id}` | Get capture session | Captures | viewer |
| DELETE | `/api/v1/captures/{id}` | Delete a capture session, its file and derived data | Captures | admin |
| POST | `/api/v1/captures/{id}/external-alerts` | Import Suricata eve.json or Zeek notice/intel log alerts for a capture, then re-analyze it (analyst) | Detection | analyst |
| GET | `/api/v1/captures/{id}/external-alerts` | Summary of imported external alerts for a capture | Detection | viewer |
| DELETE | `/api/v1/captures/{id}/external-alerts` | Remove imported external alerts for a capture (admin); optional ?source=suricata|zeek. Re-analyzes the capture. | Detection | admin |
| GET | `/api/v1/captures/{id}/statistics` | Capture statistics (protocols, traffic over time, parser diagnostics) | Captures | viewer |
| GET | `/api/v1/detection-rules` | List detection rules with their parameters | Detection | viewer |
| PATCH | `/api/v1/detection-rules/{id}` | Enable/disable a rule or change its severity/thresholds | Detection | admin |
| GET | `/api/v1/devices` | List observed devices | Traffic | viewer |
| GET | `/api/v1/devices/{id}` | Device detail with related flows, findings and incidents | Traffic | viewer |
| GET | `/api/v1/export/events` | Download findings and/or incidents as CEF or JSON lines for a SIEM (filters: capture_id, project_id, min_risk, kind, format) | Export | viewer |
| GET | `/api/v1/findings` | List findings | Detection | viewer |
| GET | `/api/v1/findings/{id}` | Get finding with evidence and score breakdown | Detection | viewer |
| GET | `/api/v1/flows` | List flows (filter, search, sort, paginate) | Traffic | viewer |
| GET | `/api/v1/flows/{id}` | Get flow details (with related findings) | Traffic | viewer |
| GET | `/api/v1/health` | Liveness probe | System | public |
| GET | `/api/v1/incidents` | List incidents | Incidents | viewer |
| GET | `/api/v1/incidents/{id}` | Incident detail: findings, evidence, timeline, notes, related devices | Incidents | viewer |
| PATCH | `/api/v1/incidents/{id}` | Update incident status/title | Incidents | analyst |
| POST | `/api/v1/incidents/{id}/notes` | Add an investigation note | Incidents | analyst |
| GET | `/api/v1/iocs` | List indicators of compromise (IPs, networks, domains) | Detection | viewer |
| POST | `/api/v1/iocs` | Add one indicator (admin). Applies to the next analysis | Detection | admin |
| POST | `/api/v1/iocs/feeds` | Import a threat-intelligence feed file (text, CSV, MISP JSON or STIX 2 bundle). Replaces the previous import of the same feed name (admin) | Detection | admin |
| GET | `/api/v1/iocs/feeds` | List imported feeds with their live indicator counts | Detection | viewer |
| DELETE | `/api/v1/iocs/feeds/{name}` | Remove a feed and all of its indicators (admin) | Detection | admin |
| POST | `/api/v1/iocs/import` | Import indicators from text, one per line: 'value[,note]'; kind is detected (admin) | Detection | admin |
| DELETE | `/api/v1/iocs/{id}` | Remove an indicator (admin) | Detection | admin |
| POST | `/api/v1/maintenance/purge` | Delete captures older than the configured retention period now | System | admin |
| GET | `/api/v1/mitre/coverage` | MITRE ATT&CK techniques the shipped rules are consistent with (not a claim of matrix coverage) | Detection | viewer |
| GET | `/api/v1/notification-channels` | List notification channels (secrets are masked) | Notifications | admin |
| POST | `/api/v1/notification-channels` | Create a notification channel | Notifications | admin |
| PATCH | `/api/v1/notification-channels/{id}` | Change a channel (a secret sent as ******** or omitted is kept) | Notifications | admin |
| DELETE | `/api/v1/notification-channels/{id}` | Delete a channel and its delivery log | Notifications | admin |
| POST | `/api/v1/notification-channels/{id}/test` | Send a test message through a channel now and report the result | Notifications | admin |
| GET | `/api/v1/notification-log` | Delivery log (newest first); optional channel_id | Notifications | admin |
| GET | `/api/v1/overview` | Dashboard aggregates computed from stored analysis data | System | viewer |
| POST | `/api/v1/projects` | Create project | Projects | analyst |
| GET | `/api/v1/projects` | List projects | Projects | viewer |
| GET | `/api/v1/projects/{id}` | Get project | Projects | viewer |
| PATCH | `/api/v1/projects/{id}` | Update project | Projects | analyst |
| DELETE | `/api/v1/projects/{id}` | Delete project and all its data | Projects | admin |
| GET | `/api/v1/ready` | Readiness probe (database + data directories) | System | public |
| POST | `/api/v1/reports` | Generate a JSON or HTML report for a capture or an incident | Reports | analyst |
| GET | `/api/v1/reports` | List generated reports | Reports | viewer |
| GET | `/api/v1/reports/{id}` | Report metadata | Reports | viewer |
| GET | `/api/v1/reports/{id}/download` | Download a report (add ?inline=1 to view/print in the browser) | Reports | viewer |
| GET | `/api/v1/settings` | Application settings and effective runtime limits | System | viewer |
| PATCH | `/api/v1/settings` | Update live-capture defaults and data retention | System | admin |
| GET | `/api/v1/tls/fingerprints` | TLS client fingerprint (JA3) inventory: which hosts use which fingerprint and which server names they contact | Traffic | viewer |
| GET | `/api/v1/topology` | Observed communication graph (nodes = devices, edges = aggregated flows) | System | viewer |
| GET | `/api/v1/users` | List users (admin) | Users | admin |
| POST | `/api/v1/users` | Create a user; they must change the password at first sign-in (admin) | Users | admin |
| PATCH | `/api/v1/users/{id}` | Change role, enable/disable or reset the password of a user (admin) | Users | admin |
| DELETE | `/api/v1/users/{id}` | Delete a user (admin) | Users | admin |
| POST | `/api/v1/users/{id}/mfa/reset` | Remove a user's MFA (lost device) and sign them out (admin) | Users | admin |
| GET | `/api/v1/version` | Version information | System | public |
