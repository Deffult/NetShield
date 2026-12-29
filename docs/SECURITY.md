# Security

NetShield is an **analysis tool for a trusted internal network, not a hardened internet-facing service.** Sign-in with three roles is on by default. HTTPS (`NETSHIELD_TLS_CERT`/`NETSHIELD_TLS_KEY`) and optional TOTP two-step verification are built in; single sign-on is available through one OpenID Connect provider (authorization-code flow with PKCE, a single-use state claim, a browser binding cookie, ID-token verification against the provider's JWKS with asymmetric algorithms only) or through a SAML 2.0 identity provider (SP-initiated, signed assertions only, the response's `InResponseTo` spent against a single-use request store, a browser binding cookie, and the assertion verified before anything reads it). Both are configured by an admin (`docs/ADMIN_GUIDE.md` for both OIDC and SAML; `docs/SSO.md` and `docs/LIMITATIONS.md` for what each refuses), and both take roles from an explicit map whose default is `viewer` and can never be `admin`. There is no SCIM provisioning, no logout propagation, no IdP-initiated SAML, no more than one provider of either kind, and interop with a vendor IdP is untested: both flows are exercised against local providers with real signatures. For anything beyond one machine serve it over HTTPS, and do not expose it to the internet. It binds to `127.0.0.1` by default (and the Compose file publishes only to `127.0.0.1`).

## Threat model

Assets: capture files and derived metadata; the host running NetShield. Attackers considered: (1) a malicious capture file or crafted traffic; (2) a malicious web page trying to talk to the local API; (3) a user-supplied filter, filename or query trying to inject commands, paths or SQL. (4) a signed-in user trying to exceed their role, or an unauthenticated visitor on the network. Out of scope: a compromised host, an admin acting maliciously, denial of service beyond the configured limits, network eavesdropping without TLS.

## What is implemented (and how it is tested)

| Control | Where | Tested in |
|---|---|---|
| Upload validation: magic bytes, size limit (streamed), server-generated file names, temp-file cleanup | `collectors/pcap.py`, `main.py` | `test_api.py` (non-capture content, oversize, hostile file names, malformed `project_id`) |
| Parser never raises on bad packets; absurd record lengths stop the stream | `processing/` | `test_parser_flows.py`, `test_api.py` (random-garbage capture) |
| Capture filter grammar, not passed to a shell; interface-name validation | `collectors/filters.py`, `interfaces.py` | `test_detection.py`, `test_live.py` |
| Live capture isolated in a separate process; drops root; truncates payloads; hard limits; one at a time | `collectors/capture_helper.py`, `live.py` | `test_live.py` (loopback capture, privilege drop, limits, shutdown, permission error) |
| Parameterised SQL and whitelisted sort columns | all endpoints | `test_api.py` (injection-style inputs) |
| CORS only for configured origins; security headers (CSP, nosniff, DENY, no-store) | `main.py` | `test_api.py` |
| Output escaping: UI uses `textContent` only; HTML reports are script-free with all values escaped | `frontend/js/ui.js`, `reporting/html_report.py` | `test_frontend_e2e.py`, `test_api.py` (mutation-checked) |
| Strict CSP: `script-src 'self'`, no inline scripts, no `eval` | `main.py`, `nginx.conf` | e2e tests would report violations as console errors |
| Audit log of administrative actions, with the real username of whoever did it (and failed sign-ins) | `database/db.py`, `services/auth.py` | `test_auth.py`, `test_api.py` |
| Password storage: scrypt (n=2^14, r=8, p=1) with per-user salt; constant-work check for unknown users (no username oracle) | `core/security.py` | `test_auth.py` |
| Sessions: random 256-bit tokens, only the SHA-256 digest is stored; HttpOnly + SameSite=Strict cookie (`Secure` automatically when built-in HTTPS is on, or with `NETSHIELD_COOKIE_SECURE`); fixed lifetime; revoked on sign-out, user disable, delete and password reset/change | `services/auth.py`, `endpoints/auth_users.py` | `test_auth.py`, `test_frontend_auth_e2e.py` |
| CSRF: cookie-authenticated state-changing requests must carry `X-NetShield-CSRF: 1` (a cross-site form cannot add it); bearer-token API clients are exempt | `api/v1/common.py` | `test_auth.py` (mutation-checked) |
| Role enforcement on every route (default: viewer reads, analyst writes; admin for live capture, deletes, rules, settings, purge, audit log, users). Enforced server-side; the UI merely hides what would be refused | `api/v1/common.py` | `test_auth.py::test_role_matrix` (mutation-checked) |
| Brute-force throttle: 5 failures per 5 minutes per username and per address, HTTP 429 with Retry-After | `core/security.py` | `test_auth.py`, `test_frontend_auth_e2e.py` |
| Bootstrap: generated one-time admin password (file mode 0600) or `NETSHIELD_ADMIN_PASSWORD`; must be changed at first sign-in; password policy (10-128 chars, not the username, not trivially simple); last administrator cannot be removed | `services/auth.py` | `test_auth.py` |
| Refuses to start with sign-in disabled on a non-loopback address | `main.py` | `test_auth.py` |
| Investigation-note author is the signed-in user, not a client-supplied name | `endpoints/incidents_reports.py` | `test_auth.py` |
| No auto-remediation: NetShield never changes firewall or router settings | by design | - |

- **Imported alert files** are untrusted input: parsed as data only, IPs validated, text reduced to printable characters and length-limited, technique ids matched against a strict pattern, 100,000 alerts and about 12 MB per import, analyst role required, imports audited.
- **SIEM export** escapes CEF header/extension values and JSON, and replaces control characters, so packet-derived text (DNS names, hostnames) cannot add fields or lines. Tested with hostile strings in `tests/test_export.py`. Exports are audited. The export includes internal IPs: handle the files accordingly.

- **Notification channels (admin only, audited):** webhook/syslog/email destinations are validated (no link-local/unspecified/multicast, IP literals checked first, CR/LF rejected in addresses), webhooks do not follow redirects and time out after 5 s, requests are HMAC-signed, secrets are stored in the database (not encrypted at rest) and masked in the API. Loopback/private targets are allowed on purpose for internal SIEMs, so channel creation is an admin privilege.
- **Threat-feed files are untrusted input:** parsed with size/entry caps, invalid or unsupported entries counted and ignored, never executed.
- **TLS parser** treats packets as hostile: bounded reads, fuzz-tested not to raise.

## Known gaps

- **HTTPS is optional.** If neither the built-in TLS nor a proxy is used, passwords and session cookies cross the network in clear text. The built-in server uses the Python/OpenSSL TLS defaults of the host. The test suite verifies that TLS 1.2 or newer is negotiated and that TLS 1.1 connections are refused on the tested environment; the effective minimum TLS version depends on the host's OpenSSL configuration. There is no client-certificate authentication or certificate reload without a restart. The helper script generates a self-signed certificate (which triggers browser warnings); the private key is stored unencrypted with mode 0600.

## Deployment guidance

1. Serve HTTPS: either built in (`NETSHIELD_TLS_CERT` and `NETSHIELD_TLS_KEY`, certificates from your own CA) or terminated in a proxy in front (then set `NETSHIELD_COOKIE_SECURE=on`). Turn on two-step verification for every administrator.
2. Keep sign-in on. Set `NETSHIELD_ADMIN_PASSWORD` (or read the generated file), sign in, change it, then delete `initial_admin_password.txt`.
3. Create named accounts per person with the lowest role they need; do not share the admin account. Review the audit log (Settings, administrators only).
4. Restrict `NETSHIELD_CORS_ORIGINS`, run as an unprivileged user, keep the data directory private (created mode 0700) and back it up.
5. Capture only on networks and interfaces you are authorised to monitor. Live capture is admin-only, is refused unless the authorisation box is ticked, and every start and stop is recorded in the audit log under the administrator's name.
6. Place it on a management VLAN or behind a VPN; do not publish it to the internet.