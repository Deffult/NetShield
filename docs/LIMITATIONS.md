# Known limitations

This is an MVP for demonstration and learning. It is **not production-ready** and has not been reviewed by a third party.

## Detection quality

- **Evaluated only on synthetic data written by the same author as the rules.** Near-perfect scores in EVALUATION.md demonstrate that the rules do what they were designed to do on those traffic shapes, not real-world accuracy. No real-world capture was evaluated.
- **Evasion probes (EVALUATION.md):** the v4 passes (jitter-tolerant beaconing, slow DNS, split exfiltration, slow brute force / lateral movement) detect the probes they were written for. **They were designed after seeing those probes**, so this shows the code does what it was written to do, not that it generalises. Still missed: a single 4 MB upload and an ARP attacker present first (ownership cannot be inferred). Slow passes trade sensitivity for more false-positive risk; benign look-alikes are covered by unit tests, not by real traffic.
- **False positives vary by seed range:** 1 (NS-R006 on the benign symmetric-transfer scenario, seed 508) on the current run over seeds 501-520; earlier runs gave 1 (NS-R004) on 601-620 and 2 on 701-720. Roughly 0-2 per 20 seeds on synthetic data; real networks will differ.
- **Imported Suricata/Zeek alerts (NS-X001/NS-X002) are trusted as given.** Only `eve.json` alert events and Zeek `notice.log`/`intel.log` are read; other logs are ignored. Clock differences between the tools and the capture make alerts get rejected or mis-correlated (a 5-minute tolerance applies). Both formats were implemented from their documented layouts and tested with hand-written samples in those layouts, **not with files produced by real Suricata or Zeek installations**, so real-world quirks (other versions, custom fields) may break parsing.
- **ATT&CK mapping is the author's judgement, typed from memory, and has not been checked against a specific ATT&CK release.** Verify ids before quoting.
- **No result on real traffic exists.** See REAL_DATA_EVALUATION.md.
- **Rules NS-R007 to NS-R011 are indicators, not verdicts:** NS-R007 sees volume only (no content), NS-R008/NS-R009 need allow-lists for legitimate admin or scanner hosts, and NS-R010 is only as good as the indicator list the operator supplies (no feed is bundled).
- **ARP attribution:** ownership is decided by solicited replies, then IP traffic sourced by each MAC, then (weakest) first seen. When only first-seen is available (no requests, replies or traffic from either MAC), an attacker already present at capture start can still be mis-attributed; the finding then says so explicitly and lowers its quality.
- **NS-R002 evidence is widened:** the evidence window is a sliding episode that includes all the source's flows in that span, so benign flows shortly before a scan can appear in the finding's time range and host count. Device-level detection is unaffected.
- **Thresholds are fixed defaults tuned during development** on a few synthetic seeds (disclosed in EVALUATION.md). They will need adjustment on real networks. Legitimate scanners, monitoring tools, update checkers and CDNs can trigger rules.
- Encrypted DNS (DoH/DoT) is invisible to NS-R003. TLS payloads are never inspected (only the unencrypted ClientHello metadata is read). Detection of periodicity inside a single long-lived connection is not implemented.
- Risk and confidence are heuristic scores, not calibrated probabilities; no calibration was performed.
- Baselines are only as good as the traffic they are built from; a device already misbehaving at first sight contaminates its own baseline. There is no periodicity metric in the baseline.

- **TLS fingerprinting:** only a ClientHello contained in one TCP segment is parsed (no reassembly, no QUIC/HTTP3, no ECH). JA3 is not intent; TLS evaluation is synthetic only. Known-bad lists are operator-supplied.
- **Notifications:** the automatic notification is once per incident and only while its status is *new*; a failed channel is retried once. Escalation is separate: steps per severity fire on a timer while the incident is unacknowledged, each step once, and a failed step is recorded as failed rather than retried. Webhook destinations may be private/loopback addresses (link-local, unspecified and multicast are refused), so an admin can point a channel at internal services.
- **Escalation timing:** the sweep runs on a timer inside the API process, so a step fires up to one interval late (`escalation_sweep_seconds`, default 60) and nothing fires while the process is down - a restart catches up, but the page for a step that came due during the outage is late rather than lost. Only one channel per step, no on-call rotations, and no acknowledgement back from a paging provider.
- **Live-capture tests:** three tests open raw sockets and need `CAP_NET_RAW`. Without it they skip with their reason rather than pass, and CI runs pytest with `-rs` so every skip reason is printed - a green run is not the same as every test having run. CI tries `setcap cap_net_raw+eip` on the interpreter first, best effort; that step has never been exercised on a GitHub runner.
- **Log-only captures (Suricata EVE, Zeek conn.log):** a capture imported from a sensor's log has flows and nothing else. Rules that read packets, payload, DNS events, ARP or TLS ClientHellos are not evaluated and are named in the capture's `stats.rule_coverage.skipped`; NS-R010 runs but says in each finding that domain and SNI indicators were not checked. There are no devices or MAC attribution, no TLS fingerprints, and traffic buckets come from the sensor's counters. Zeek logs are read through their own `#fields` header; a file without one is refused, and only `conn.log` is read (no `dns.log`, `http.log` or `ssl.log`).
- **OpenSearch export:** one call exports at most 10,000 documents; there is no saved target (credentials are passed per request and not stored), no scheduled export, and no document deletion or retention in the cluster. Only findings and incidents are exported, not flows. Tested against a local stand-in for the bulk API, not against a real OpenSearch cluster.
- **Offline install:** the bundle and the installer are tested with the network namespace removed (a real wheelhouse, a real virtualenv, no route to anywhere), but the privileged remainder - service user, systemd unit, starting the service - and `offline_bundle.py build --download` against PyPI have never run here. The bundle covers the native install only; there is no container image bundle.
- **NetFlow/IPFIX:** NetFlow v5, v9 and IPFIX are read, into the same flow model as a capture, with the exporter's uptime clock converted to absolute time and unreadable records counted rather than guessed. What is not read: **sFlow**, IPFIX option records other than the sampling interval, application-layer fields (v9/IPFIX carry no payload), and templates that never arrived - a data set whose template is unknown is refused with `unknown_template` and counted, never guessed at. Template state is per exporter and per source id, bounded (4096 entries) and forgotten after 30 minutes, so an unauthenticated port cannot grow it without limit. **Sampling is recorded on the flow, not applied**: a sampled count is what the exporter counted, and multiplying it would invent traffic. The listener is a single UDP socket with a bounded queue: sustained overload drops datagrams (counted) rather than applying backpressure, and a collector that stops receiving is not alerted on yet (#28).
- **The pagination gate reads the endpoint layer.** `backend/tests/test_pagination.py` walks the route registry and
  requires a GET handler that runs a SELECT to page it or to be declared single-row or aggregate. It cannot see a
  query a handler delegates to a service, so a new list route that calls into a service would pass it. The cap it
  checks is the shared one (200); a route that builds its own LIMIT is covered by the registry walk but not by the
  response checks.
- **Retro-hunts:** an indicator hunt matches IPv4 addresses and octet-aligned networks against stored **flow** records only - not payload, not DNS names, not indicators in notes. Rule hunts are not built: re-evaluating a rule needs the full detection context, not a stored flow table. A hit is a row pointing at the flow, not a finding. Hunts walk captures in batches on a daemon thread, so a very large installation will take a while and a hunt is not prioritised against analysis work.
- **Threat feeds:** imported by file only (no auto-download); quality depends on the feed; capped at 50,000 entries per import.
- **Rolling analysis:** snapshots are re-analysed from the start of the file, so cost grows with capture size; interim incidents can change or disappear in the final analysis. Tested with a simulated growing file, not with a real raw-socket capture run in this environment.

## Processing and scale

- Analysis is **batch**: a live capture is recorded, then analysed after it stops. There is no real-time alerting, so online alert latency was **not evaluated**.
- Measured on one 2-CPU sandbox: ~60k packets/s end-to-end on the scenario set, ~42k packets/s and ~313 MB peak RSS for a 1M-packet / 20k-flow capture. Memory grows roughly 300 MB per million packets of this shape; the per-job packet cap (`NETSHIELD_MAX_PACKETS`, default 2,000,000) and active-flow cap exist to bound it.
- Classic pcap is written by the live helper; there is no PCAPNG writer. IP fragments are not reassembled. Only the link types listed in the Capture Manager are parsed.

## Product

- **Authentication is basic.** Local accounts with three roles (viewer, analyst, admin), scrypt password hashes, server-side sessions, login throttling and an audit log. Sign-in is local, OpenID Connect or SAML 2.0 (the two federation paths have their own sections below); there is
**no SCIM provisioning, no LDAP password-bind sign-in, and no password expiry or history**. HTTPS and TOTP two-step verification exist but are **optional**: nothing forces a user to enrol, TOTP secrets are stored unencrypted in the database, and an administrator can reset anyone's second factor. Sessions are fixed-length (`NETSHIELD_SESSION_HOURS`), not idle-timeout. The per-address login throttle is in memory (reset on restart); the account lock it leads to is stored on the user row and survives a restart. Data is **not** separated per user or team: every signed-in user sees every capture.
- Live capture: Linux only (`AF_PACKET`), one capture at a time, needs `CAP_NET_RAW` or a sudo prefix, tested only on loopback as root (with privilege drop) in the sandbox. Not tested on physical interfaces, other kernels, or as a non-root user with file capabilities.
- Retention purge runs at startup or on demand, not continuously.
- The frontend is hand-written vanilla JavaScript with SVG charts and a simple force layout; it is tested in Chromium only, and the map is meant for hundreds, not tens of thousands, of nodes (the API caps edges).

## Platform

Supported minimum Python 3.11, developed on 3.13; every measurement in COVERAGE.md and EVALUATION.md was taken on **3.10.12** on Linux, which is also what the CI workflow pins, and the container image is `python:3.13-slim`. 3.11 and 3.12 have not been tested on their own.

## Docker

The Dockerfiles and Compose file were **built and started by the repository owner on 2026-12-29**, and the health route answered on `127.0.0.1:8080`; no log from that run is committed and the automated suite still builds no image. In the build environment itself no Docker daemon was available, so the only check performed there was `docker compose config`. Live capture in Docker is intentionally not provided: a non-root container user does not receive added capabilities in its effective set, and running the web app as root to get around that would contradict the isolation requirement.

## Tooling not used

FastAPI, SQLAlchemy, Scapy, React, Vite, TypeScript, Cytoscape.js, Recharts, ESLint and Prettier were not available and could not be installed in the build environment, so equivalents were written or substituted (see ARCHITECTURE.md). Ruff is pinned in `backend/requirements-dev.txt` and runs in CI; no ESLint or Prettier linting is run, and `node --check` covers the frontend's syntax. `make typecheck` runs mypy, which the pinned development dependencies do not include; run against this commit with
mypy 2.5.0 it reports **80 errors in 24 files** (171 files checked), so it is not a CI gate. `package-lock.json` exists but the frontend has no dependencies.

## Limits of the additions made in this build

- **File transfer (NS-R018)** reads flows, not files: no file names, counts or hashes, because the pipeline does not reassemble file payloads. SMB3 encryption, FTPS and SFTP appear only as volume on their ports.
- **Authentication anomalies (NS-R019)** read flow metadata: no success/failure, no principals, no realms. A legitimate external identity provider must be listed in `allow_destinations` or it will be reported as perimeter authentication.
- **TAXII (agreed 17)** imports only simple `ipv4-addr` / `ipv6-addr` / `domain-name` indicator patterns; anything else is counted as unsupported. Source passwords are stored in the local SQLite file in clear text and never returned by the API.
- **Ticketing (agreed 18)** pushes only. Ticket status is not synced back, and a failed push is recorded rather than retried, so a retry cannot create a duplicate ticket.
- **Evidence packs (agreed 19)** sign with an HMAC key kept in the data directory (0600). That protects against later edits, not against someone who can read the data directory, and it is not a public timestamp. Packs reference flow records, not raw packet offsets.
- **Rule regression (agreed 14)** compares one capture at a time against today's rules, indicators and baselines; there is no project-wide gate and no automatic run on every change.
- **Evaluation page (agreed 20)** shows the last recorded run. It does not re-run the corpus on request, and the numbers are synthetic.

## Sensor health

- **One feed is watched today.** Only the NetFlow listener is a continuous feed this build runs; a PCAP, Zeek or Suricata
  import arrives when a person imports it, so a missing import cannot be told from a quiet network and is listed under
  `not_watched` rather than guessed at.
- **A feed that never started is not distinguishable from one that was removed.** Both read `never_started`. The state
  says nothing is being watched; it cannot say whether that was intended.
- **The last-received time is in-process, backed by a stored copy.** A restart keeps the stored value, so a feed that was
  silent before the restart is still stale after it, but a feed that received data during the restart window is judged from
  the stored time until the next datagram arrives.
- **A delivery that fails at the moment of the transition is not retried.** The attempt is in the notification log with its
  reason; the feed stays `stale` until data resumes. There is no second page for the same silence.
- **Silence is judged per feed, not per project.** A NetFlow collector feeding one project being silent does not mark
  another project's data stale, because nothing links a feed to the projects it feeds.

## Entity timeline

- **The entity is an address, not a person.** No identity mapping exists, so a NAT address, a reassigned lease or one
  person with several devices are not separated. A name is refused rather than resolved.
- **Flows are summarised, one row each.** The timeline does not list packets; it points at the capture and the flow, and
  the detail lives there.
- **The span comes from flows.** `first_seen`/`last_seen` and the capture count are computed from flow records, so an
  address that only appears in a finding (and in no flow) shows the event but a span of zero.

## Flow pivots

- **Pivots exist only on fields the pipeline stores.** There is no ASN, country, JA3/JA4 or reverse-DNS enrichment, so
  there is no pivot on them. An unknown query parameter is ignored by the flow list rather than refused, which is why the
  advertised list is the only safe source of pivot fields.
- **A pivot filters; it does not follow.** Pivoting from a flow shows every flow that shares the field in the captures
  you can read. It does not chain (pivot, then pivot from the result in one request) and it does not carry the previous
  filters unless the link includes them.

## LDAP group sync

- **A hand-written LDAP client.** There is no directory library in an offline build, so the client speaks simple bind
  and subtree search only: no referrals, no paged results, no SASL, no StartTLS. LDAPS works over a wrapped socket.
- **Users are matched, never created.** A directory login that has no local account is skipped: the sync maps groups onto
  existing accounts, it does not provision people. (SCIM provisioning is a separate roadmap item.)
- **One group per row.** When several mapped groups grant the same project, the row records the group that gave the
  highest role; the others are not listed, so "why does this person have this role" reads from one group rather than a
  set.
- **The schedule is per-instance.** Every process with an enabled directory runs its own timer; the sync is idempotent,
  so concurrent runs converge rather than conflict, but there is no leader election.

## SAML 2.0 (what is not built inside it)

Sign-in through a SAML 2.0 identity provider is shipped: SP metadata at `/api/v1/saml/metadata`, an AuthnRequest over
the HTTP-Redirect binding at `/api/v1/saml/login`, and an assertion consumer service at `/api/v1/saml/acs`. Every
assertion is verified before anything reads it (`backend/app/services/saml.py`), and each response's `InResponseTo` is
spent against a single-use request row claimed with one conditional UPDATE.

Deliberately not built, each for a reason:

- **Single logout.** There is no SLO endpoint, so signing out of NetShield ends the local session and not the identity
  provider's. An administrator should treat the IdP as the place to end a session.
- **IdP-initiated sign-in.** A response that answers no request this service made has no request id to spend, so there
  is no replay protection for it. It is refused by construction rather than shipped without that protection.
- **Encrypted assertions and a signed AuthnRequest.** Assertions must be signed; encryption is not implemented, and the
  AuthnRequest is not signed, so `AuthnRequestsSigned` is false in the metadata.
- **More than one trusted signing certificate.** One certificate per provider, so rotation is a coordinated change:
  upload the new certificate with `PUT /api/v1/saml/config`.
- **Attribute-to-project membership.** SAML sets the global role from an explicit group-to-role map. Project membership
  stays with `membership.py` and the directory import; SAML does not touch it.
- **Account linking.** An assertion whose name matches an existing local account is refused rather than linked, because
  a name at an identity provider is chosen by whoever registers there. Only OIDC has a linking path, and it needs an
  administrator to switch it on and a verified email that matches exactly.

Who may change it: the identity provider, its certificate, the attribute name, the role map and the default role are
changed only by an administrator through `PUT /api/v1/saml/config`, and every change is audited (`saml.configure`, with
the certificate's SHA-256 rather than the certificate itself). The rules in code that decide what is acceptable - the
accepted algorithm set (the C14N methods, SHA256, rsa-sha256), the exactly-one-assertion rule, the DOCTYPE refusal and
`CLOCK_SKEW` - are security policy: changing any needs review and a CHANGELOG entry, and that review is the audit
trail, because no runtime record says the policy changed. Every authentication decision itself is audited through the
same `audit_logs` path as the other SSO flows.

## Syslog ingest (what it does not do)

The listener at `PATCH /api/v1/syslog/ingest` receives RFC 5424 and RFC 3164 messages over **UDP only** and stores them
in `syslog_events`, readable at `GET /api/v1/syslog/events`. What it deliberately does not do:

- **It does not authenticate the sender.** Syslog has no authentication, so anyone who can reach the port can write
  events. That is why it is off until an administrator enables it, binds to loopback by default, and requires the bind
  address to be stated explicitly.
- **Correlation matches the sender's own clock.** `POST /api/v1/captures/{id}/syslog-alerts` imports the stored events
  whose header timestamp falls inside the capture's window (+/- 5 minutes) and re-analyzes, which turns them into
  findings through rule `NS-X003` so they are scored and correlated with NetShield's own. It matches the timestamp the
  sender wrote, not the arrival time, because an offline capture carries the clock of the traffic; a host whose clock is
  wrong will therefore have its messages rejected as outside the window, and the import says so rather than dropping
  them quietly.
- **A syslog event has no destination and no verified identity.** The alert's source address is the datagram's source,
  the destination is empty because a syslog line carries none, and the application, facility and severity are the
  sender's own claims. The severity is mapped coarsely: syslog 0-3 becomes alert severity 1, 4 becomes 2, 5-7 becomes 3.
- **One import is bounded at 5000 events**, newest window first, and reports `truncated` when it hit the bound.
- **It does not speak TCP or TLS syslog** (RFC 5425/6587), and it does not decompress messages.
- **Log injection is bounded, not solved.** Every stored field is put on one line and stripped of control characters, so
  a message cannot make itself look like two events or forge a field a consumer reads. That does not make the *content*
  trustworthy: a sender can still write anything it likes into a message, and the `host` field is whatever the sender
  put in the header, because syslog has no way to verify it. A consumer that treats a stored message as authoritative is
  trusting an unauthenticated writer. The `sanitised` counter in the status says how many messages had to be changed.
- **Retention runs on a save, not on a timer.** There is no scheduled purge: `keep_days` is applied when an
  administrator saves the configuration, and `DELETE /api/v1/syslog/events?older_than_days=N` applies it on demand. An
  instance that is configured once and never touched again keeps everything it receives.

Who may change it: turning the listener on or off, its bind address, its port, the message and queue limits, whether
refused messages are stored and how long events are kept are all administrator-only, changed through
`PATCH /api/v1/syslog/ingest`, and every change is audited (`syslog.configure`) with the previous state beside the new
one. Deleting events is administrator-only and audited (`syslog.delete`). There is no runtime record of individual
messages being dropped; the counters in `GET /api/v1/syslog/ingest` are the record, and they reset on restart.

## What is not built, as a checkable list

The named absences, in one place, so a reader does not have to reconstruct them from the sections above:

- **SCIM provisioning:** there is no SCIM provisioning. Accounts are created by an administrator; the identity provider
  does not provision people.
- **Kerberos:** no Kerberos/SPNEGO sign-in exists.
- **LDAP password bind:** no LDAP password-bind sign-in exists - the LDAP work is group import, not authentication.
- **SAML single logout:** there is no SLO endpoint, so signing out of NetShield does not end the IdP session.
- **SAML IdP-initiated:** IdP-initiated sign-in is refused by construction, because a response that answers no request has
  no request id to spend.
- **SAML account linking:** SAML account linking is not built; an assertion whose name matches a local account is refused.
- **OIDC refresh tokens:** within OIDC, refresh tokens are not implemented, so a session ends when its token does.
- **OIDC back-channel logout:** back-channel logout is not implemented; a sign-out at the IdP does not end a session here.
- **sFlow:** sFlow is not read; the flow collector speaks NetFlow v5, v9 and IPFIX.


Prose drifts: four times in this project a page denied a capability that had shipped, and fixing the sentence did not
stop the next one. So every limitation that says a *named* capability is absent carries a key here, and
`backend/tests/test_docs_set.py` checks each key against the route registry and the module tree. A claim fails the build
if the capability it denies is registered or the module it says does not exist does. Free prose above and below stays
free: this list is only for claims a machine can prove.

```json limitations
{
  "scim_provisioning": {
    "claim": "There is no SCIM provisioning",
    "absent_routes": ["/scim"],
    "absent_modules": ["backend/app/services/scim.py"]
  },
  "kerberos_signin": {
    "claim": "no Kerberos/SPNEGO",
    "absent_routes": ["/auth/kerberos", "/auth/spnego"],
    "absent_modules": ["backend/app/services/kerberos.py"]
  },
  "ldap_password_bind": {
    "claim": "no LDAP password-bind sign-in",
    "absent_routes": ["/auth/ldap"],
    "absent_modules": ["backend/app/services/ldap_bind.py"]
  },
  "saml_single_logout": {
    "claim": "There is no SLO endpoint",
    "absent_routes": ["/saml/slo", "/saml/logout"],
    "absent_modules": []
  },
  "saml_idp_initiated": {
    "claim": "IdP-initiated sign-in",
    "absent_routes": ["/saml/init", "/saml/idp-initiated"],
    "absent_modules": []
  },
  "saml_account_linking": {
    "claim": "SAML account linking",
    "absent_routes": ["/saml/link"],
    "absent_modules": []
  },
  "oidc_refresh_tokens": {
    "claim": "Within OIDC, refresh tokens",
    "absent_routes": ["/auth/oidc/refresh"],
    "absent_modules": []
  },
  "oidc_backchannel_logout": {
    "claim": "back-channel logout",
    "absent_routes": ["/auth/oidc/backchannel-logout"],
    "absent_modules": []
  },
  "sflow_collector": {
    "claim": "**sFlow**",
    "absent_routes": ["/sflow"],
    "absent_modules": ["backend/app/collectors/sflow.py", "backend/app/services/sflow_collector.py"]
  }
}
```

