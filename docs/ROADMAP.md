# NetShield roadmap: 200 additions

Two hundred capabilities a company running NetShield would actually ask for, grouped by area, each with a priority
(P1 = do first, P2 = next, P3 = when the rest is solid) and an effort tag (S = a day or two, M = about a week,
L = multi-week). Nothing already shipped is listed: the twenty detection and workflow additions delivered in the
previous phase (NSL rule language and Detection Studio, device drift, periodicity, DNS tunnelling, host egress,
scan classification, lateral path, TLS fingerprint inventory, assets, case view, triage queue, Sigma/STIX/syslog,
TAXII, ticketing, file transfer, authentication anomalies, rule regression, evidence packs, evaluation page) are
excluded, as are the features that already exist (users with hashed passwords and roles, TOTP MFA, sessions,
CSRF, health and readiness probes, retention purge, audit log table, live capture, Docker compose, the test suite).

## How to read the markers

An item ends with a done marker naming the test file that proves it, or a partial marker naming what does cover it and,
in brackets, what is missing when only part of the item ships (the rest is named in [LIMITATIONS.md](LIMITATIONS.md)).
No marker means not built.

The proof is a test file rather than a commit id on purpose. A commit id means something only in the repository it was
created in, and this document travels in a bundle that is committed again elsewhere, under a new hash: a marker naming
a hash would look verifiable and fail. A path resolves in any clone, and "which test proves this" is the question a
reviewer should be asking anyway. `backend/tests/test_roadmap.py` fails if a done item names a file that does not exist
or holds no test, if a partial does not say what is missing, if an item carries two markers, or if the numbering is not
exactly 1-200.

Where two candidate items overlapped, they were merged into one line and the merge is named. The count is exactly
200; it is not padded with variations of the same capability.

## A. Detection (1-30)

1. **Zeek log ingest** - read Zeek conn/dns/http/ssl logs as a capture source, mapping them onto the same flow model. `P1` `M` — **done** - backend/tests/test_zeek_flows.py
2. **Suricata EVE JSON ingest** - read eve.json alerts and flows as a capture source alongside the existing alert import. `P1` `M` — **done** - backend/tests/test_eve_flows.py
3. **NetFlow/IPFIX collector** - receive flow records over UDP and analyse them with the flow rules that do not need payload. `P1` `L` — **done** - backend/tests/test_netflow.py, backend/tests/test_netflow_collector.py, backend/tests/test_netflow_templates.py
4. **sFlow collector** - sampled-flow ingestion with an explicit note that sampling changes volume thresholds. `P2` `M`
5. **Rule dependency graph** - declare that one rule's findings require or exclude another's, and evaluate in dependency order. `P1` `M` — **done** - backend/tests/test_rule_dependencies.py
6. **Suppression rules with expiry and reason** - a first-class suppression object (scope, reason, expiry, author) that the UI can list and audit. `P1` `S` — **done** - backend/tests/test_suppressions.py
7. **Threshold profiles per environment** - named parameter sets (office, data centre, OT) selectable per project instead of one global set. `P1` `M` — **done** - backend/tests/test_threshold_profiles.py
8. **Detection rule dry-run against stored captures** - run a candidate rule over up to N stored captures and show hits before enabling it. `P1` `M` — **done** - backend/tests/test_dryrun.py
9. **Rule performance budget** - measure and report each rule's runtime per capture, and flag a rule that exceeds its budget. `P2` `S` — **done** - backend/tests/test_rule_budget.py
10. **Encrypted-traffic metadata rules** - JA4/JA4S-style fingerprinting and server-name heuristics for TLS without decryption. `P2` `M`
11. **QUIC and HTTP/3 visibility** - parse QUIC Initial packets for SNI and version so modern traffic is not a blind spot. `P2` `L`
12. **ICMP tunnelling detection** - payload-size and interval analysis for covert channels over ICMP. `P2` `S` — **done** - backend/tests/test_icmp_tunnel.py
13. **DHCP anomaly detection** - rogue server, starvation and rapid-lease-change detection from DHCP traffic. `P2` `M` — **done** - backend/tests/test_dhcp_anomaly.py
14. **NTP and other UDP amplification detection** - spot a host being used in, or targeted by, reflection. `P2` `S` — **done** - backend/tests/test_amplification.py
15. **SMB and RPC operation-level rules** - beyond volume: named-pipe use, share enumeration and remote service creation from flow plus alert metadata. `P2` `M`
16. **Kerberos ticket anomaly rules** - ticket-granting patterns visible in metadata: unusual service names, ticket lifetime outliers, golden-ticket timing shapes. `P2` `M`
17. **DNS over HTTPS detection** - identify DoH endpoints by certificate and SNI and report them as a policy question. `P2` `S`
18. **Tor and VPN exit detection** - match destinations against a locally maintained exit list, with an explicit freshness stamp. `P2` `S`
19. **Cloud metadata service access** - flag 169.254.169.254 and equivalent cloud metadata endpoints from internal hosts. `P1` `S` — **done** - backend/tests/test_cloud_metadata_rule.py
20. **Lateral movement over WinRM/RDP/SMB correlation** - chain per-protocol evidence into one movement narrative. `P2` `M`
21. **Data staging detection** - many reads from one host followed by one outbound transfer, as a cross-rule correlation. `P2` `M`
22. **Insider-risk egress baseline** - per-user (not per-host) egress profile when identity mapping exists. `P3` `M`
23. **Rule A/B evaluation mode** - run two parameter sets side by side on the same capture and report the difference. `P2` `M`
24. **False-positive feedback loop** - mark a finding as benign with a reason, and have the evaluation report use those marks. `P1` `M` — **done** - backend/tests/test_finding_marks.py
25. **Detection coverage map by ATT&CK technique** - which techniques have a rule, which are blind, per environment profile. `P2` `M`
26. **Custom indicator types** - hashes, URLs, user-agents and certificate fingerprints as first-class indicator kinds. `P2` `M`
27. **Retro-hunt** - run a new indicator or rule across every stored capture in the background and report hits. `P1` `L` — **done** - backend/tests/test_hunts.py
28. **Sensor health rule** - detect a capture source that stopped delivering, or a capture with no traffic where there should be. `P2` `S` — **done** - backend/tests/test_sensor_health.py
29. **Rule explanation export** - per finding, a human-readable "why this fired" paragraph generated from the indicator list. `P3` `S`
30. **Detection regression corpus** - a versioned set of small captures with expected results that CI runs on every change. `P1` `M` — **done** - backend/tests/test_corpus.py

## B. Analysis and investigation (31-50)

31. **Cross-capture entity timeline** - one host or user's activity across every capture, on one time axis. `P1` `M` — **done** - backend/tests/test_entity_timeline.py
32. **Flow pivot from any field** - click any field (port, app, ASN, JA3) to pivot into a filtered flow view. `P1` `S` — **done** - backend/tests/test_flow_pivot.py
33. **Saved investigations** - save a set of filters, notes and findings as a named investigation others can open. `P1` `M` — **done** - backend/tests/test_investigations.py
34. **Incident merge and split** - merge two incidents that are one event, split an incident whose parts are unrelated. `P1` `M` — **done** - backend/tests/test_incident_merge_split.py
35. **Analyst notebook per incident** - free-text notebook with timestamps and authorship, exportable. `P2` `S`
36. **Evidence timeline with annotations** - annotate timeline entries with "confirmed", "ruled out", "needs data". `P2` `M`
37. **Peer comparison** - compare a host's behaviour with its peer group (same role, same subnet) rather than the whole network. `P2` `M`
38. **Geographic and ASN enrichment offline** - bundle a local ASN/country database and enrich destinations without internet access. `P2` `M`
39. **Passive asset discovery from every capture** - build the asset list from DHCP, ARP, DNS and TLS names, not only IPs. `P2` `M`
40. **Service inventory** - what each internal host offers (open ports seen over time) with first/last seen. `P2` `M`
41. **Protocol deep-dive views** - dedicated views for DNS, TLS, SMB and HTTP showing the fields the rules used. `P2` `M`
42. **Packet-level drill-down when the capture is retained** - open the stored capture at the flow's time range and show the packets. `P2` `L`
43. **Search across findings, notes and indicators** - one search box with ranked results and filters. `P1` `M` — **done** - backend/tests/test_search.py
44. **Bulk actions on findings** - assign, suppress, tag or push a selection in one action, with an audit entry per item. `P1` `S` — **done** - backend/tests/test_bulk_actions.py
45. **Comparison of two captures** - diff two captures of the same network: new hosts, new services, changed baselines. `P2` `M`
46. **Root-cause hints** - correlate the earliest finding per incident and label it as the likely trigger, with the reasoning shown. `P3` `M`
47. **Investigation templates** - a checklist per incident category (phishing, scan, exfil) that records who checked what. `P2` `S`
48. **Analyst time tracking** - optional per-incident effort log so the team can see where time goes. `P3` `S`
49. **Entity risk history** - how a host's risk score moved across captures, with the findings that moved it. `P2` `M`
50. **Report builder** - compose a report from selected incidents, findings and notes with sections, then export PDF/Markdown. `P2` `M`

## C. Workflow and collaboration (51-70)

51. **SLA timers per severity** - each incident carries a response target and shows time remaining or breached. `P1` `M` — **done** - backend/tests/test_sla_timers.py
52. **Escalation policy engine** - rules like "unacknowledged high after 30 minutes pages the on-call". `P1` `M` — **done** - backend/tests/test_escalation.py, backend/tests/test_escalation_schedule.py
53. **On-call schedule** - a simple rotation per team with a current on-call owner shown on the incident. `P2` `M`
54. **Watchers and mentions** - add watchers to an incident and @mention a colleague in a note (in-app notification). `P2` `S`
55. **Comment threads on findings** - threaded discussion attached to a finding, with edit history. `P2` `M`
56. **Approval workflow for destructive actions** - deleting a capture or closing an incident as benign needs a second approver when configured. `P2` `M`
57. **Bulk assignment by rule and time** - "everything from this subnet this week goes to Dana". `P2` `S`
58. **Shift handover report** - a generated summary of what happened and what is open, per shift. `P2` `M`
59. **Case templates with required fields** - a case cannot close until the required fields are filled. `P3` `S`
60. **Tagging taxonomy** - admin-defined tags with colours and descriptions, usable on findings, incidents and assets. `P2` `S`
61. **Notification preferences per user** - which severities reach a person, by channel, quiet hours included. `P2` `M`
62. **Digest notifications** - a scheduled summary email or webhook instead of per-event noise. `P2` `M`
63. **Incident ownership transfer** - hand an incident to another analyst with a note, recorded in the timeline. `P2` `S`
64. **Playbook runner** - an ordered list of steps per incident type with checkboxes and an audit trail. `P3` `M`
65. **External collaborator role** - a project-scoped guest who sees only the incidents they are added to. `P2` `M`
66. **Findings inbox with keyboard shortcuts** - triage a queue without the mouse, with undo. `P2` `M`
67. **Duplicate incident detection** - warn when two incidents look like the same event before both are worked. `P2` `M`
68. **Comment and note export per incident** - take the whole discussion out as Markdown for a ticket. `P3` `S`
69. **Scheduled reports** - deliver the weekly report by email or webhook on a schedule. `P2` `M`
70. **Status page for consumers** - a read-only view a manager can open to see current open incidents and SLAs. `P3` `S`

## D. Interoperability (71-90)

71. **Syslog ingest** - receive RFC 5424/3164 events from other devices and store them as external alerts. `P1` `M` — **done** - backend/tests/test_syslog_ingest.py, backend/tests/test_syslog_correlation.py
72. **Webhook ingest with HMAC verification** - a documented inbound webhook contract so other tools can push alerts. `P1` `S` — **done** - backend/tests/test_webhooks.py
73. **STIX/TAXII push** - publish NetShield indicators to a TAXII collection instead of only pulling. `P2` `M`
74. **MISP export and import** - exchange events and attributes with a MISP instance. `P2` `M`
75. **OpenSearch/Elasticsearch export** - ship findings and incidents to an index with a documented mapping. `P1` `M` — **done** - backend/tests/test_opensearch_export.py
76. **Splunk HEC export** - HTTP Event Collector output with batching and retry. `P2` `M`
77. **ServiceNow incident create/update** - two-way sync of state for the ticketing integration. `P2` `M`
78. **PagerDuty and Opsgenie integration** - page on escalation with acknowledgement back into the incident. `P2` `M`
79. **Microsoft Teams and Google Chat notifications** - formatted cards, not raw JSON. `P2` `S`
80. **Jira status sync** - pull ticket status back onto the finding so the two do not disagree. `P2` `M`
81. **Generic bidirectional ticketing adapter** - one adapter interface with conformance tests, so a new vendor is a small addition. `P2` `M`
82. **LDAP/AD group import for membership** - map directory groups onto project membership on a schedule. `P1` `M` — **done** - backend/tests/test_directory_sync.py, backend/tests/test_ldap_client.py
83. **SAML 2.0 service provider** - sign-in through a corporate IdP, with attribute mapping to roles. `P1` `L` — **done** - backend/tests/test_saml_verification.py, backend/tests/test_saml_sp.py
84. **OIDC provider support** - the modern equivalent, with PKCE and token validation. `P1` `L` — **done** - backend/tests/test_oidc.py, backend/tests/test_oidc_linking.py, backend/tests/test_jwt_verify.py
85. **SCIM 2.0 user provisioning** - create, update and deactivate users from the IdP. `P2` `L`
86. **Export to a data lake** - Parquet export of flows and findings for long-term analytics. `P3` `M`
87. **Import from pcap index tools** - accept a Moloch/Arkime session id or an exported index as a source. `P3` `M`
88. **Bidirectional asset sync** - reconcile the asset inventory with a CMDB export by IP and MAC. `P2` `M`
89. **Notification templating** - admin-editable message templates per channel with field substitution. `P3` `S`
90. **Integration health dashboard** - per integration: last success, last error, queue depth, and a test button. `P2` `S`

## E. Security and identity (91-115)

91. **Per-project membership enforcement** - every project-scoped route checks membership server-side, with a test matrix over all routes. `P1` `M` — **done** - backend/tests/test_membership_sessions.py
92. **Sign out everywhere** - revoke all of a user's sessions in one action, by the user or an admin. `P1` `S` — **done** - backend/tests/test_membership_sessions.py
93. **Session inventory** - list a user's active sessions with device, address, last use, and revoke individually. `P2` `S` — **done** - backend/tests/test_membership_sessions.py
94. **Password policy configuration** - length, reuse history and expiry, enforced server-side and documented. `P2` `S`
95. **Account lockout and unlock** - progressive lockout after repeated failures, with an admin unlock. `P1` `S` — **done** - backend/tests/test_auth.py
96. **API tokens with scopes** - long-lived tokens per integration, scoped to actions and projects, revocable. `P1` `M` — **done** - backend/tests/test_api_tokens.py
97. **Token rotation and expiry warnings** - rotation without downtime and a warning before expiry. `P2` `S`
98. **Database encryption at rest for secrets** - encrypt stored integration secrets and MFA seeds with a key from the environment. `P1` `M` — **done** - backend/tests/test_secrets_at_rest.py
99. **Key rotation for encrypted secrets** - re-encrypt with a new key without downtime, with a documented procedure. `P2` `M` — **done** - backend/tests/test_secrets_at_rest.py
100. **Audit log with before/after** - every state-changing action records the prior and new value, and the log is append-only. `P1` `M` — **done** - backend/tests/test_audit.py
101. **Audit log export and retention** - export to a file or SIEM, and a retention policy distinct from data retention. `P2` `S`
102. **Tamper-evident audit chain** - hash-chain each audit entry so a deleted or edited row is detectable. `P2` `M`
103. **Rate limiting on all endpoints** - per-IP and per-user budgets with clear 429 responses, not only on auth. `P1` `M` — **done** - backend/tests/test_shared_rate_limit.py, backend/tests/test_hardening.py
104. **Secure headers everywhere** - CSP, frame-ancestors, referrer policy, HSTS when TLS is on. `P1` `S` — **done** - backend/tests/test_hardening.py
105. **Secret scanning in CI** - fail the build if a credential-looking string is committed. `P1` `S` — **done** - backend/tests/test_secret_scan.py
106. **Dependency vulnerability gate** - a pinned dependency set checked against advisories in CI. `P1` `M` — **done** - backend/tests/test_dependency_gate.py
107. **SBOM generation** - CycloneDX SBOM per release, attached to the build. `P1` `S` — **done** - backend/tests/test_sbom_and_versioning.py
108. **Threat model document in the product** - a page that states the trust boundaries, assets and attacker capabilities. `P1` `M` — **done** - backend/tests/test_docs_set.py
109. **Security model page in the UI** - what the product does and does not protect, readable by a customer's security team. `P1` `S` — **done** - backend/tests/test_security_model.py
110. **Role permission matrix page** - a generated table of which role can do what, kept in sync with the route registry. `P2` `S`
111. **Two-person rule for role changes** - promoting to admin requires a second admin's confirmation. `P3` `M`
112. **IP allow-list for admin actions** - restrict admin routes to configured networks. `P2` `S`
113. **Session fixation and cookie hardening tests** - automated tests that assert cookie flags and rotation on login. `P1` `S` — **done** - backend/tests/test_session_hardening.py, backend/tests/test_auth.py, backend/tests/test_https.py
114. **Brute-force alerting** - surface failed sign-ins per account and per address in the UI and as a finding. `P2` `S`
115. **Data classification labels** - mark projects as containing sensitive data and apply stricter retention and export rules. `P3` `M`

## F. Deployment and operations (116-135)

116. **Dockerfile and compose for the full stack** - images that build in CI and run with a documented health check, and executed by the owner on 2026-12-29: `docker compose build && docker compose up -d`, with the health route answering on 127.0.0.1:8080. `P1` `M` — **done** - backend/tests/test_deploy_assets.py, backend/tests/test_container_assets.py
117. **Kubernetes manifests** - deployment, service, ingress, PVC, probes, resource limits, and a documented values file. `P1` `M` — **done** - backend/tests/test_deploy_assets.py
118. **Helm chart** - parameterised chart with sane defaults and a README per value. `P2` `M`
119. **systemd unit** - a hardened unit (no new privileges, protect-system, private tmp) for a native install. `P1` `S` — **done** - backend/tests/test_deploy_assets.py
120. **One-command install** - a script a careful non-expert can run that checks prerequisites and finishes with a working sign-in. `P1` `M` — **done** - backend/tests/test_deploy_assets.py
121. **Upgrade command with backup first** - one command that backs up, migrates, and rolls back on failure. `P1` `M` — **done** - backend/tests/test_deploy_assets.py
122. **Offline/air-gapped install** - a bundle of wheels, frontend assets and the base image, installable with no internet. `P1` `M` — **partial** - backend/tests/test_offline_install.py (the bundle carries wheels and frontend assets only; docs/INSTALLATION.md and LIMITATIONS.md both record that it produces no container image, so the base image this item names is not in the bundle - build it from the tree with `docker compose build`)
123. **Reverse-proxy examples with TLS** - nginx, Caddy and Traefik configurations that pass the security review. `P1` `S` — **partial** - backend/tests/test_reverse_proxy_assets.py (three examples written and checked against the app; the nginx example was loaded by the owner on 2026-12-29 and the Caddy example was loaded and exercised in this environment on 2026-12-29 (TLS, HTTP/2, security headers, request_body max_size and X-Forwarded-For overwrite all observed with curl; the plain-HTTP redirect and a publicly trusted certificate remain unproven because port 80 is privileged and only a self-signed certificate can be made here), the Traefik example is still unchecked by anyone - validate with `nginx -t -c deploy/reverse-proxy/nginx.conf`, `caddy validate --config deploy/reverse-proxy/Caddyfile`, and a Traefik startup with `--configFile`)
124. **Configuration validation at startup** - refuse to start with a clear message when a setting is missing or unsafe. `P1` `S` — **done** - backend/tests/test_startup_config.py
125. **Environment parity check** - a command that reports differences between a running instance and the documented baseline. `P3` `S`
126. **Blue/green upgrade notes and scripts** - run two instances against one database safely, with a documented cutover. `P2` `M`
127. **Resource sizing guide with measurements** - how much CPU, RAM and disk per capture size, from measured runs. `P2` `S`
128. **Container health and restart policy tests** - assert the probes and restart behaviour in CI with a real container run. `P2` `M`
129. **Log shipping examples** - filebeat/vector configuration for the JSON logs. `P2` `S`
130. **Metrics endpoint and dashboards** - Prometheus metrics plus a Grafana dashboard JSON for the shipped metrics. `P1` `M` — **done** - backend/tests/test_observability.py, backend/tests/test_dashboard.py
131. **Structured JSON logs with request ids** - every log line carries a request id, actor and route, and the id is returned to the client. `P1` `S` — **done** - backend/tests/test_observability.py
132. **Diagnostics bundle** - one download with configuration, versions, recent logs, queue state and a database health report, with secrets removed. `P1` `M` — **done** - backend/tests/test_observability.py
133. **Graceful shutdown and resume** - finish or safely park running analyses on SIGTERM, and resume queued work on start. `P1` `M` — **done** - backend/tests/test_queue.py
134. **Background worker queue** - analysis runs in a worker with a queue, so a large capture never blocks the UI. `P1` `L` — **done** - backend/tests/test_queue.py
135. **Worker scaling and concurrency controls** - run more than one worker safely, with a documented concurrency model. `P2` `M`

## G. Data lifecycle (136-153)

136. **Forward-safe schema migrations** - numbered migrations with a recorded schema version, applied on start, never destructive without a flag. `P1` `M` — **done** - backend/tests/test_migrations.py
137. **Backup command** - a consistent online backup of database and capture files with a manifest. `P1` `S` — **done** - backend/tests/test_data_lifecycle.py
138. **Restore command** - restore from a backup into a fresh instance, verified by a test that reads the data back. `P1` `S` — **done** - backend/tests/test_data_lifecycle.py
139. **Scheduled backups with retention** - a job that keeps N daily and M weekly backups and reports failures. `P2` `S`
140. **Retention policy per data class** - captures, flows, findings, audit and reports each with their own retention. `P1` `M` — **done** - backend/tests/test_retention_classes.py
141. **Retention job with dry-run** - show what would be deleted before deleting it, and record what was deleted. `P1` `S` — **done** - backend/tests/test_retention_classes.py
142. **Project export** - a single archive of one project's data that another instance can import. `P1` `M` — **done** - backend/tests/test_data_lifecycle.py
143. **Project import with conflict handling** - import into a fresh or existing instance with a documented id strategy. `P1` `M` — **done** - backend/tests/test_data_lifecycle.py
144. **Capture storage tiering** - move old capture files to cold storage and keep the derived data queryable. `P2` `M`
145. **Database vacuum and integrity check** - a maintenance command with measured results. `P2` `S`
146. **Disk usage forecasting** - estimate days until full from recent growth and warn in the UI. `P2` `S`
147. **Data deletion requests** - delete everything about one host or one project on request, with an audit record. `P2` `S`
148. **Import of historical captures in bulk** - a directory import that queues every pcap and reports failures per file. `P2` `M`
149. **Retention for evidence packs** - packs kept for a stated period and then removed, with the signature ledger retained. `P3` `S`
150. **Schema version compatibility check** - refuse to run with a database newer than the code. `P1` `S` — **done** - backend/tests/test_schema_compat.py
151. **Data integrity report** - orphaned rows, missing capture files and inconsistent counters, listed rather than hidden. `P2` `S`
152. **Storage encryption for capture files** - encrypt pcaps at rest with the same key management as secrets. `P3` `M`
153. **Sample-data mode** - a demo dataset installable in one command for evaluation, clearly marked as demo data. `P3` `S`

## H. Performance and scale (154-169)

154. **Incremental capture analysis** - analyse only new packets when a capture grows, instead of re-reading the file. `P1` `L` — **done** - backend/tests/test_incremental_analysis.py
155. **Streaming flow aggregation without full retention** - bound memory for very large captures with a documented eviction policy. `P1` `M` — **done** - backend/tests/test_flow_retention.py
156. **Query pagination everywhere** - no endpoint returns an unbounded list, enforced by a test. `P1` `S` — **done** - backend/tests/test_pagination.py
157. **Database index review with measurements** - add indexes where measured queries are slow, and record before/after timings. `P1` `S` — **done** - backend/tests/test_query_plans.py
158. **Cursor-based pagination for large tables** - stable paging for findings and flows. `P2` `M`
159. **Parallel rule evaluation** - evaluate independent rules in parallel with a measured speed-up. `P2` `M`
160. **Capture analysis progress that survives a reload** - progress and stage visible after reconnecting. `P2` `S`
161. **Load test harness with published numbers** - a repeatable load test (API and analysis) with the measured results in the docs. `P1` `M` — **done** - backend/tests/test_load_script.py
162. **Frontend performance budget** - a measured bundle size and first-render budget, checked in CI. `P2` `S`
163. **Large table virtualisation** - render 100k-row tables without freezing the browser. `P2` `M`
164. **Backpressure for ingest** - reject or queue uploads when the worker queue is saturated, with a clear error. `P2` `S`
165. **Compression of stored derived data** - store large JSON blobs compressed with a measured saving. `P3` `S`
166. **Memory ceiling guard** - abort an analysis that exceeds a configured memory ceiling and report it. `P2` `M`
167. **Cache of hot aggregate queries** - cache the dashboard aggregates with invalidation on new analysis. `P2` `M`
168. **Database connection pool sizing** - a documented and tested pool configuration under concurrent load. `P2` `S`
169. **Analysis throughput regression test** - fail CI if packets/second drops more than a set percentage. `P2` `M`

## I. User experience (170-187)

170. **First-run setup wizard** - create the admin, choose a data directory and retention, and finish with a test capture analysed. `P1` `M` — **done** - backend/tests/test_setup_wizard.py
171. **Empty states that teach** - every page explains what it will show and how to get there. `P2` `S`
172. **Global search with keyboard access** - one shortcut, ranked results across entities. `P2` `M`
173. **Dark and light themes** - a light theme that passes contrast checks. `P2` `M`
174. **Accessible forms and tables** - labels, focus order, contrast and screen-reader checks in the browser tests. `P2` `M`
175. **Responsive layout for tablets** - usable on a 1024-wide tablet for on-call work. `P3` `M`
176. **Inline help with a glossary** - hover definitions for rule ids, scores and metrics. `P2` `S`
177. **Onboarding checklist for a new analyst** - a short guided path through the first investigation. `P3` `S`
178. **Saved views and filters** - save a filter set per page and share it with the team. `P2` `M`
179. **Bulk selection with shift-click** - select ranges in any table. `P2` `S`
180. **Column chooser and persistence** - show, hide and reorder columns, remembered per user. `P2` `M`
181. **Chart interactions** - zoom, brush and drill from any chart into the underlying rows. `P2` `M`
182. **Copy-as links for any entity** - copy a stable deep link for a finding, incident, asset or host. `P1` `S` — **done** - backend/tests/test_deep_links.py
183. **Notification centre in the app** - a bell with unread items, not only toasts. `P2` `M`
184. **Progress and cancellation for long jobs** - cancel a running analysis from the UI with a confirmation and an audit entry. `P1` `S` — **done** - backend/tests/test_analysis_cancel.py
185. **Error pages with a request id** - every error shows the id an admin can search in the logs. `P1` `S` — **done** - backend/tests/test_error_reference.py
186. **Localisation scaffolding** - extract user-facing strings and ship one additional language to prove the pipeline. `P3` `M`
187. **Print-friendly report layout** - reports print without the app chrome. `P3` `S`

## J. Documentation and quality (188-200)

188. **Install guide for three environments** - native, Docker and Kubernetes, each ending in a verified sign-in. `P1` `M` — **partial** - backend/tests/test_deploy_assets.py (the native install is verified as far as the runtime - the offline bundle installs into a fresh virtualenv with the network removed and the package imports - while install.sh was only syntax-checked and dry-run, so the service user, the systemd unit and starting the service were never executed; the README's own native path - `make install` then `make run` from a clean checkout - was executed end to end on 2026-12-29 and answered on /api/v1/health, /api/v1/ready and /; the Docker and Kubernetes paths were executed by the owner on 2026-12-29 but are not covered by the suite)
189. **Administrator guide** - users, roles, projects, retention, backups, upgrades and where the logs are. `P1` `M` — **done** - backend/tests/test_docs_set.py
190. **Operator runbook** - what to do when a capture fails, the worker dies, the disk fills, the database is locked, or a certificate expires. `P1` `M` — **done** - backend/tests/test_docs_set.py
191. **API reference generated from the route registry** - request and response shapes, auth, errors, pagination, kept current by a test. `P1` `M` — **done** - backend/tests/test_docs_set.py
192. **Upgrade guide with a version policy** - what a minor and major upgrade promise, and the steps for each. `P1` `S` — **done** - backend/tests/test_docs_set.py
193. **Threat model** - assets, trust boundaries, attacker capabilities and mitigations, reviewed with the code. `P1` `M` — **done** - backend/tests/test_docs_set.py
194. **Architecture decision records** - one page per significant decision with the alternatives and why. `P2` `M`
195. **CI pipeline** - lint, type check, full test suite, coverage threshold, SBOM, and a published report. `P1` `M` — **partial** - backend/tests/test_ci_assets.py (.github/workflows/ci.yml runs ruff, the full test suite, secret scanning, the dependency gate, the regression corpus and the coverage threshold; it has no mypy step and no SBOM step, so the SBOM and the published report come from scripts/make_sbom.py and scripts/make_test_report.py and not from CI)
196. **Coverage threshold with a ratchet** - measured coverage that cannot go down without an explicit decision. `P1` `S` — **done** - backend/tests/test_ci_assets.py
197. **Changelog and versioning policy** - semver with a changelog entry per release, generated from commits where possible. `P1` `S` — **done** - backend/tests/test_sbom_and_versioning.py
198. **Test report published per run** - every test's purpose and result, generated, not written by hand. `P2` `M`
199. **Reference deployment review checklist** - a pre-production checklist a customer's security team can work through. `P2` `S`
200. **Documentation tests** - examples in the docs are executed in CI so they cannot rot. `P2` `M` — **done** - backend/tests/test_docs_set.py
