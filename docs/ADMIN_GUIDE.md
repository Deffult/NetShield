# Administrator guide

Day-to-day administration of a running NetShield: accounts, projects, rules, retention, integrations and the audit log.
Installation is in [INSTALLATION.md](INSTALLATION.md); investigating incidents is in [USER_GUIDE.md](USER_GUIDE.md).

## Roles

| Role | Can do |
| --- | --- |
| `viewer` | Read everything in their projects; no changes, no uploads |
| `analyst` | Everything a viewer can, plus upload and re-analyse captures, triage findings, change incident status, write notes, create reports, push tickets |
| `admin` | Everything, plus users, projects and membership, detection rules and thresholds, indicators and feeds, integrations, retention, security and the audit log |

Roles are enforced server-side on every route; the browser only hides what the API would refuse. Project membership
scopes what a non-admin sees: a user who belongs to no project sees an empty application, and the Incidents page says so
rather than implying the network is clean.

## Accounts

* **Create** in Settings, or `POST /api/v1/users`. A new account is created with `must_change=1`, so its first sign-in
  forces a password change before anything else works.
* **Lockout** is automatic: 5 failed sign-ins lock the account for 15 minutes. An admin can clear it.
* **Sessions** can be listed and revoked per user, and a user can sign out everywhere.
* **Password reset** is not self-service: there is no email loop. An administrator sets another account's password with
  `PATCH /api/v1/users/{id}` `{"password": "..."}`.
* **Second factor** is TOTP with recovery codes, enabled per account.

## Single sign-on with OpenID Connect

An admin configures one provider; users then sign in at the IdP and come back with a session. `GET /api/v1/auth/oidc/provider`
is public and returns only what a sign-in page needs (issuer, client id, authorization endpoint, scopes), never the secret.

* `PUT /api/v1/auth/oidc/provider` (admin) takes the issuer, client id, the three endpoints, an optional client secret, the
  role claim name and a role map. The provider's JWKS is fetched at configuration time and stored, so a sign-in does not
  depend on the IdP being reachable for metadata. https is required except for loopback.
* `POST /api/v1/auth/oidc/start` returns the authorization URL (state, nonce, PKCE S256) and sets an HttpOnly binding
  cookie scoped to `/api/v1/auth/oidc`.
* `GET /api/v1/auth/oidc/callback?code=...&state=...` claims the flow with a single conditional UPDATE, checks the cookie,
  exchanges the code, verifies the ID token, compares the nonce, maps the role, and starts a session.

What it refuses, each with a test:

* A state that is unknown, expired or already used. The claim is one atomic statement, so two callbacks carrying the same
  state cannot both succeed - including when they arrive at the same time.
* A callback without the binding cookie, or with the wrong one. It fails closed: the state alone is never enough.
* A token with a bad signature, `alg:none`, an HMAC algorithm, the wrong issuer, the wrong audience, an expired `exp`, a
  future `nbf`, or a nonce that is not the one this flow sent.

**Roles.** The role comes from `role_claim` (for example `groups`) through the explicit `role_map`
(`{"netshield-admins": "admin"}`). A claim value that is not in the map produces `default_role`, which is `viewer` and
**cannot be configured as `admin`** (the configuration is refused). A token claiming `admin`, `Administrators` or any other
admin-looking value that the map does not name lands on `viewer`. A user created by SSO has no usable password, so password
sign-in for that account is impossible.

**Account linking is off by default, and a matching name never links.** A username or an email at an identity provider is
chosen by the person signing up there, so linking on the name alone would let anyone who registers `admin` at the provider
inherit the local administrator. If a sign-in arrives for a name that already exists locally:

* with linking off (the default) it is refused with `409 account_conflict` and an audit entry `oidc.link_refused`;
* with `link_existing_accounts: true` on the provider (an explicit admin decision) it is linked only when the provider
  asserts `email_verified: true` **and** the token's email matches the email recorded on the local account exactly. A
  local account with no recorded email never links. Every refusal is audited with its reason (`linking_disabled`,
  `email_not_verified`, `email_mismatch`), and a refused link changes nothing on the local account.

An administrator records a local account's email with `PATCH /api/v1/users/{id}` `{"email": "..."}`; that is the value a
verified SSO email is compared against, so only an admin may set it and every change is audited with the old and the new
value. A linked account keeps its existing role and password.

A refused sign-in is shown to the person as a plain page (no script) saying what happened, telling them to contact their
administrator, and quoting the error code as a reference; anything that is not a browser request gets the same reason as
JSON.

Not implemented: refresh tokens, RP-initiated logout and back-channel logout, SCIM provisioning, more than one provider,
mapping IdP groups onto project membership (an SSO user starts as a member of nothing until someone adds them), and any UI
page for configuring SSO. **Interop with a real IdP is untested** - the flow is exercised against a local provider with real
signatures, not against Okta, Entra or Keycloak.

## Single sign-on with SAML 2.0

An admin configures one SAML 2.0 identity provider; users then sign in at the IdP and come back with a session. The flow
is service-provider initiated: NetShield makes the AuthnRequest, and only a response that answers one of its own requests
is accepted. `GET /api/v1/saml/provider` is public and returns only what a sign-in page needs (`enabled`, `name`), never
the configuration.

**Settings, and where they live.** The provider has no environment variable: it is one row in the `saml_providers` table,
written only through `PUT /api/v1/saml/config`, so it travels with the database and a backup covers it. The settings that
do come from the environment are the ones every sign-in path shares:

* `NETSHIELD_SESSION_HOURS` (default 12, accepted range 1-720) is the session lifetime, and the session cookie is issued
  with it as its `max_age`.
* `NETSHIELD_COOKIE_SECURE`, or serving HTTPS with `NETSHIELD_TLS_CERT`/`NETSHIELD_TLS_KEY`, puts the `Secure` flag on
  both the session cookie and the sign-in binding cookie.

The pending sign-in attempts are `saml_requests`: one row per flow started, removed with the provider.

**Configuring the identity provider.**

* `GET /api/v1/saml/metadata` (public) returns the service provider metadata to hand to the IdP: `sp_entity_id` as the
  entityID, `acs_url` as the assertion consumer service over HTTP-POST, `WantAssertionsSigned="true"`,
  `AuthnRequestsSigned="false"`, and the unspecified NameID format. It answers `404 sso_not_configured` until a provider
  exists.
* `PUT /api/v1/saml/config` (admin) takes `idp_entity_id`, `sso_url`, `sp_entity_id`, `acs_url`, `certificate`,
  `attribute` (default `memberOf`), `role_map`, `default_role` (default `viewer`), `name` (default `SAML`) and `enabled`.
  `idp_entity_id` is what the assertion's `Issuer` is compared against; `sp_entity_id` is the `Audience` the assertion
  must carry. `sso_url` and `acs_url` must be absolute http(s) URLs and must be https unless the host is loopback
  (`127.0.0.1`, `localhost`, `::1`): assertions travel over that connection, so plain http to a remote host is refused
  rather than warned about. `certificate` is the IdP's signing certificate in PEM and is required; it is parsed when
  saved, so a wrong certificate is refused at configuration time and not at the first sign-in.
* `GET /api/v1/saml/config` (admin) returns the configuration without the certificate: `has_certificate` says whether one
  is stored, and the certificate itself is never sent back.
* `DELETE /api/v1/saml/config` (admin) removes the provider and every pending sign-in attempt in one step.
* Every change is audited: `saml.configure` records the endpoints, the attribute, the role map and the default role with
  the certificate's SHA-256 rather than the certificate, and `saml.disable` records the removal.

**What happens on a sign-in.** `GET /api/v1/saml/login` (public) writes one request row, sets the binding cookie
`ns_saml_request` (HttpOnly, SameSite=Lax, scoped to `/api/v1/saml`, valid for 10 minutes) and redirects to the IdP with
the AuthnRequest over the HTTP-Redirect binding. The IdP posts the response to `POST /api/v1/saml/acs` (public), which
verifies the assertion before anything reads it and then:

* spends the response's `InResponseTo` against the request row with a single conditional UPDATE, so a request id is used
  once even when two responses carrying it arrive at the same time;
* requires the binding cookie and compares it with the stored hash, so the request id alone is never enough - only the
  browser that started the flow can finish it;
* maps the role, creates or updates the local user, starts a session (HttpOnly, SameSite=Strict, path `/`) and redirects
  to `/`.

**Roles.** The role comes from the attribute named in `attribute` through the explicit `role_map`
(`{"netshield-admins": "admin"}`). Every value in the map must be `viewer`, `analyst` or `admin`; an attribute value that
is not in the map is ignored, and when several mapped values are present the highest role wins. A user with no mapped
value gets `default_role`, which is `viewer` and **cannot be configured as `admin`** (the configuration is refused). The
role is re-read at every sign-in, so a change in the directory takes effect at the user's next sign-in and is audited as
`user.role_from_sso` with the old and the new role. A user SAML creates is given a random password nobody knows, so
password sign-in for that account is impossible. SAML sets the global role only: it does not add anyone to a project, so
an SSO user starts as a member of nothing.

**Account linking is off, and a matching name never links.** A name at an identity provider is chosen by whoever registers
there, so an assertion whose name matches an existing local account is refused with `409 account_conflict` and an audit
entry `saml.link_refused`. SAML has no linking path at all; only OIDC has one, and it needs an administrator to switch it
on and a verified email that matches exactly. An account SAML itself created is matched on the pair (`saml_issuer`,
`saml_subject`), never on the name.

**What it refuses.** Each of these is a refusal, not a warning, and the reason is audited as `saml.assertion_rejected`
with its code:

* a response that is not base64, carries no `SAMLResponse`, or is larger than 256 KiB (`413 response_too_large`);
* a document with a DOCTYPE, which is refused before it is parsed, and a document that is not well-formed XML;
* a response that does not hold exactly one assertion, an assertion with no signature or more than one, a signature that
  does not reference that assertion by id, or an assertion that carries a comment;
* a signature that is not rsa-sha256 over a sha256 digest with canonical XML and the enveloped-signature transform; SHA-1
  and every other transform are refused;
* a signature that does not verify against the configured certificate, an `Issuer` that is not `idp_entity_id`, an
  `Audience` that is not `sp_entity_id`, a `Recipient` that is not `acs_url`, an assertion that is not valid yet, or one
  that has expired or does not say when it expires (120 s of clock skew is allowed either way);
* a response that answers no request this service started, one whose request id was already spent
  (`invalid_request_id`), or one whose request expired after 10 minutes (`expired_request`);
* a browser without the binding cookie or with the wrong one (`missing_binding`, `invalid_binding`);
* a disabled account (`403 account_disabled`), or a name that already exists locally (`409 account_conflict`).

A person who lands on a refusal gets a plain page (no script) that says what happened, tells them to contact their
administrator and quotes the code as a reference; anything that is not a browser request gets the same reason as JSON. A
successful sign-in is audited as `login` with `via: saml`, the issuer, the mapped role and the attribute value that
produced it.

**Not supported.** Single logout is the known gap: the route registry has seven `/saml` routes and none is a logout or
SLO endpoint, so signing out of NetShield ends the local session and leaves the identity provider's session open - treat
the IdP as the place to end a session. Also absent: IdP-initiated sign-in (a response that answers no request has no
request id to spend, so it is refused by construction), encrypted assertions, a signed AuthnRequest (`AuthnRequestsSigned`
is false in the metadata), more than one trusted signing certificate at a time (rotation is a coordinated change: upload
the new certificate with `PUT /api/v1/saml/config`), attribute-to-project membership, account linking, and any UI page for
configuring SAML - the provider is configured through the API and the metadata only. **Interop with a vendor IdP is
untested**: the flow is exercised against a local provider, not against Okta, Entra or Keycloak.

## API tokens for integrations

A browser signs in with a session cookie; an integration should not. API tokens are the credential for that:

* `POST /api/v1/auth/tokens` creates one with a name, scopes (`read`, `write`), an optional `project_id` and an optional
  `expires_at`. The secret (`ns_...`) is returned **once**; there is no endpoint that shows it again, and only its SHA-256
  digest is stored.
* Scopes cap the role: `read` acts as a viewer, `read`+`write` as an analyst. **A token is never an admin**, because a
  token that can create users or change retention can lock the owner out. Administrator actions stay a human session.
* A token bound to a project cannot read or write another project, including through `/projects/{id}/...` and a
  `project_id` query parameter.
* `GET /api/v1/auth/tokens` lists tokens without secrets (an admin sees every token, a user sees their own);
  `DELETE /api/v1/auth/tokens/{id}` revokes one and it stops working on the next request. Revocation, creation and the
  owner are recorded in the audit log.
* An admin can issue a token for another user with `user_id`, which is how you give a service account a credential
  without knowing its password.

Not implemented: per-endpoint scopes finer than read/write, token rotation with an overlap window, and rate limiting
that is per token rather than per caller (a token is a caller, so it shares the caller budget).

## Projects and membership

Every capture belongs to a project. Membership is explicit: add a user to a project with a role (`viewer`, `analyst`,
`admin`). The first admin is bootstrapped once and audited as `membership.bootstrap`. Removing a member removes access to
that project's captures, findings and incidents immediately.

## Detection rules and thresholds

Rule thresholds live in the Detection page and are stored in the database, so a change needs no restart. Every change is
audited with the previous value. Custom rules have a revision history: an edit creates a revision, and a rule can be
tested against a capture before it is saved. [DETECTION_RULES.md](DETECTION_RULES.md) says what each rule looks for and
its known blind spots.

## Threshold profiles per environment

An office, a data centre and an OT network do not share thresholds. A **threshold profile** is a named set of per-rule
parameter overrides that a project selects; the rules keep their own defaults, so a profile only says what it changes.

* `GET /api/v1/threshold-profiles` lists them, default first. The default is a real row named `default`, created at first
  start with no overrides - explicit and inspectable, so "which thresholds was this capture analysed with?" always has an
  answer. It cannot be deleted or carry overrides; a named profile is the way to change behaviour.
* `POST /api/v1/threshold-profiles` with `{name, description, params: {rule_id: {param: value}}}`; `PATCH` to change the
  overrides, `DELETE` only when no project uses it.
* `PUT /api/v1/projects/{id}/threshold-profile` with `{profile_id}` selects one; `null` restores the default. A project
  with no selection uses the default profile.
* **Resolution order, most specific first:** a rule's own stored parameters win **if an admin has edited that rule**
  (tracked as `edited_at`), then the project's profile override, then the rule's built-in default. So an explicit
  per-rule edit on the Detection page is never quietly overridden by an environment profile, and a profile can still
  tune rules nobody has hand-edited.

Not implemented: profiles scoped per capture rather than per project, and a UI page for managing profiles (the API is
there; the Detection page still edits the global rule parameters).

## Rule dependencies

Two rules can describe the same event from different angles, and a finding can rest on evidence another rule did not
produce. A rule declares that with two class attributes, both scoped to the finding's **entity** (the same host):

* `requires` - the finding only stands when at least one of the named rules also reported that host. `NS-R017` (scan
  type classification) requires `NS-R001` or `NS-R002`: it has its own port thresholds, so without the edge it can
  classify a source as a scan that no scan finding exists for.
* `excludes` - the finding is explained by the named rule's finding on that host. `NS-B001` (behavioural baseline
  deviation) excludes `NS-R001`/`NS-R002`: a host that is scanning is deviating, and reporting both counts one event
  twice.

How it behaves:

* Rules run in dependency order (a required rule runs first), computed by a topological sort. An unknown rule id or a
  cycle raises at import, so a bad declaration cannot reach an analysis.
* Every drop is recorded: `dependency_drops` in the analysis summary and its audit entry, with the rule, the entity and
  the reason (`requires_missing` with the rules that were missing, or `explained_by` with the rules that explained it).
  Nothing disappears quietly.
* If **every** rule a finding requires is switched off, the dependency cannot be evaluated: the finding is kept and a
  note (`dependency_disabled`) is recorded. A deliberate configuration change must not silently delete a rule's output.
* `GET /api/v1/detection-dependencies` returns the graph - every edge with the sentence that justifies it - and the
  evaluation order.

Not implemented: analyst-defined edges (they are code declarations, not settings), edges on anything other than the
finding's entity (no time-window or project-wide dependencies), and any UI for the graph.

## Dry-running a rule

`POST /api/v1/detection-rules/{rule_id}/dry-run` with `{"capture_ids": [1, 2], "params": {...}}` evaluates a rule against
the flows already stored for those captures and reports hits, with a sample of each, **without writing anything**: no
findings, no analysis job, no audit row, and the rule's saved configuration is unchanged. That is what makes it safe to
try a threshold change before saving it.

What it can see is bounded by what the analysis stored - the flow table (addresses, ports, protocols, byte and packet
counts, timing, application label, TCP flags). Rules that need DNS answers, ARP, TLS hellos, imported alerts or persisted
baselines have that evidence in memory during a real analysis and not in the database. The response says so per rule
(`context_limit`) and the note explains that a zero from such a rule is not a zero in reality.

## Suppressions

A suppression records that an analyst has decided a finding is expected. It is not a deletion and not a hidden mute: it
carries **what** is suppressed, **why**, **who** decided and **until when**.

* `POST /api/v1/suppressions` with `scope: "rule"` (a rule's findings for one entity, e.g. "NS-R001 for 192.168.1.14 is
  our scanner") or `scope: "finding"` (one finding id). A reason of at least 8 characters is required; an expiry is
  optional but recommended.
* **An expiry ends the suppression by itself.** The read path evaluates `expires_at` on every request, so there is no
  cleanup job to run and nothing to remember: once the time passes, the findings are back. A revoked suppression behaves
  the same way immediately.
* Suppressed findings are not deleted and not hidden. `GET /api/v1/findings` reports `suppressed: <count>` and leaves them
  out unless `?include_suppressed=1`, in which case each carries `suppressed: {id, reason, by, expires_at}`. A finding's
  detail always shows its suppression.
* Creating and revoking are audited with the reason and the author, so a suppression can be questioned later.
* `GET /api/v1/suppressions?active=0` lists expired and revoked rows too, which is how you audit what was suppressed and
  why.

Not implemented: a UI page for suppressions (the API and the findings flag are there), and suppression of a whole
category or of an incident rather than a rule/entity or a single finding.

## Bulk actions on the triage queue

One decision, applied to a selection, recorded per item. `POST /api/v1/triage/bulk` takes an `action` of `assign`,
`status`, `suppress`, `tag` or `untag` and a selection: either `ids: [1, 2, 3]` or a `filter` object. A request with
neither is refused, and a request with both is refused: a selection has to mean one thing.

* **Filters** (findings): `rule_id`, `severity`, `min_risk`, `max_risk`, `capture_id`, `incident_id`, `src_ip`,
  `status`, `assignee`, `tag`, `since`, `until`. Incidents accept the same set minus the finding-only keys. An unknown
  filter key is refused rather than ignored, because a filter that silently did nothing would apply the action to more
  items than the analyst asked for.
* **The cap is 500 items.** A selection larger than that is refused with the count so the analyst narrows it; nothing is
  silently truncated.
* **Every item goes through the same path as a single-item edit**, so each one produces its own `triage.update` audit
  row with its own detail. One `triage.bulk` row names the action, the selection and the applied/failed counts.
* **Partial failure is reported, not hidden.** An id that is not in a project the caller can act on comes back in
  `items` with `ok: false` and a reason, while the rest still apply.
* `suppress` needs `suppression_minutes` and a reason of at least 8 characters, exactly like the single-item route.
* `dry_run: true` resolves the selection and returns it with `wrote: false`; it writes no triage row, no tag and no audit
  entry.

Not implemented: bulk **push to a ticketing target** (`POST /api/v1/integrations/tickets/push` still pushes one finding
or incident at a time, so each external write and its failure stays attributable), an undo for a bulk action, and a UI
page for selecting and acting in bulk.

## Finding marks and the detection-quality report

An analyst can mark a finding **benign** (a false positive) or **confirmed** (a true positive). A mark carries the
reason, the author and the rule the finding came from; the rule is taken from the finding itself, and a mark that names
a different rule is refused rather than stored under the wrong rule.

* `POST /api/v1/finding-marks` with `{finding_id, verdict, reason}`. A reason of at least 8 characters is required. One
  live verdict per finding: change it by revoking first, so the history shows that a decision changed.
* `DELETE /api/v1/finding-marks/{id}` revokes it. The row stays as history (`include_revoked=1` lists it) and stops
  applying to the finding.
* Marks appear on the findings list and on a finding's detail as `mark: {id, verdict, reason, by}`.
* A mark outlives its finding on purpose: retention deleting findings does not erase the record of what an analyst
  decided. Such a mark stops counting and is reported as `orphaned_marks`.

`GET /api/v1/detection-quality` returns **two separate sections**, and they are never combined:

* `raw` - counts per rule exactly as the detector produced them, with `max_severity` and `mean_risk`. No mark changes
  anything in this section. This is the detector's result.
* `marked` - what analysts decided: `marks_used`, `benign`, `confirmed`, `coverage` (the share of findings that carry a
  mark), `adjusted_findings`, and per rule `benign`, `confirmed`, `unmarked` and `precision_over_marked` with its
  `precision_denominator`. `precision_over_marked` is computed only over the findings an analyst actually looked at; the
  section's `note` says so and says it must not be quoted as the rule's precision. A precision figure that exists only
  because someone labelled the misses is not the detector's precision, and the report never presents it as one.

Not implemented: a UI page for marking or for the report, marking in bulk (`POST /api/v1/triage/bulk` does not yet
carry a mark action), and feeding marks back into rule tuning automatically. Marks inform a person; nothing changes a
rule's parameters on its own.

## Response targets (SLA) per severity

Each incident carries a response target and a deadline. The design decision that matters: **there is no timer.** The
deadline is computed once, from the incident's own creation time, and stored; the state is derived from it whenever it is
asked for.

* `GET /api/v1/sla/policy` - the target per severity in minutes (defaults: critical 60, high 240, medium 1440, low 4320,
  info has none). `PUT /api/v1/sla/policy` (admin) changes them; the change is audited with the previous values.
* `GET /api/v1/sla/status` - every incident's state, worst first: `breached`, `met_late`, `due_soon`, `open`, `met`,
  `none`, with `remaining_seconds` or `overdue_seconds` and the counts.
* `GET /api/v1/incidents/{id}` carries the same `sla` object.
* `POST /api/v1/incidents/{id}/ack` acknowledges an incident. Moving an incident off `new` in the triage queue counts as
  an acknowledgement too.

**A missed run or a clock jump cannot extend a deadline.** Nothing increments a deadline, so a scheduler that never ran
or ran hours late changes nothing; a process that was down for two days reports the breaches it missed the moment it
answers, because the state is computed from the stored deadline at the moment of the request. There is a test for
exactly that (a state read two days late still reports the original deadline).

**A policy change does not rewrite history.** An incident keeps the target it was created under; tightening the policy
today does not make last week's incidents retroactively breached. Incidents that predate the feature are back-filled from
their own creation time, never from "now", which would have handed them a fresh window.

**Acknowledging is what meets the target, not closing.** Acknowledged before the deadline is `met` even while the
incident is still open; acknowledged after is `met_late`; never acknowledged past the deadline is `breached`. A second
acknowledgement never overwrites the first, so the record shows when the clock actually stopped.

Not implemented: a UI surface for the SLA state (the API carries it; no page shows it yet), business-hours calendars
(targets are wall-clock minutes), pause-on-waiting states, and escalation - that is the next item, where "nobody
answered" gets a state of its own rather than staying silence.

## Escalation: what happens when nobody answers

A policy is a list of steps per severity: "30 minutes unacknowledged on a high incident pages this channel, 90 minutes
pages that one". `GET /api/v1/escalation/policies`, and `PUT` (admin) replaces the whole set in one decision - audited
with the previous steps. A step needs a notification channel that already exists; two steps at the same minute for the
same severity are refused, because they would page twice at the same moment.

**"Nobody answered" is a state, not an absence.** Per incident the state is one of `none`, `pending`, `escalated`,
`unanswered` or `acknowledged`, derived from the incident's acknowledgement and the steps that fired. `unanswered` is
reached with nothing running: it is true as soon as every configured step has fired and nobody has acknowledged.
`GET /api/v1/escalation/unanswered` lists those incidents worst first, and `GET /api/v1/escalation/incidents/{id}` gives
one incident's steps and chain.

**The chain is the record.** Every step that fires writes an event: the channel, the time, and the outcome -
`delivered`, `failed`, or `skipped` because the incident was acknowledged before that step's time came. That is the
answer to "who was paged and what happened", and it survives the incident being acknowledged afterwards.

A step is claimed with an `INSERT OR IGNORE` on (incident, step) before delivery is attempted, so a sweep that runs twice,
or two sweeps running at once, cannot page the same channel twice for the same step. A failed delivery is recorded as
failed and is **not** retried automatically; the next step in the chain still fires on schedule.

**The sweep runs on a timer, not on someone looking.** The process starts an escalation sweep every
`escalation_sweep_seconds` (default 60), so a step fires while nobody is watching. The timer is in the app, next to the
retention timer, and it does nothing while no step is configured - it does not write an empty record every minute. The
same sweep also runs on `POST /api/v1/escalation/sweep` and opportunistically whenever someone opens
`GET /api/v1/sla/status`, so a process that was down catches up as soon as either happens.

Because every process runs its own timer, two API processes sweep at the same moment; that is safe for the reason above,
the claim is taken before delivery. A restart in the middle of a sweep cannot page twice either: the step that was
claimed stays claimed.

`escalation_sweep_seconds` is changed with `PATCH /api/v1/settings`, which is **admin only and recorded** as a
`settings.update` audit entry with the new value. The change applies to the running timer without a restart; `0` turns
the timer off (the sweep then only happens through the two paths above), and any non-zero value is at least 5 seconds,
because a tighter loop would page faster than anyone can read the page.

Not implemented: retry of a failed delivery (a `failed` step stays failed in the chain and the next step still fires),
on-call rotations, multi-channel fan-out for a single step, and a UI for any of it.

## Log sources: Suricata EVE and Zeek conn.log as a capture

`POST /api/v1/captures/import-flows` takes log text and makes a capture out of the flows a sensor recorded, with no PCAP:
`{"project_id": 1, "source": "suricata", "text": "..."}` for `eve.json`, or `source: "zeek"` for `conn.log`. The analyst
role in the project is required, and the import is audited with its counts (`capture.import_flows`).

**Zeek's column order comes from its header.** `conn.log` is tab-separated and declares its columns in `#fields` (and its
separator in `#separator`); this reads that declaration, so a log whose columns are in a different order still maps
correctly. A file with **no header** is refused with `missing_header`, because guessing the order would silently mislabel
every field - a byte count read as a port, a timestamp read as an address - and a capture that looks fine and means
nothing is worse than a refusal. Zeek writes the header by default; a pipeline that strips `#` lines has to stop doing
that before its output can be imported.

**Every line is accounted for.** The response reports `counts`: `lines`, `flows`, `unmapped`, `unmapped_by_reason` and
`flows_missing_counters`, and `flows + unmapped == lines`. An event that is not a flow (`dns`, `tls`, `stats`, ...) or a
flow missing a field the model needs is **kept** in `ingest_unmapped` with its line number, event type, reason and the raw
record, rather than dropped or treated as a fatal error. That is deliberate: dropping them hides a feed that is half DNS
events, and refusing the whole batch lets one odd line block a feed. Look at the counts before trusting the capture.

**What the analysis can and cannot say.** A log-only capture carries flows and nothing else, so rules that read packets
or payload are not evaluated. The capture's `stats.rule_coverage` lists them: `skipped` (rule id -> what it needed and
what the source carries) and `partial` (rules that ran but could not check everything - NS-R010 still matches IP
indicators, and says in every finding that domain and SNI indicators were not checked). Devices, ARP attribution and TLS
fingerprints are absent for these captures because the sensor did not record them. Traffic buckets and protocol counts are
computed from the flow counters the sensor reported, not from packets.

## Search

`GET /api/v1/search?q=...` searches findings, incidents, analyst notes and indicators in one call. `kinds` narrows it
(`findings,incidents,notes,indicators`), `project_id` restricts it to one project, `limit` caps each kind (default 20,
maximum 100). The response carries the per-kind counts, the total, and the hits with a `snippet`, a `score` and what was
matched (`matched_in`).

**Scope is the caller's.** Findings, incidents and notes are restricted to the projects the account may read, by the same
membership clause every list endpoint uses; an account with no membership gets an empty answer, not everything. Indicators
are the exception: they are a global, admin-managed list, and the response says so.

**Ranking is explainable.** A match in the specific field (a finding's title, an indicator's value) scores 3; a match in
the prose around it (a summary, a note body) scores 2. Within a score the newer item comes first.

**The query is literal.** `%` and `_` are escaped with `LIKE ... ESCAPE`, so a search for `50%` looks for a percent sign
instead of matching the whole table. A query shorter than two characters is refused with `query_too_short`, because one
letter matches nearly everything and returns nothing useful.

## Saved investigations

`POST /api/v1/investigations` saves a search as a named investigation: `{"name": "...", "q": "...", "kinds": [...],
"project_id": ..., "pinned": [{"kind": "finding", "id": 12}]}`. `GET /api/v1/investigations/{id}` opens it and re-runs the
query; `GET /api/v1/investigations` lists the ones this account may open; `DELETE` removes one (its owner, or an admin).

**What is saved is the query and the scope it was saved in.** The project ids the saver could read are resolved and stored
with it, and opening it searches those, not the reader's current scope and not a re-derived rule set. Renaming a rule,
re-tagging a finding or adding a project does not quietly change what the investigation contains. If the reader can no
longer read one of the saved projects, that is reported in `drift` with the projects named and their results are left out -
the count differs from what was saved, and the response says why.

**Pinned items are kept by kind and id** (finding, incident or note) and resolved when the investigation is opened. One
that has since been deleted comes back with `present: false` and a `drift` line naming it, rather than disappearing from
the investigation. A pin that does not exist is refused at save time.

**Who may open and change one.** Visible to its owner, to an admin, and to members of the project it was saved against;
opening it is a read and is not audited, while creating and deleting are, with the previous values.

## Merging and splitting incidents

**Merge is a link, not a move.** `POST /api/v1/incidents/{id}/merge {"members": [...]}` records that those incidents are
one event. Every member keeps its own id, findings, notes, SLA clock and audit history - nothing is moved, so there is
nothing to lose. `GET /api/v1/incidents/{id}/merged` shows the members and whether this incident is itself merged
elsewhere, and `DELETE /api/v1/incidents/{id}/merge/{member}` undoes the link: the member is exactly what it was.

A merge is refused rather than half-applied when a member is already merged elsewhere, has its own merged incidents, does
not exist, or comes from another project. All members are checked before the first link is written.

**Split moves findings, so it is recorded and reversible.** `POST /api/v1/incidents/{id}/split {"findings": [...]}` creates
a new incident, re-points those findings at it and records one row per move under a shared `split_id`.
`POST /api/v1/incidents/{id}/undo-split` moves them back and removes the incident the split created.

A finding has one incident, so a split can never put one finding in two incidents, and splitting the same finding twice
fails because after the first split it is no longer in the source. A split is refused when the selection is empty, when a
finding is not in the source incident, when the selection is every finding (the original would be left empty), and the undo
is refused when a moved finding has since moved again - undoing then would restore the wrong thing, so it stops and says so.

**A merged member shows up in the case view.** Opening the primary incident's case (`GET /api/v1/cases/{id}`) includes the
members' findings and notes in the timeline, each marked `incident #N, merged` and carrying `merged_from`, so a merged
incident does not look emptier than it is and the reader can still tell whose finding is whose. The counts keep them
apart: `findings` is the incident's own, `merged_findings` the members', `findings_including_merged` the two together. The
Markdown export carries a "Merged incidents" section with each member and its findings, and `GET /api/v1/cases` marks a
member row with `merged_into`. The view follows the link rather than a copy, so undoing a merge takes those findings back
out of it.

Every one of these is audited with what it did: the members and the previous link for a merge, both incident ids and the
moved finding ids for a split, and the same for each undo. Analysts who may write the project can do all of it.

## Receiving NetFlow

`PATCH /api/v1/netflow/collector` (admin) turns the NetFlow listener on: `{"enabled": true, "bind_host": "127.0.0.1",
"port": 2055}`. It is **off by default**, and it is an **unauthenticated UDP port**: anything that can reach the address can
send it bytes. Bind it to the interface you mean - the default is loopback, not `0.0.0.0` - and turn it on deliberately. The
change is audited with both the previous and the new state.

`GET /api/v1/netflow/collector` reports the state, the bound address, the queue depth and the counters. The bounds are
deliberate: `max_datagram_bytes` (default 1500) refuses an oversized datagram **before** it is parsed, `queue_max` (default
5000) drops instead of buffering without limit, and both drops are counted (`dropped_oversized`, `dropped_overflow`) so a
listener under load says so rather than dying quietly. A bind failure or a receive error is recorded in `state`/`error`
and logged; it does not take the app down.

The first datagram opens a capture (`source: netflow`), and records are appended to it as flow records with
`origin: netflow`. `POST /api/v1/netflow/flush` closes that capture, queues its analysis through the same flow-only path the
Suricata and Zeek imports use, and starts a new capture for what arrives next. A flush with nothing received is an answer,
not an error.

**NetFlow v5, v9 and IPFIX are read.** v9 and IPFIX describe their records in templates sent in separate datagrams, so the
listener remembers templates per exporter and per source id - bounded at 4096 entries and forgotten after 30 minutes, so
an unauthenticated port cannot grow that state without limit. A data set whose template has not arrived is refused with
`unknown_template` and counted; the count is in the status beside the template totals. **Sampling is recorded, not
applied:** a flow carries `sampling_interval` when the exporter declared one, and its packet and byte counts stay what the
exporter counted, because multiplying them would invent traffic.

## Retro-hunts

`POST /api/v1/hunts {"value": "203.0.113.7"}` runs an indicator across **every stored capture** in the background and
reports the flows that match. `GET /api/v1/hunts/{id}` shows the progress and the hits; `GET /api/v1/hunts` lists yours (an
admin sees everyone's).

**What is accepted.** An address, or a network on an octet boundary (`/8`, `/16`, `/24`, `/32`). A domain or a name is
refused, because flow records store addresses and nothing else; a range that does not fall on an octet boundary is refused
too, because approximating it would produce a list of hosts that is nearly right, which is worse than "not supported".
Both refusals happen when the hunt is created, not when it runs.

**Hits are hits, not findings.** A hunt writes one row per matching flow - the capture, the flow id, the addresses, the
time and which address matched - and creates no findings. A hunt that manufactured findings would be an analysis pretending
to be a search; open the capture to see the context and decide.

**Progress is stored, so a hunt survives a restart.** The row records `captures_total`, `captures_done` and the highest
capture id it has finished; the background worker resumes from there and never walks a capture twice. `status` is `pending`,
`running`, `completed` or `failed`, with the reason in `error`. A hunt with no hits still reports the coverage it achieved -
no hits is a result, not a hunt that never ran.

**The scope is the creator's:** the projects they could read when it was created, recorded with it. A hunt cannot be
pointed at a project the caller may not read, and a hunt created by someone with no membership finds nothing.

## Sending events to OpenSearch or Elasticsearch

`POST /api/v1/export/opensearch` writes findings and incidents to an index as bulk documents. It is a **dry run by
default**: with `dry_run: true` (the default) the response carries the index mapping, the document count and the first
4 KB of the exact bulk payload, and nothing leaves the host. A live export needs `dry_run: false` and a `url`; the analyst
role is required and every export is audited with its counts.

**A re-run does not duplicate.** Each document's id is derived from what it is - `finding:<id>`, `incident:<id>` - and is
written with the bulk `index` action, which overwrites that id. Exporting the same range twice rewrites the same
documents; a run that died halfway is fixed by running it again. There is no cursor to lose.

**A partial export is a failure.** OpenSearch answers a bulk request with HTTP 200 even when individual items failed, so
every item's own status is read. The response carries `sent`, `written`, `failed` and the failed ids with their reasons,
and a run where anything failed comes back as `502 export_partial` (or `502 export_failed` when nothing landed) rather
than 200 with a warning. The audit entry records `ok`, `written` and `failed`, so the log says what happened too.

Credentials are passed per request (`auth: {"username", "password"}` or `auth: {"bearer": "..."}`) and are never stored;
there is no saved OpenSearch target yet. The destination is validated the way webhook destinations are: http(s) only, no
embedded credentials, and link-local, unspecified or multicast addresses refused. A single call exports at most 10,000
documents; narrow with `project_id`, `capture_id` or `min_risk`.

Not implemented: a saved target with a sealed credential, a scheduled export, and any deletion or retention of documents
already in the index - this writes, it does not manage the cluster.

## Retention

Retention is per class: captures, findings, audit, reports. Each has an age policy, and captures can also keep the newest
N. Everything is off by default, so nothing is deleted until an admin asks for it.

* `GET /api/v1/maintenance/retention` - what would go, per class, without deleting.
* `POST /api/v1/maintenance/retention` - apply it; `?dry_run=1` to preview through the same call.
* `retention_interval_hours` in `PATCH /api/v1/settings` makes it recurring. The scheduler is off at 0.
* `escalation_sweep_seconds` in the same call sets how often the escalation sweep runs (default 60, 0 turns it off).

Audit retention is the one deliberate exception to the append-only audit log: the purge drops the no-delete trigger
inside a single transaction, deletes only rows older than the window, recreates the trigger and records that it did so.

## Inbound webhooks

Other tools can push alerts to NetShield instead of NetShield polling them. An admin creates an endpoint with
`POST /api/v1/webhooks`, gets a signing secret **once** (it is sealed at rest with the same key as other secrets), and
configures the sender to call `POST /api/v1/webhooks/{id}/receive` with:

* `X-NetShield-Timestamp`: epoch seconds;
* `X-NetShield-Signature`: `sha256=<hex>` where the hex is HMAC-SHA256 of `"<timestamp>.<raw body>"` with the endpoint
  secret.

What the receiver enforces, and why:

* **Signature** over the raw bytes, compared in constant time. A tampered body is refused with `signature_invalid`.
* **Freshness**: a timestamp more than 300 seconds from now is refused with `timestamp_out_of_tolerance`. Without this a
  captured request would be valid for ever.
* **Replay**: every accepted signature is recorded per endpoint under a UNIQUE constraint, so the same signed request is
  refused with `replay_detected` even inside the tolerance window. Tolerance alone still allows a replay within it.
* A verified delivery is **stored**, as a webhook event. It does not start analysis, send mail or change a rule: what to
  do with an alert is a human decision, and the endpoint deliberately has no such power.

Not implemented: outbound retries to the sender, per-endpoint payload schemas, and a UI page for the event list (the
events are in the `webhook_events` table and counted in `GET /api/v1/webhooks`).

## Export redaction

Every project export is redacted by default: IP addresses, MAC addresses, hostnames and usernames are replaced with
stable pseudonyms (`ip-1`, `mac-1`, `host-1`, `user-1`) before the bundle leaves the instance. The pseudonyms are per
export, so the same address gets the same label inside one bundle but two bundles cannot be joined on it. Addresses
inside prose and JSON blobs (titles, summaries, evidence) are replaced too, with the same labels.

* These four classes are the **operator's chosen defaults**, not a technical constraint. The list can be changed in
  `REDACTED_FIELDS` in `backend/app/services/project_io.py`, and a single class can be turned off per call with
  `redact_fields={"mac": False}`.
* `GET /api/v1/projects/{id}/export?redact=0` turns redaction off for one export. That is recorded twice in the audit
  log: the normal `project.export` row says `redacted: false`, and a separate `project.export.redaction_disabled` row
  records the reason.
* The database is never altered. Redaction is an export-time view; the stored data keeps its real values.
* A redacted bundle imports cleanly, and it imports the pseudonyms - not the original addresses. That is the point, and
  the bundle states it under `redaction.note`.

The same rules apply to the other export surfaces:

* **Reports (JSON and HTML).** `POST /api/v1/reports` redacts by default. Pass `"redact": false` to keep the real
  values; the audit log then carries `report.create.redaction_disabled` alongside the usual `report.create` row.
* **Evidence packs.** `GET /api/v1/findings/{id}/evidence-pack` is redacted by default. A redacted pack cannot honestly
  keep its HMAC - the signature covered the original content - so the signature is removed and the pack says
  `redaction.signed: false`. `POST /api/v1/evidence/verify` answers `reason: signature_removed_by_redaction` for such a
  pack, which is explicitly not a tampering result. The signed artifact is the unredacted pack (`?redact=0`), audited as
  `evidence.pack.redaction_disabled`.
* **CSV.** There is no CSV *export* path in the product today; the only CSV handling is inbound threat-feed parsing,
  which reads indicators rather than exporting local data. A CSV export, if added, must go through the same
  `redact_obj` helper.

The field inventory is not a guess: it came from dumping a real report and listing every path that carried an address
(incidents' and findings' `src_ip` / `dst_ips`, `devices[].ip`, `top_flows_by_bytes[].src_ip` / `dst_ip`,
`evidence.flows[].src_ip` / `dst_ip`, `evidence.metrics.targets[]`, plus the free-text `title`, `summary`,
`timeline[].text` and `evidence.indicators[].description`). The test recomputes that inventory at run time, so a new
address-bearing field fails the test rather than leaking silently.

## Integrations

SMTP for email notifications, ticketing (Jira, Slack, or a generic JSON webhook), and threat-intelligence feeds for indicators.
Credentials are sealed at rest with AES-256-GCM under the deployment key and are never returned by the API. Every send is
recorded in the audit log.

## The audit log

Append-only by database trigger: updates and deletes are refused by the database, not by convention. It records the
actor, action, target, detail and, for state changes, the value before the change. It is filterable by action and time in
the UI and through `GET /api/v1/audit`. Bulk export is not implemented; that is a gap.

## Monitoring

`GET /api/v1/metrics` is Prometheus text format: request counters and durations by route, job outcomes, findings by
severity, and the queue series (`netshield_analysis_queue_depth{state=...}`,
`netshield_analysis_queue_oldest_waiting_seconds`, `netshield_analysis_queue_failed`). It is not public by default: a
scraper authenticates like any other client unless `NETSHIELD_METRICS_PUBLIC` is set.

`GET /api/v1/system/diagnostics` (admin) bundles versions, redacted settings, database integrity, queue state and disk
usage for a bug report.

## Sensor health

A collector that stopped receiving an hour ago looks exactly like a quiet network on a board that counts flows: the
counter is large, nothing is red, and every number computed from that feed is wrong. `GET /api/v1/sensor-health` answers
that directly, and the same summary is inside `GET /api/v1/overview` under `sensor_health`, so the dashboard cannot stay
green while a feed is silent.

**A feed's state comes from when data last arrived, never from a counter being zero.** The states are kept apart because
they are different things to fix:

| state | meaning |
| --- | --- |
| `never_started` | the feed is off, or switched on and never bound. Nothing is being watched here. |
| `started_no_data` | running, nothing has arrived yet, still inside its window. |
| `healthy` | data arrived within `stale_after_seconds`. |
| `stale` | silent for longer than that. This is the state that alerts. |
| `failed` | the feed reported an error (a bind that failed, a receive that raised). Broken is not silent. |
| `unwatched` | `stale_after_seconds` is `0`, so silence is not judged at all. |

`PATCH /api/v1/sensor-health {"stale_after_seconds": 300}` (admin, audited with the previous window) sets how long a feed
may be silent; the default is 300 s and `0` turns the judgement off. `sweep_seconds` (default 60, minimum 5) sets how often
it is checked. A change applies to the running timer without a restart.

**One alert per transition into `stale`**, delivered on the notification channels with `event: netshield.sensor` in the
same envelope an incident uses, so a consumer needs no second parser; the `sensor` block carries the feed name, the last
time data arrived and how long it has been silent. The transition is recorded before it is delivered, so a channel that is
down does not turn one transition into an alert on every sweep - the failed delivery is in `GET /api/v1/notification-log`
with `kind: sensor`. Recovery is recorded (`resolved_at`) and does not send a second message.

The Overview page shows the same state as a **Sensor health** panel above the tiles, with the banner and the per-feed
row, and it renders before the empty state so a fresh install says "no feed is watching" instead of nothing at all.

The state is stored in `sensor_state` with the last time data arrived, so a restart does not forget a feed that has been
silent since before it. Only continuous feeds are watched: today that is the NetFlow listener. A file import (a PCAP, a
Zeek or Suricata log) arrives when someone imports it, so a missing import is not a silence this can judge, and the
endpoint says so under `not_watched` rather than pretending otherwise.

## Entity timeline

`GET /api/v1/timeline/{ip}` answers the question an investigation actually asks: what has this address been doing
across **every capture**, not just one. It merges three sources - flows, findings and incidents that name the address -
into one series ordered by time, newest first, with the capture each event came from, and returns the asset record
alongside as context (`entity.asset`), plus the span the address was seen over and how many captures it appears in.

`kinds=flow,finding,incident` narrows the series; `project_id` pins it to one project, and asking for a project the
caller is not a member of is a 403 rather than an empty answer. Paging is the product's usual `page`/`page_size`
(maximum 200 per page), and `counts` reports each kind's total so a reader knows what the page is out of.

**An address, not a person.** The entity has to be an address literal (IPv4 or IPv6); a name is refused with 422 rather
than resolved, because this build has no resolver and a wrong answer here would be worse than a refusal. There is no
identity mapping, so a host behind NAT, a reassigned DHCP lease and one person with three devices are not untangled.
The scope is the projects the caller may read, the same rule as every other read route.

## Flow pivots

`GET /api/v1/flows/pivotable` lists the fields a flow row can be pivoted on, each with the query parameter it filters
with: `src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto`, `app_proto`, `state`, `capture_id`. The list is served from
the same constant the flow endpoint filters with, so a client cannot invent a parameter name, and
`backend/tests/test_flow_pivot.py` walks the list and proves every advertised field actually filters.

The fields this build has **no data for** - ASN, JA3/JA4, country - are deliberately absent, and the endpoint's note
says so. The flow list ignores a query parameter it does not handle, which is exactly why an unknown field must never
be advertised as a pivot: the caller would believe the rows had been filtered when they had not.

## LDAP group sync

`PATCH /api/v1/directory` (admin, audited) configures a directory and `POST /api/v1/directory/sync` runs it now; the
same sync runs on `sync_seconds` when that is set. `GET /api/v1/directory` shows the configuration, the last run and the
memberships the directory currently grants.

```
PATCH /api/v1/directory
{"enabled": true, "url": "ldaps://dc1.corp:636", "bind_dn": "cn=netshield,ou=svc,dc=corp",
 "bind_password": "<the bind credential>", "base_dn": "ou=groups,dc=corp",
 "group_map": {"cn=soc,ou=groups,dc=corp": {"project_id": 1, "role": "analyst"}}, "sync_seconds": 3600}
```

**The bind credential is sealed at rest and never returned.** It is stored through the same secret box as every other
integration secret, `GET /directory` answers with a mask, and the mask sent back means "leave it alone". No route hands
it out, and the audit entry records the configuration with the credential masked.

**The map decides the role, and the default is viewer.** A group listed without a role grants `viewer`; a configuration
whose `default_role` is `admin` is refused, the same rule the OIDC provider follows, because an unmapped user must not
become an administrator. A user in several mapped groups gets the highest role among them, and the group that granted it
is recorded on the row.

**A departed user loses the access the directory gave them on the next run.** Memberships the sync creates carry
`source='directory'`; a membership a person added by hand does not, and the sync never reads, changes or removes those.
If someone takes over a directory-granted row by editing it, it becomes manual and the directory can no longer take it
away - which is the behaviour an operator expects when they fix up one person by hand.

**A run that fails changes nothing.** The desired state is computed from the directory's answer in memory and written in
one transaction at the end. A refused bind, a refused search, an unreachable host or a missing group aborts before a
single row is touched, the error is recorded in the audit log, and the previous mapping stands. A refused search is an
error rather than an empty answer for exactly this reason: "no members" would strip everyone.

Not built, and named: referrals, paged results, SASL, StartTLS, and LDAPS beyond a wrapped socket. The client is
implemented in this repository because an offline install cannot fetch a directory library.
