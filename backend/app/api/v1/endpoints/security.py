"""The security model page: what this build protects, what it does not, and how the key material is handled."""
from __future__ import annotations

from typing import Any

from starlette.requests import Request

from ....core.secrets import box as secret_box
from ..common import route, services


@route("GET", "/security/model", "The security model: what NetShield protects, what it does not, and where the boundaries are", "System")
def security_model(request: Request) -> dict[str, Any]:
    """One page a customer's security team can read. It describes this build, not a roadmap."""
    svc = services(request)
    s = svc.settings
    return {
        "version": {"product": "NetShield", "model_version": 1},
        "boundaries": [
            {"name": "Browser to server", "detail": "HTTPS when TLS is configured (NETSHIELD_TLS_CERT/KEY). Cookies are HttpOnly, SameSite=Strict and Secure when NETSHIELD_COOKIE_SECURE=on. Cookie-authenticated writes must send X-NetShield-CSRF: 1."},
            {"name": "Server to captured data", "detail": "Captures are files in the data directory and the database holds derived data. Neither is encrypted by this build, except the secrets listed below."},
            {"name": "Server to third parties", "detail": "Only what an administrator configures: notification webhooks, syslog collectors, TAXII servers, ticketing APIs. No telemetry leaves the host by default."},
        ],
        "protected": [
            "Passwords are bcrypt hashes; session tokens are stored as SHA-256 digests, never in clear.",
            "Stored secrets (webhook signing secrets, SMTP passwords, TAXII passwords, ticket tokens, TOTP seeds, the OIDC client secret) are sealed with AES-256-GCM.",
            "Every route enforces a minimum role server-side, and project reads are restricted in SQL by project membership.",
            "Failed sign-ins lock the account (5 failures, 15 minutes, stored in the database) and are audited.",
            "Single sign-on through one OpenID Connect provider: authorization-code flow with PKCE, single-use state bound to the browser, ID tokens verified against the provider's JWKS (asymmetric algorithms only), and roles from an explicit claim map whose default is viewer and can never be admin.",
            "Requests are rate limited per caller, reads and writes separately, and request bodies are capped.",
            "Responses carry a strict CSP, nosniff, frame denial and no-referrer; HSTS is added when TLS is on.",
            "Every state-changing action is written to an audit log with actor and detail; the log is append-only in the database.",
        ],
        "not_protected": [
            "No encryption of capture files, and no encryption of the database itself beyond the sealed secrets above.",
            "No SAML, no SCIM provisioning, no logout propagation, and only one OIDC provider at a time. Interop with a real IdP has not been tested: the flow is exercised against a local provider with real signatures.",
            "No protection against an administrator of the host: they can read the database and the key material.",
            "No payload storage in live capture, so live sessions have no packet-level forensics.",
            "No independent security review, penetration test or certification of this build.",
            "Transitive dependencies are not pinned, so they are not audited against advisories; the audit record covers the dependencies that are pinned.",
        ],
        # The half a reviewer checks after the feature works: who may change each security-relevant decision, and whether
        # the change is recorded. `where` is a route the page can point at; a test asserts every one of them exists.
        "decisions": [
            {"decision": "Create, disable or delete a user, and change a user's role", "who": "admin", "audited": True,
             "where": "POST /api/v1/users", "note": "The last enabled administrator cannot be demoted or disabled."},
            {"decision": "Set the email an SSO identity may link to", "who": "admin", "audited": True,
             "where": "PATCH /api/v1/users/{id}", "note": "Audited with the old and the new value, because it decides which SSO identity may attach to the account."},
            {"decision": "Turn on SSO, and choose whether an existing account may be linked to a provider identity", "who": "admin", "audited": True,
             "where": "PUT /api/v1/auth/oidc/provider", "note": "Linking is off unless an admin turns it on, and even then needs a verified email matching the account's recorded email."},
            {"decision": "Add or remove someone from a project, and at which role", "who": "admin (of that project)", "audited": True,
             "where": "POST /api/v1/projects/{id}/members", "note": "A project administrator can manage only their own project."},
            {"decision": "Issue or revoke an API token, and which scopes and project it carries", "who": "the token's owner, or admin", "audited": True,
             "where": "POST /api/v1/auth/tokens", "note": "A token never exceeds the role of its owner, and a project-bound token cannot reach another project."},
            {"decision": "Enable two-step verification for your own account", "who": "the account owner", "audited": True,
             "where": "POST /api/v1/auth/mfa/setup", "note": "Recovery codes are single use and stored hashed."},
            {"decision": "Sign out every session of an account", "who": "the account owner, or admin", "audited": True,
             "where": "POST /api/v1/auth/logout-all", "note": "Also happens automatically when a password is reset."},
            {"decision": "Change a detection rule's parameters, or the threshold profile a project uses", "who": "analyst", "audited": True,
             "where": "PATCH /api/v1/detection-rules/{id}", "note": "A hand-edited rule keeps its value over a threshold profile, which is why the edit is recorded."},
            {"decision": "Suppress a rule or a finding, with a reason and an expiry", "who": "analyst", "audited": True,
             "where": "POST /api/v1/suppressions", "note": "Suppression is time-boxed, needs a reason, and never deletes the finding."},
            {"decision": "Mark a finding benign or confirmed", "who": "analyst", "audited": True,
             "where": "POST /api/v1/finding-marks", "note": "The quality report keeps the detector's raw counts separate from the marked view."},
            {"decision": "Apply one action to many findings or incidents at once", "who": "analyst", "audited": True,
             "where": "POST /api/v1/triage/bulk", "note": "One audit entry per item, plus a summary entry for the batch."},
            {"decision": "Push a finding or incident to a ticketing system", "who": "analyst", "audited": True,
             "where": "POST /api/v1/integrations/tickets/push", "note": "Each push is one external write, recorded on its own."},
            {"decision": "Configure a notification webhook, syslog collector, TAXII source or ticketing target, including its secret", "who": "admin", "audited": True,
             "where": "POST /api/v1/integrations/tickets", "note": "Secrets are sealed at rest and never returned by the API."},
            {"decision": "Import flow records from a sensor's log (Suricata EVE, Zeek conn.log) as a capture", "who": "analyst in the project", "audited": True,
             "where": "POST /api/v1/captures/import-flows", "note": "The flows carry origin=suricata or origin=zeek so a flow a sensor recorded is never mistaken for one we observed; records that could not be mapped are kept with their reason, and a Zeek file without its #fields header is refused rather than guessed at."},
            {"decision": "Send findings and incidents to an OpenSearch/Elasticsearch index", "who": "analyst", "audited": True,
             "where": "POST /api/v1/export/opensearch", "note": "A dry run by default; the target is validated (no link-local, unspecified or multicast destination), credentials are passed per request and never stored, and a partial export is reported as a failure with the counts."},
            {"decision": "Save or delete a saved investigation", "who": "owner to save; owner or admin to delete", "audited": True,
             "where": "POST /api/v1/investigations", "note": "The query and the project scope are stored when it is saved, so opening it cannot silently return something different; the deletion is audited with the previous values."},
            {"decision": "Merge incidents into one, or split findings out of one", "who": "analyst in the project", "audited": True,
             "where": "POST /api/v1/incidents/{id}/merge", "note": "A merge links incidents and moves nothing, so it is reversible; a split moves findings and records every move, so it can be undone; both refuse rather than half-apply."},
            {"decision": "Open the NetFlow listener, and where it binds", "who": "admin", "audited": True,
             "where": "PATCH /api/v1/netflow/collector", "note": "It is an unauthenticated UDP port: off by default, the bind address is configured rather than assumed, and the change is recorded with the previous state."},
            {"decision": "Decide how long a feed may be silent before it is stale, and turn that check off", "who": "admin", "audited": True,
             "where": "PATCH /api/v1/sensor-health", "note": "Recorded with the previous window. This is the switch that decides whether a dead collector pages anyone: 0 turns the check off, so silence is reported as unwatched rather than healthy, and the change is attributed."},
            {"decision": "Delete data: apply a retention policy, or purge captures", "who": "admin", "audited": True,
             "where": "POST /api/v1/maintenance/retention", "note": "Retention is per data class, off by default, and has a dry run."},
            {"decision": "Set the escalation steps: who is paged, how long after an incident, on which channel", "who": "admin", "audited": True,
             "where": "PUT /api/v1/escalation/policies", "note": "Audited with the previous steps. A step is claimed before delivery, so it cannot page the same channel twice."},
            {"decision": "Change how often the escalation sweep runs, or turn it off", "who": "admin", "audited": True,
             "where": "PATCH /api/v1/settings", "note": "Recorded by the settings.update audit entry. Off means escalation only happens when someone calls the sweep or opens the SLA board."},
            {"decision": "Re-seal every stored secret with a new key", "who": "admin", "audited": True,
             "where": "POST /api/v1/security/reseal", "note": "Run after rotating NETSHIELD_SECRET_KEY; safe to run twice."},
            {"decision": "Read the audit log", "who": "analyst", "audited": False,
             "where": "GET /api/v1/audit", "note": "Reading the log is not itself recorded; the log is append-only, so it cannot be edited from the product."},
        ],
        "key_management": {
            "secrets_key_source": secret_box(s).source(),
            "rotate": "Set a new NETSHIELD_SECRET_KEY, restart, then POST /security/reseal with an admin token to re-seal every stored secret.",
            "note": "The key lives on the same host as the data. That protects a stolen backup, not a compromised host; real separation needs an external KMS, which this build does not integrate.",
        },
        "data_handling": {
            "data_directory": str(s.data_dir),
            "retention": "Configurable and enforced by POST /maintenance/purge.",
            "audit": "The application never edits the audit log; deleting rows is a deliberate action outside the product.",
        },
        "roles": {"viewer": "read only", "analyst": "read, upload, triage, push tickets", "admin": "everything, including users, rules, retention and integrations"},
        "reporting": "See SECURITY.md in the repository for the reporting route and the supported versions.",
    }


@route("POST", "/security/reseal", "Re-seal every stored secret with the current key (run after rotating NETSHIELD_SECRET_KEY)", "System", role="admin")
def reseal(request: Request) -> dict[str, Any]:
    svc = services(request)
    counts = secret_box(svc.settings).reseal_all(svc.db, request.state.user.username)
    return {"resealed": counts, "note": "Values already sealed with the current key are left untouched, so this is safe to run twice."}
