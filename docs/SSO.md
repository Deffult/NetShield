# Sign-in: local accounts, OIDC, SAML 2.0 and LDAP group import

This page states exactly what sign-in NetShield ships today - local accounts, OpenID Connect and SAML 2.0, plus LDAP
group import - what it deliberately does not do, and where a directory password-bind integration would plug in.

## What is implemented (and tested)

- **Local accounts** with scrypt-hashed passwords (`app/core/security.py: hash_password`, n=2^14, r=8, p=1), created
  by an administrator or bootstrapped on first start from `NETSHIELD_ADMIN_PASSWORD` (or a generated password written
  to `initial_admin_password.txt`, mode 0600, that must be changed at first sign-in).
- **Roles**: `viewer`, `analyst`, `admin`, enforced server-side on **every** route by the guard in
  `app/api/v1/common.py: authorize`, using each route's declared minimum role. Two tests walk the whole route
  registry: `tests/test_membership_sessions.py::test_every_non_public_route_rejects_an_anonymous_request`,
  `::test_a_viewer_cannot_use_a_state_changing_or_admin_route`, `::test_an_analyst_cannot_reach_admin_routes`.
- **Per-project membership** (`app/services/membership.py`): a user's role can differ per project. A global
  administrator is an implicit project administrator. Reads are scoped in SQL, not filtered in the browser.
- **Sessions**: random 256-bit tokens, stored only as SHA-256 digests, with expiry (`NETSHIELD_SESSION_HOURS`),
  a session list per account, revoke-one, sign-out-everywhere, and an administrator "sign out this user".
- **Second factor**: TOTP (RFC 6238) with single-use recovery codes; an administrator can reset a lost device.
- **Lockout**: five failed sign-ins lock the account for 15 minutes, stored in the database so it survives a
  restart; an administrator unlocks it. A separate, looser per-address budget (25 per 5 minutes) limits spraying
  without letting one noisy account lock out a whole NAT.
- **CSRF**: cookie-authenticated state-changing requests must carry `X-NetShield-CSRF: 1`; cookies are
  `HttpOnly`, `SameSite=Strict`, and `Secure` when `NETSHIELD_COOKIE_SECURE=on`.
- **OpenID Connect sign-in** (`app/services/oidc.py`, routes under `/auth/oidc`): authorization-code flow with PKCE,
  single-use `state` claimed with one conditional UPDATE, a browser-binding cookie compared against a stored hash,
  `nonce` checked against the flow that sent it, ID-token signature/`iss`/`aud`/`exp` verification against a stored
  JWKS, and a group-to-role map that defaults to `viewer` and refuses `admin` as a default. Tests:
  `tests/test_oidc.py`, `tests/test_oidc_linking.py`, `tests/test_jwt_verify.py`.
- **SAML 2.0 sign-in** (`app/services/saml.py`, routes under `/saml`): SP metadata, an AuthnRequest over the
  HTTP-Redirect binding, and an assertion consumer service that verifies a signed assertion before anything reads it.
  Tests: `tests/test_saml_verification.py`, `tests/test_saml_sp.py`. What it refuses is the point: signature wrapping
  (exactly one assertion, and the Reference must name the assertion that is consumed), signature exclusion, a
  DOCTYPE or entity expansion, comments inside signed content, SHA-1 or a non-enveloped reference, a wrong audience,
  recipient or issuer, an expired assertion, a response this service did not ask for, a request id used twice, and a
  browser that did not start the flow. Roles come from an explicit group-to-role map with `viewer` as the default;
  `admin` cannot be the default.
- **LDAP/AD group import** (`app/services/directory_sync.py`): directory groups mapped onto *project* membership on a
  schedule, with the bind credential sealed at rest, a departed user losing directory-granted access on the next run,
  and a failed run changing nothing. Tests: `tests/test_directory_sync.py`, `tests/test_ldap_client.py`.

## What is NOT implemented

There is **no SCIM provisioning, no Kerberos/SPNEGO, and no LDAP password-bind sign-in**. The LDAP work that exists
is group *import*, not authentication: nobody signs in with a directory password, and the directory does not
authenticate anyone. Local accounts, OIDC and SAML are the three ways a session starts.

Within SAML, these are deliberately absent and each has a reason: single logout (no SLO endpoint, so signing out of
NetShield does not end the IdP session), IdP-initiated sign-in (it would need replay protection NetShield does not
have for a response it never asked for), encrypted assertions, a signed AuthnRequest, more than one trusted signing
certificate at a time (so certificate rotation is a coordinated change), and attribute-to-*project* membership (SAML
sets the global role only; project membership stays with `membership.py` and the directory import).

Within OIDC, refresh tokens, token introspection, back-channel logout and discovery at sign-in time are absent; the
JWKS is fetched when the provider is configured, so a sign-in does not depend on the IdP's metadata endpoint.

## The interface a directory integration plugs into

The authentication service (`app/services/auth.py: AuthService`) is the single place where a credential becomes a
session. A directory integration implements one method and reuses everything else:

```python
class Authenticator(Protocol):
    def authenticate_external(self, username: str, secret: str) -> ExternalIdentity:
        """Return the verified identity, or raise AuthError(401). Never return an identity on a failed bind."""
```

`ExternalIdentity` carries `username`, an optional `display_name`, and the **groups** the directory reports. The
existing flow then does the rest unchanged: the service maps groups to a role and to project memberships
(`membership.add_member`), creates a session with `new_token()`/`token_digest()`, writes the audit entries
(`login`, `login.failed`, `session.revoke_all`) and applies the same lockout and CSRF rules. No route changes.

### Work items, in order

1. ~~**OIDC** (roadmap item 84)~~ - built: `app/services/oidc.py`, tested against a local provider that serves a real
   JWKS and real signatures over real HTTP, including a wrong-`aud` case and an expired-token case.
2. ~~**SAML 2.0** (roadmap item 83)~~ - built: service-provider-initiated only, signed assertions required, the
   response's `InResponseTo` spent against a single-use request store. IdP-initiated is refused by construction,
   because a response that answers no request this service made has no request id to spend.
3. ~~**LDAP/AD group import** (roadmap item 82)~~ - built as group import. LDAP *password-bind* sign-in is still not
   built: it would need a service-account bind, a user search, a re-bind as the user to verify the password, TLS
   required, and a short-TTL group cache.
4. **SCIM 2.0** (roadmap item 85): create, update, deactivate; deactivation must revoke sessions immediately.
5. **Migration path**: local accounts stay as a break-glass admin (`auth_provider = local` per user), so a broken
   IdP cannot lock the customer out of their own tool.

### What must stay true when this is built

- The route/role matrix tests keep passing: an external identity is mapped to a role *before* any route runs.
- Every authentication decision is audited with actor, address and outcome, in the same `audit_logs` table. SAML
  writes `saml.assertion_rejected` with the refusal code, and `login` with `via: saml`, the mapped role and the
  assertion id that was consumed.
- Who may change the sign-in policy: the SAML identity provider, its certificate, its attribute name, its role map and
  its default role are changed only by an administrator through `PUT /api/v1/saml/config`, and every change is audited
  (`saml.configure`, with the certificate's SHA-256 rather than the certificate). The same holds for OIDC. The rules
  in code that decide what is acceptable - the algorithm set, the exactly-one-assertion rule, the DOCTYPE refusal,
  `CLOCK_SKEW` - are security policy: changing them needs review and a CHANGELOG entry, and that review is the audit
  trail, because no runtime record says the policy changed.
- The single-user local mode (`NETSHIELD_AUTH=off`, loopback only) is unaffected.
