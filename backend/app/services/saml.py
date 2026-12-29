"""SAML 2.0 assertion verification: the parsing is the attack surface, so this refuses far more than it accepts.

Every check here exists because of a published attack on a SAML service provider:

* **Signature wrapping.** Verifying "a signature somewhere in the document" proves nothing if the application then reads
  a different assertion. So the verifier resolves the reference itself, requires the signature to be an enveloped
  signature *of the assertion it returns*, and refuses a document holding more than one assertion. The caller consumes
  the element this function returns, never "the first assertion in the document".
* **Signature exclusion.** No signature, a signature over something else, or a reference to another element is refused.
* **XML signature algorithm downgrade.** SHA-1 digests and signatures are refused outright, as are transforms other than
  canonical XML.
* **XXE and entity expansion.** A document with a DOCTYPE is refused before it is parsed, and the parser is built with
  entity resolution, DTD loading and network access off. A SAML response has no business carrying a DOCTYPE.
* **Comment truncation.** Canonicalisation is done with comments stripped on both sides of the comparison, and a
  signature whose SignedInfo or assertion contains a comment is refused rather than canonicalised: a difference between
  what was signed and what is read is not something to paper over.
* **Replay and audience confusion.** NotBefore/NotOnOrAfter, Audience and Recipient are checked, and the response's
  InResponseTo is returned so the caller can match it against a request id it issued. Enforcing that a request id is
  used once needs a request store, and that is not built (see docs/LIMITATIONS.md).

The first half of this module is the verifier; the second is the service provider built on it: the identity
provider's configuration, the SP metadata, the AuthnRequest, the single-use request store and the attribute-to-role
map. What it does not do is in docs/LIMITATIONS.md and is deliberately absent rather than half-built: single logout,
IdP-initiated sign-in, encrypted assertions, a signed AuthnRequest, more than one trusted certificate at a time, and
attribute-to-project membership. Account linking is absent too: an assertion whose name matches an existing local
account is refused, because a name at an identity provider is chosen by whoever registers there.

Changing the accepted algorithm set (the C14N methods, SHA256, rsa-sha256), the exactly-one-assertion rule, the DOCTYPE
refusal or CLOCK_SKEW is a security decision: it needs a code review and a CHANGELOG entry, and that review is the whole
audit trail, because nothing at runtime records that this policy changed.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import sqlite3
import time
import urllib.parse
import zlib
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from lxml import etree

from ..core.security import hash_password, new_token, token_digest
from ..database.db import dumps, loads

NS = {"samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
      "ds": "http://www.w3.org/2000/09/xmldsig#"}
ASSERTION_TAG = "{urn:oasis:names:tc:SAML:2.0:assertion}Assertion"
SIGNATURE_TAG = "{http://www.w3.org/2000/09/xmldsig#}Signature"

C14N = {"http://www.w3.org/2001/10/xml-exc-c14n#": True, "http://www.w3.org/TR/2001/REC-xml-c14n-20010315": False}
ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
CLOCK_SKEW = 120.0


class SamlError(ValueError):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def _refuse(message: str, code: str = "invalid_saml") -> SamlError:
    return SamlError(400, code, message)


def parse(xml: bytes) -> etree._Element:
    """Parse with every dangerous feature off, and refuse a DOCTYPE before anything else looks at the document."""
    if b"<!DOCTYPE" in xml.upper():
        raise _refuse("this response carries a DOCTYPE; a SAML response has no business with one, and refusing it here "
                      "is what stops entity expansion and external fetches")
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False, huge_tree=False)
    try:
        return etree.fromstring(xml, parser=parser)
    except etree.XMLSyntaxError as exc:
        raise _refuse(f"this response is not well-formed XML: {exc}") from None


def canonical(node: etree._Element, exclusive: bool = True) -> bytes:
    """Canonical XML, comments stripped, on both the signing and the verifying side."""
    return etree.tostring(node, method="c14n", exclusive=exclusive, with_comments=False)


def _has_comment(node: etree._Element) -> bool:
    return any(isinstance(x, etree._Comment) for x in node.iter())


def _one(root: etree._Element, tag: str, what: str) -> etree._Element:
    found = root.findall(f".//{tag}", NS)
    if len(found) != 1:
        raise _refuse(f"expected exactly one {what} in the response, found {len(found)}"
                      + ("; more than one is how a wrapped assertion gets consumed instead of the signed one" if len(found) > 1 else ""))
    return found[0]


def _text(node: etree._Element | None, path: str) -> str:
    if node is None:
        return ""
    found = node.find(path, NS)
    return (found.text or "").strip() if found is not None else ""


def _without_signature(assertion: etree._Element) -> etree._Element:
    """The enveloped-signature transform: what was digested is the assertion with its own signature taken out."""
    copy = etree.fromstring(etree.tostring(assertion))
    for sig in copy.findall(SIGNATURE_TAG):
        copy.remove(sig)
    return copy


def verify_signature(assertion: etree._Element, certs: list[bytes]) -> None:
    """An enveloped signature over this assertion, by an id it actually carries, with an algorithm this build accepts."""
    sigs = assertion.findall(SIGNATURE_TAG)
    if len(sigs) != 1:
        raise _refuse(f"the assertion carries {len(sigs)} signatures; exactly one enveloped signature is required")
    sig = sigs[0]
    if _has_comment(assertion):
        raise _refuse("the assertion contains a comment, which is how a signature is made to cover something other than "
                      "what is read")
    info = sig.find("ds:SignedInfo", NS)
    if info is None or _has_comment(info):
        raise _refuse("the signature has no SignedInfo, or its SignedInfo carries a comment")
    cm = info.find("ds:CanonicalizationMethod", NS)
    tm = info.find("ds:SignatureMethod", NS)
    if cm is None or cm.get("Algorithm") not in C14N:
        raise _refuse("unsupported canonicalisation method")
    if tm is None or tm.get("Algorithm") != RSA_SHA256:
        raise _refuse("unsupported signature algorithm; this build accepts rsa-sha256 only")
    ref = info.find("ds:Reference", NS)
    if ref is None:
        raise _refuse("the signature has no reference")
    uri = (ref.get("URI") or "")
    if not uri.startswith("#") or uri[1:] != (assertion.get("ID") or ""):
        raise _refuse("the signature does not reference this assertion by id, so it does not sign what would be read")
    digest_method = ref.find("ds:DigestMethod", NS)
    if digest_method is None or digest_method.get("Algorithm") != SHA256:
        raise _refuse("unsupported digest algorithm; this build accepts sha256 only")
    transforms = [t.get("Algorithm") for t in ref.findall("ds:Transforms/ds:Transform", NS)]
    for alg in transforms:
        if alg not in C14N and alg != ENVELOPED:
            raise _refuse("unsupported transform: only the enveloped-signature transform and canonical XML are accepted")
    if ENVELOPED not in transforms:
        raise _refuse("the reference does not declare the enveloped-signature transform, so the signature itself is "
                      "inside what was digested")
    exclusive = C14N[cm.get("Algorithm")]
    expected = base64.b64encode(hashlib.sha256(canonical(_without_signature(assertion), exclusive)).digest()).decode()
    got = _text(ref, "ds:DigestValue")
    if not got or got != expected:
        raise _refuse("the digest does not match the assertion: it was changed after it was signed")
    signed_info = canonical(info, exclusive)
    value = _text(sig, "ds:SignatureValue")
    if not value:
        raise _refuse("the signature carries no value")
    raw = base64.b64decode(value)
    for cert_pem in certs:
        try:
            key = x509.load_pem_x509_certificate(cert_pem).public_key()
        except ValueError:
            continue
        if not isinstance(key, rsa.RSAPublicKey):
            # only an RSA key can carry the rsa-sha256 signature accepted above; another key type cannot verify it
            continue
        try:
            key.verify(raw, signed_info, padding.PKCS1v15(), hashes.SHA256())
            return
        except InvalidSignature:
            continue
    raise _refuse("the signature does not verify against any configured identity provider certificate")


def _instant(value: str) -> float:
    import datetime

    if not value:
        raise _refuse("a timestamp is missing where one is required")
    text = value.replace("Z", "+00:00")
    try:
        return datetime.datetime.fromisoformat(text).timestamp()
    except ValueError:
        raise _refuse(f"a timestamp in the response cannot be read: {value!r}") from None


def check_conditions(assertion: etree._Element, *, audience: str, recipient: str, now: float | None = None) -> None:
    """Audience, recipient, and the validity window, all of which decide whether this assertion is for us and now."""
    now = time.time() if now is None else now
    conditions = assertion.find("saml:Conditions", NS)
    if conditions is None:
        raise _refuse("the assertion has no Conditions, so it does not say who or how long it is for")
    not_before = conditions.get("NotBefore")
    not_after = conditions.get("NotOnOrAfter")
    if not_before and now + CLOCK_SKEW < _instant(not_before):
        raise _refuse("the assertion is not valid yet")
    if not not_after or now - CLOCK_SKEW >= _instant(not_after):
        raise _refuse("the assertion has expired, or does not say when it expires")
    audiences = [a.text.strip() for a in conditions.findall("saml:AudienceRestriction/saml:Audience", NS) if a.text]
    if audience not in audiences:
        raise _refuse(f"this assertion is for {audiences or 'nobody'}, not for this service")
    confirmations = assertion.findall("saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData", NS)
    if not confirmations:
        raise _refuse("the assertion has no subject confirmation data")
    if not any((c.get("Recipient") or "") == recipient for c in confirmations):
        raise _refuse("the assertion is not addressed to this endpoint (Recipient)")
    for c in confirmations:
        if c.get("NotOnOrAfter") and now - CLOCK_SKEW >= _instant(c.get("NotOnOrAfter")):
            raise _refuse("the subject confirmation has expired")


def response_request_id(response: etree._Element) -> str:
    return response.get("InResponseTo") or ""


def verify_response(xml: bytes, *, certs: list[bytes], audience: str, recipient: str, issuer: str | None = None,
                    now: float | None = None) -> dict[str, Any]:
    """The whole check, returning the assertion that was signed and the facts read from *that* element.

    The return value is the contract: a caller must take the name id from ``result["assertion"]``, never re-query the
    document, because the document may hold other elements and only this one has been verified.
    """
    root = parse(xml)
    assertion = _one(root, "saml:Assertion", "assertion")
    verify_signature(assertion, certs)
    if issuer is not None and _text(assertion, "saml:Issuer") != issuer:
        # a correctly signed assertion from a different identity provider is not a sign-in for this service
        raise _refuse(f"this assertion was issued by {_text(assertion, 'saml:Issuer') or 'nobody'}, not by the configured provider")
    check_conditions(assertion, audience=audience, recipient=recipient, now=now)
    name_id = _text(assertion, "saml:Subject/saml:NameID")
    if not name_id:
        raise _refuse("the assertion names no subject")
    return {"assertion": assertion, "name_id": name_id, "assertion_id": assertion.get("ID") or "",
            "issuer": _text(assertion, "saml:Issuer"), "in_response_to": response_request_id(root),
            "not_on_or_after": (assertion.find("saml:Conditions", NS).get("NotOnOrAfter")
                                if assertion.find("saml:Conditions", NS) is not None else None)}


# ================================================================ the service provider
# The verifier above decides whether an assertion can be trusted. Everything below turns that into a sign-in: the
# identity provider's configuration, the metadata and AuthnRequest it needs, the single-use request store that binds a
# response to a request this service made, and the attribute-to-role map.
DEFAULT_ROLE = "viewer"
ROLES = ("viewer", "analyst", "admin")
REQUEST_TTL_SECONDS = 600
REQUEST_COOKIE = "ns_saml_request"
MAX_RESPONSE_BYTES = 256 * 1024
METADATA_NS = "urn:oasis:names:tc:SAML:2.0:metadata"
PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol"


def get_provider(db: Any) -> dict[str, Any] | None:
    row = db.one("SELECT * FROM saml_providers WHERE id=1")
    if row is None:
        return None
    d = dict(row)
    d["role_map"] = loads(d["role_map"], {})
    d["enabled"] = bool(d["enabled"])
    d["has_certificate"] = bool(d["certificate"])
    return d


def public_provider(db: Any) -> dict[str, Any]:
    """What a sign-in page may see: no certificate internals, no role map, no attribute names."""
    p = get_provider(db)
    if p is None or not p["enabled"]:
        return {"enabled": False}
    return {"enabled": True, "name": p["name"]}


def admin_view(db: Any) -> dict[str, Any]:
    p = get_provider(db)
    if p is None:
        return {"enabled": False}
    return {"enabled": p["enabled"], "name": p["name"], "idp_entity_id": p["idp_entity_id"], "sso_url": p["sso_url"],
            "sp_entity_id": p["sp_entity_id"], "acs_url": p["acs_url"], "attribute": p["attribute"],
            "role_map": p["role_map"], "default_role": p["default_role"], "has_certificate": p["has_certificate"]}


def _require_https_or_loopback(url: str, what: str) -> str:
    parsed = urllib.parse.urlparse(url or "")
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise _refuse(f"{what} must be an absolute http(s) URL", "invalid_provider")
    if parsed.scheme != "https" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        # assertions travel over this connection, so plain http to a remote host is refused rather than warned about
        raise _refuse(f"{what} must use https (plain http is allowed only for loopback)", "insecure_provider")
    return url


def configure(db: Any, body: dict[str, Any], actor: str) -> dict[str, Any]:
    """Store the identity provider. The certificate is public material; there is no secret here to seal."""
    idp_entity_id = (body.get("idp_entity_id") or "").strip()
    if not idp_entity_id:
        raise _refuse("idp_entity_id is required: it is what the assertion's Issuer is checked against", "invalid_provider")
    sso_url = _require_https_or_loopback((body.get("sso_url") or "").strip(), "sso_url")
    sp_entity_id = (body.get("sp_entity_id") or "").strip()
    acs_url = _require_https_or_loopback((body.get("acs_url") or "").strip(), "acs_url")
    if not sp_entity_id:
        raise _refuse("sp_entity_id is required: it is the Audience the assertion must be addressed to", "invalid_provider")
    certificate = (body.get("certificate") or "").strip()
    if not certificate:
        raise _refuse("certificate is required: without it nothing can be verified", "invalid_provider")
    try:
        x509.load_pem_x509_certificate(certificate.encode())
    except ValueError:
        raise _refuse("certificate is not a PEM certificate", "invalid_provider") from None
    default_role = (body.get("default_role") or DEFAULT_ROLE).strip().lower()
    if default_role not in ROLES:
        raise _refuse(f"default_role must be one of {', '.join(ROLES)}", "invalid_provider")
    if default_role == "admin":
        raise _refuse("default_role cannot be admin: an unmapped user must not become an administrator", "invalid_provider")
    role_map = body.get("role_map") or {}
    if not isinstance(role_map, dict):
        raise _refuse("role_map must be an object of {directory group: role}", "invalid_provider")
    for key, value in role_map.items():
        if str(value) not in ROLES:
            raise _refuse(f"role_map[{key!r}] must be one of {', '.join(ROLES)}", "invalid_provider")
    attribute = (body.get("attribute") or "memberOf").strip()[:200] or "memberOf"
    now = time.time()
    db.execute("""INSERT INTO saml_providers(id,name,idp_entity_id,sso_url,sp_entity_id,acs_url,certificate,attribute,
                  role_map,default_role,enabled,created_by,updated_at) VALUES (1,?,?,?,?,?,?,?,?,?,?,?,?)
                  ON CONFLICT(id) DO UPDATE SET name=excluded.name, idp_entity_id=excluded.idp_entity_id,
                    sso_url=excluded.sso_url, sp_entity_id=excluded.sp_entity_id, acs_url=excluded.acs_url,
                    certificate=excluded.certificate, attribute=excluded.attribute, role_map=excluded.role_map,
                    default_role=excluded.default_role, enabled=excluded.enabled, updated_at=excluded.updated_at""",
               ((body.get("name") or "SAML").strip()[:60], idp_entity_id, sso_url, sp_entity_id, acs_url, certificate,
                attribute, dumps(role_map), default_role, 1 if body.get("enabled", True) else 0, actor or "user", now))
    db.audit(actor or "user", "saml.configure", "saml:1",
             {"idp_entity_id": idp_entity_id, "sso_url": sso_url, "sp_entity_id": sp_entity_id, "acs_url": acs_url,
              "attribute": attribute, "role_map": role_map, "default_role": default_role,
              "certificate_sha256": hashlib.sha256(certificate.encode()).hexdigest()})
    return admin_view(db)


def disable(db: Any, actor: str) -> None:
    db.execute("DELETE FROM saml_providers WHERE id=1")
    db.execute("DELETE FROM saml_requests")
    db.audit(actor or "user", "saml.disable", "saml:1")


def metadata(db: Any) -> str:
    """The SP metadata an administrator hands to the IdP. It describes this service, not the identity provider."""
    p = get_provider(db)
    if p is None or not p["enabled"]:
        raise SamlError(404, "sso_not_configured", "SAML single sign-on is not configured")
    from xml.sax.saxutils import quoteattr

    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<md:EntityDescriptor xmlns:md="{METADATA_NS}" entityID={quoteattr(p["sp_entity_id"])}>'
        f'<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
        'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
        '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified</md:NameIDFormat>'
        f'<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
        f'Location={quoteattr(p["acs_url"])} index="0" isDefault="true"/>'
        "</md:SPSSODescriptor></md:EntityDescriptor>"
    )


def authn_request(provider: dict[str, Any], request_id: str, now: float) -> str:
    """A minimal AuthnRequest: no requested attributes, no name-id policy the IdP could widen, no extensions."""
    from xml.sax.saxutils import quoteattr

    instant = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    return (
        f'<samlp:AuthnRequest xmlns:samlp="{PROTOCOL_NS}" ID={quoteattr(request_id)} Version="2.0" '
        f'IssueInstant={quoteattr(instant)} Destination={quoteattr(provider["sso_url"])} '
        'AssertionConsumerServiceURL=' + quoteattr(provider["acs_url"]) + ' '
        'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
        f'<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{_xml_escape(provider["sp_entity_id"])}</saml:Issuer>'
        '<samlp:NameIDPolicy xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        'Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified" AllowCreate="true"/>'
        "</samlp:AuthnRequest>"
    )


def _xml_escape(value: str) -> str:
    from xml.sax.saxutils import escape

    return escape(value or "")


def redirect_url(provider: dict[str, Any], request_id: str, now: float) -> str:
    """HTTP-Redirect binding: deflate, base64, then percent-encode. Signature is not used because we do not sign."""
    raw = authn_request(provider, request_id, now).encode()
    packed = base64.b64encode(zlib.compress(raw)[2:-4]).decode()
    params = {"SAMLRequest": packed}
    joiner = "&" if urllib.parse.urlparse(provider["sso_url"]).query else "?"
    return provider["sso_url"] + joiner + urllib.parse.urlencode(params)


def start(db: Any, *, now: float | None = None) -> dict[str, Any]:
    """Begin a sign-in: one single-use request row, one browser-binding cookie, one URL for the IdP."""
    provider = get_provider(db)
    if provider is None or not provider["enabled"]:
        raise SamlError(404, "sso_not_configured", "SAML single sign-on is not configured")
    now = time.time() if now is None else now
    request_id = "_" + secrets.token_hex(20)
    cookie = secrets.token_urlsafe(32)
    db.execute("INSERT INTO saml_requests(request_id,cookie_hash,created_at,expires_at) VALUES (?,?,?,?)",
               (request_id, _sha256(cookie), now, now + REQUEST_TTL_SECONDS))
    return {"authorize_url": redirect_url(provider, request_id, now), "request_id": request_id,
            "cookie_name": REQUEST_COOKIE, "cookie_value": cookie, "expires_in": REQUEST_TTL_SECONDS}


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _claim_request(db: Any, request_id: str, now: float) -> dict[str, Any]:
    """One conditional UPDATE: exactly one caller can ever consume a request id, including under concurrency."""
    cur = db.query("UPDATE saml_requests SET used_at=? WHERE request_id=? AND used_at IS NULL RETURNING *", (now, request_id))
    rows = list(cur) if cur is not None else []
    if not rows:
        raise SamlError(401, "invalid_request_id",
                        "this response does not answer a sign-in this service started, or it has already been used")
    row = dict(rows[0])
    if float(row["expires_at"]) < now:
        raise SamlError(401, "expired_request", "this sign-in attempt has expired; start again")
    return row


def attribute_values(assertion: etree._Element, name: str) -> list[str]:
    """Values of one attribute, from the assertion that was verified - not from the document around it."""
    if not name:
        return []
    out: list[str] = []
    for attr in assertion.findall(".//{urn:oasis:names:tc:SAML:2.0:assertion}Attribute", NS):
        if (attr.get("Name") or attr.get("FriendlyName") or "") != name:
            continue
        for value in attr.findall("{urn:oasis:names:tc:SAML:2.0:assertion}AttributeValue"):
            if value.text and value.text.strip():
                out.append(value.text.strip())
    return out


def map_role(provider: dict[str, Any], assertion: etree._Element) -> tuple[str, str | None]:
    """The role from the explicit map, else the default. The highest mapped role wins; an unmapped value is ignored."""
    role_map = {str(k): str(v) for k, v in (provider.get("role_map") or {}).items()}
    role = provider.get("default_role") or DEFAULT_ROLE
    matched: str | None = None
    for value in attribute_values(assertion, provider.get("attribute") or ""):
        candidate = role_map.get(value)
        if candidate in ROLES:
            if matched is None or ROLES.index(candidate) > ROLES.index(role):
                role = candidate
            matched = value
    return role, matched


def _username_for(name_id: str) -> str:
    candidate = "".join(ch for ch in (name_id or "").strip() if ch.isalnum() or ch in "._-@")[:40]
    if not candidate:
        raise _refuse("the assertion names no usable subject", "invalid_subject")
    return candidate


def provision(db: Any, provider: dict[str, Any], name_id: str, role: str, now: float) -> dict[str, Any]:
    """Link the assertion's subject to a local user. A local account is never taken over by a matching name."""
    issuer = provider["idp_entity_id"]
    row = db.one("SELECT * FROM users WHERE saml_issuer=? AND saml_subject=?", (issuer, name_id))
    if row is not None:
        if not row["enabled"]:
            raise SamlError(403, "account_disabled", "this account is disabled")
        if row["role"] != role:
            db.execute("UPDATE users SET role=? WHERE id=?", (role, row["id"]))
            db.audit("saml", "user.role_from_sso", row["username"], {"from": row["role"], "to": role})
        return dict(db.one("SELECT * FROM users WHERE id=?", (row["id"],)))
    username = _username_for(name_id)
    taken = db.one("SELECT id, username, saml_subject FROM users WHERE username=?", (username,))
    if taken is not None:
        # A name at the IdP is chosen by whoever registers there, so matching on it would let anyone who registers
        # "admin" inherit the local administrator. Linking needs an administrator, and is not built for SAML.
        db.audit("saml", "saml.link_refused", username, {"reason": "name_taken", "issuer": issuer})
        raise SamlError(409, "account_conflict",
                        "an account with this name already exists and SAML account linking is not enabled; "
                        "an administrator can rename one of the two accounts")
    try:
        uid = db.execute("INSERT INTO users(username,password_hash,role,enabled,must_change,created_at,saml_issuer,saml_subject) "
                         "VALUES (?,?,?,1,0,?,?,?)",
                         (username, hash_password(secrets.token_urlsafe(32)), role, now, issuer, name_id))
    except sqlite3.IntegrityError:
        existing = db.one("SELECT * FROM users WHERE saml_issuer=? AND saml_subject=?", (issuer, name_id))
        if existing is None:
            raise SamlError(409, "account_conflict", "this account was created concurrently; try signing in again") from None
        return dict(existing)
    db.audit("saml", "user.sso_created", username, {"issuer": issuer, "role": role})
    return dict(db.one("SELECT * FROM users WHERE id=?", (uid,)))


def consume(db: Any, settings: Any, *, saml_response: str, cookie_value: str | None, client: str = "",
            now: float | None = None) -> dict[str, Any]:
    """The whole sign-in: verify the assertion, spend the request id, map the role, start a session."""
    now = time.time() if now is None else now
    provider = get_provider(db)
    if provider is None or not provider["enabled"]:
        raise SamlError(404, "sso_not_configured", "SAML single sign-on is not configured")
    if not saml_response:
        raise _refuse("the identity provider's response carries no SAMLResponse", "invalid_request")
    if len(saml_response) > MAX_RESPONSE_BYTES:
        raise SamlError(413, "response_too_large", "the SAML response is larger than the accepted size")
    try:
        raw = base64.b64decode(saml_response, validate=True)
    except ValueError:
        raise _refuse("the SAMLResponse is not base64", "invalid_request") from None
    try:
        verified = verify_response(raw, certs=[provider["certificate"].encode()], audience=provider["sp_entity_id"],
                                   recipient=provider["acs_url"], issuer=provider["idp_entity_id"], now=now)
    except SamlError as exc:
        db.audit("saml", "saml.assertion_rejected", provider["idp_entity_id"], {"reason": exc.code, "detail": exc.message})
        raise
    request_id = verified["in_response_to"]
    if not request_id:
        raise SamlError(401, "missing_in_response_to",
                        "the response does not say which request it answers, so a replay cannot be told from a first use")
    request = _claim_request(db, request_id, now)
    if not cookie_value:
        # fail closed: the request id alone does not prove this browser started the flow
        raise SamlError(401, "missing_binding", "this browser did not start this sign-in attempt")
    if not secrets.compare_digest(_sha256(cookie_value), request["cookie_hash"]):
        raise SamlError(401, "invalid_binding", "this browser did not start this sign-in attempt")
    role, matched = map_role(provider, verified["assertion"])
    user = provision(db, provider, verified["name_id"], role, now)
    token = new_token()
    expires_in = settings.session_hours * 3600
    db.execute("INSERT INTO sessions(token_hash,user_id,created_at,expires_at,last_used,client) VALUES (?,?,?,?,?,?)",
               (token_digest(token), user["id"], now, now + expires_in, now, (client or "saml")[:60]))
    db.execute("UPDATE users SET last_login=? WHERE id=?", (now, user["id"]))
    db.audit(user["username"], "login", user["username"],
             {"via": "saml", "issuer": provider["idp_entity_id"], "role": role, "mapped_by": matched,
              "assertion_id": verified["assertion_id"]})
    return {"username": user["username"], "role": role, "token": token, "expires_in": expires_in, "mapped_by": matched}
