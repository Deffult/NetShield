"""SAML sign-in end to end: metadata, the request store, the consumer service, and the role map.

The signed responses here are built the way an identity provider builds them, with a real RSA key, so the only thing
standing between a hostile document and a session is the verifier and the request store.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import re
import urllib.parse
import zlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from lxml import etree

from app.services import saml

from conftest import ADMIN_PASSWORD  # noqa: F401 - the shared fixture signs in as this administrator

pytestmark = pytest.mark.auth
A = "/api/v1"
IDP_ENTITY = "https://idp.example/metadata"
SP_ENTITY = "https://netshield.example/saml/metadata"
ACS = "https://netshield.example/api/v1/saml/acs"
NS = saml.NS


def _key_and_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.example")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(datetime.datetime(2025, 1, 1))
            .not_valid_after(datetime.datetime(2030, 1, 1)).sign(key, hashes.SHA256()))
    return key, cert.public_bytes(serialization.Encoding.PEM).decode()


def _assertion_xml(*, name_id: str = "ada", groups: tuple[str, ...] = (), assertion_id: str = "_a1",
                   issuer: str = IDP_ENTITY) -> str:
    attrs = ""
    if groups:
        values = "".join(f"<saml:AttributeValue>{g}</saml:AttributeValue>" for g in groups)
        attrs = f'<saml:AttributeStatement><saml:Attribute Name="memberOf">{values}</saml:Attribute></saml:AttributeStatement>'
    return (
        f'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" Version="2.0" '
        'IssueInstant="2026-01-01T00:00:00Z">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        f"<saml:Subject><saml:NameID>{name_id}</saml:NameID>"
        f'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
        f'<saml:SubjectConfirmationData Recipient="{ACS}" NotOnOrAfter="2099-01-01T00:00:00Z"/></saml:SubjectConfirmation>'
        "</saml:Subject>"
        '<saml:Conditions NotBefore="2020-01-01T00:00:00Z" NotOnOrAfter="2099-01-01T00:00:00Z">'
        f"<saml:AudienceRestriction><saml:Audience>{SP_ENTITY}</saml:Audience></saml:AudienceRestriction></saml:Conditions>"
        f"{attrs}</saml:Assertion>"
    )


def sign(key, assertion_xml: str) -> etree._Element:
    a = etree.fromstring(assertion_xml.encode())
    digest = base64.b64encode(hashlib.sha256(saml.canonical(a)).digest()).decode()
    sig = etree.fromstring((
        '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>'
        '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
        '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
        f'<ds:Reference URI="#{a.get("ID")}"><ds:Transforms>'
        '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
        '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
        f'<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>{digest}</ds:DigestValue>'
        "</ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue></ds:Signature>").encode())
    a.append(sig)
    value = base64.b64encode(key.sign(saml.canonical(sig.find("ds:SignedInfo", NS)), padding.PKCS1v15(), hashes.SHA256())).decode()
    sig.find("ds:SignatureValue", NS).text = value
    return a


def response_b64(key, *, in_response_to: str, **kw) -> str:
    assertion = sign(key, _assertion_xml(**kw))
    doc = (b'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="'
           + in_response_to.encode() + b'">' + etree.tostring(assertion) + b"</samlp:Response>")
    return base64.b64encode(doc).decode()


def _saml_sessions(server) -> int:
    """Sessions belonging to anyone the SAML flow signed in, so the administrator's own login is not counted."""
    return server.app.state.svc.db.one(
        "SELECT COUNT(*) AS n FROM sessions s JOIN users u ON u.id=s.user_id WHERE u.username != 'admin'")["n"]


def configure(server, key, cert, **over) -> None:
    body = {"idp_entity_id": IDP_ENTITY, "sso_url": "https://idp.example/sso", "sp_entity_id": SP_ENTITY,
            "acs_url": ACS, "certificate": cert, "name": "Test IdP", "attribute": "memberOf",
            "role_map": {"netshield-admins": "admin", "netshield-analysts": "analyst"}, "default_role": "viewer"}
    body.update(over)
    st, out, _ = server.request("PUT", f"{A}/saml/config", body)
    assert st == 200, out


def start(server) -> tuple[str, str]:
    """Start a sign-in: the request id the IdP will echo, and the binding cookie the browser now holds."""
    st, _body, headers = server.request("GET", f"{A}/saml/login", follow=False)
    assert st == 302, st
    location = headers["location"]
    packed = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)["SAMLRequest"][0]
    xml = zlib.decompress(base64.b64decode(packed), -15).decode()
    request_id = re.search(r'ID="([^"]+)"', xml).group(1)
    cookie = re.search(r"ns_saml_request=([^;]+)", headers["set-cookie"]).group(1)
    return request_id, cookie


def post_acs(server, saml_response: str, cookie: str | None):
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "text/html"}
    if cookie:
        headers["Cookie"] = f"ns_saml_request={cookie}"
    return server.request("POST", f"{A}/saml/acs", raw=urllib.parse.urlencode({"SAMLResponse": saml_response}).encode(),
                          headers=headers, follow=False)


def test_metadata_describes_this_service_and_names_the_consumer_url(server):
    key, cert = _key_and_cert()
    st, body, _ = server.request("GET", f"{A}/saml/metadata")
    assert st == 404 and body["error"]["code"] == "sso_not_configured", body
    server.login("admin", ADMIN_PASSWORD)
    configure(server, key, cert)
    st, body, headers = server.request("GET", f"{A}/saml/metadata")
    assert st == 200, body
    assert headers["content-type"].startswith("application/samlmetadata+xml")
    doc = etree.fromstring(body)
    assert doc.get("entityID") == SP_ENTITY
    consumer = doc.find(".//{urn:oasis:names:tc:SAML:2.0:metadata}AssertionConsumerService")
    assert consumer.get("Location") == ACS and consumer.get("Binding").endswith("HTTP-POST")


def test_login_redirects_to_the_provider_and_records_a_single_use_request(server):
    key, cert = _key_and_cert()
    server.login("admin", ADMIN_PASSWORD)
    configure(server, key, cert)
    request_id, cookie = start(server)
    assert request_id.startswith("_") and len(cookie) > 20
    row = server.app.state.svc.db.one("SELECT * FROM saml_requests WHERE request_id=?", (request_id,))
    assert row is not None and row["used_at"] is None
    # the cookie is stored hashed: a database reader cannot replay a sign-in from it
    assert row["cookie_hash"] != cookie and len(row["cookie_hash"]) == 64


def test_a_correct_response_signs_in_and_an_unmapped_user_gets_the_default_role(server):
    key, cert = _key_and_cert()
    server.login("admin", ADMIN_PASSWORD)
    configure(server, key, cert)
    request_id, cookie = start(server)
    st, body, _headers = post_acs(server, response_b64(key, in_response_to=request_id), cookie)
    assert st == 303, body
    user = server.app.state.svc.db.one("SELECT * FROM users WHERE username=?", ("ada",))
    # a session row is the thing a cookie is worth: assert on it rather than on a header the test client collapses
    assert _saml_sessions(server) == 1
    assert user is not None and user["role"] == "viewer" and user["saml_subject"] == "ada"
    audit = server.app.state.svc.db.one("SELECT * FROM audit_logs WHERE action='login' ORDER BY id DESC LIMIT 1")
    assert '"via": "saml"' in audit["detail"] and '"role": "viewer"' in audit["detail"]


def test_the_mapped_group_sets_the_role_and_the_highest_mapping_wins(server):
    key, cert = _key_and_cert()
    server.login("admin", ADMIN_PASSWORD)
    configure(server, key, cert)
    request_id, cookie = start(server)
    st, body, _ = post_acs(server, response_b64(key, in_response_to=request_id, name_id="grace",
                                                groups=("netshield-analysts", "netshield-admins")), cookie)
    assert st == 303, body
    assert server.app.state.svc.db.one("SELECT role FROM users WHERE username=?", ("grace",))["role"] == "admin"


def test_an_unmapped_group_falls_back_to_the_default_and_not_to_what_it_claims(server):
    key, cert = _key_and_cert()
    server.login("admin", ADMIN_PASSWORD)
    configure(server, key, cert)
    request_id, cookie = start(server)
    st, body, _ = post_acs(server, response_b64(key, in_response_to=request_id, name_id="mallory",
                                                groups=("administrators", "Domain Admins")), cookie)
    assert st == 303, body
    assert server.app.state.svc.db.one("SELECT role FROM users WHERE username=?", ("mallory",))["role"] == "viewer"


def test_the_same_response_cannot_be_used_twice(server):
    key, cert = _key_and_cert()
    server.login("admin", ADMIN_PASSWORD)
    configure(server, key, cert)
    request_id, cookie = start(server)
    body_b64 = response_b64(key, in_response_to=request_id)
    st, body, _ = post_acs(server, body_b64, cookie)
    assert st == 303, body
    # the second attempt carries the same assertion and the same cookie: only the spent request id stands in the way
    st, body, _headers = post_acs(server, body_b64, cookie)
    assert st == 401 and b"already been used" in body, body
    assert _saml_sessions(server) == 1


def test_a_response_this_service_did_not_ask_for_is_refused(server):
    key, cert = _key_and_cert()
    server.login("admin", ADMIN_PASSWORD)
    configure(server, key, cert)
    _request_id, cookie = start(server)
    st, body, _ = post_acs(server, response_b64(key, in_response_to="_never-issued"), cookie)
    assert st == 401 and b"sign-in this service started" in body, body


def test_a_response_without_the_browser_binding_cookie_is_refused(server):
    key, cert = _key_and_cert()
    server.login("admin", ADMIN_PASSWORD)
    configure(server, key, cert)
    request_id, cookie = start(server)
    st, body, _headers = post_acs(server, response_b64(key, in_response_to=request_id), None)
    assert st == 401 and b"did not start this sign-in" in body, body
    assert _saml_sessions(server) == 0
    # the request id is spent even on a refusal: a stolen response cannot be retried with the right cookie later
    row = server.app.state.svc.db.one("SELECT used_at FROM saml_requests WHERE request_id=?", (request_id,))
    assert row["used_at"] is not None
    st, body, _ = post_acs(server, response_b64(key, in_response_to=request_id), cookie)
    assert st == 401 and b"already been used" in body, body


def test_a_wrapped_assertion_is_refused_at_the_consumer_service(server):
    key, cert = _key_and_cert()
    server.login("admin", ADMIN_PASSWORD)
    configure(server, key, cert)
    request_id, cookie = start(server)
    signed = sign(key, _assertion_xml(name_id="ada", assertion_id="_good"))
    evil = etree.fromstring(_assertion_xml(name_id="root", assertion_id="_evil").encode())
    doc = etree.fromstring(('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="'
                            + request_id + '"></samlp:Response>').encode())
    doc.append(evil)
    doc.append(signed)
    st, body, _headers = post_acs(server, base64.b64encode(etree.tostring(doc)).decode(), cookie)
    assert st == 400 and b"exactly one assertion" in body, body
    assert _saml_sessions(server) == 0
    assert server.app.state.svc.db.one("SELECT id FROM users WHERE username=?", ("root",)) is None


def test_an_assertion_from_another_provider_is_refused(server):
    key, cert = _key_and_cert()
    server.login("admin", ADMIN_PASSWORD)
    configure(server, key, cert)
    request_id, cookie = start(server)
    st, body, _ = post_acs(server, response_b64(key, in_response_to=request_id, issuer="https://evil.example/metadata"), cookie)
    assert st == 400 and b"not by the configured provider" in body, body


def test_the_configuration_refuses_admin_as_a_default_and_a_bad_certificate(server):
    key, cert = _key_and_cert()
    server.login("admin", ADMIN_PASSWORD)
    st, body, _ = server.request("PUT", f"{A}/saml/config", {
        "idp_entity_id": IDP_ENTITY, "sso_url": "https://idp.example/sso", "sp_entity_id": SP_ENTITY, "acs_url": ACS,
        "certificate": cert, "default_role": "admin"})
    assert st == 400 and "cannot be admin" in body["error"]["message"], body
    st, body, _ = server.request("PUT", f"{A}/saml/config", {
        "idp_entity_id": IDP_ENTITY, "sso_url": "https://idp.example/sso", "sp_entity_id": SP_ENTITY, "acs_url": ACS,
        "certificate": "not a certificate"})
    assert st == 400 and "not a PEM certificate" in body["error"]["message"], body
    st, body, _ = server.request("PUT", f"{A}/saml/config", {
        "idp_entity_id": IDP_ENTITY, "sso_url": "http://idp.example/sso", "sp_entity_id": SP_ENTITY, "acs_url": ACS,
        "certificate": cert})
    assert st == 400 and "must use https" in body["error"]["message"], body


def test_configuration_is_administrator_only_and_disabling_clears_pending_requests(server):
    key, cert = _key_and_cert()
    server.login("admin", ADMIN_PASSWORD)
    configure(server, key, cert)
    request_id, _cookie = start(server)
    st, body, _ = server.request("POST", f"{A}/users", {"username": "watcher", "password": "watcher-password-1",
                                                        "role": "viewer"})
    assert st in (200, 201), body
    st, body, _ = server.request("POST", f"{A}/auth/login", {"username": "watcher", "password": "watcher-password-1"})
    assert st == 200, body
    viewer = body["token"]
    st, body, _ = server.request("PUT", f"{A}/saml/config", {"idp_entity_id": IDP_ENTITY, "sso_url": "https://idp.example/sso",
                                                             "sp_entity_id": SP_ENTITY, "acs_url": ACS, "certificate": cert},
                                 headers={"Authorization": f"Bearer {viewer}"})
    assert st == 403, body
    st, body, _ = server.request("DELETE", f"{A}/saml/config")
    assert st == 200 and body["enabled"] is False, body
    assert server.app.state.svc.db.one("SELECT request_id FROM saml_requests WHERE request_id=?", (request_id,)) is None
