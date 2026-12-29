"""SAML assertion verification, tested against the attacks that make a wrong SAML check worse than no SAML."""
from __future__ import annotations

import base64
import datetime
import hashlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from lxml import etree

from app.services import saml

AUDIENCE = "https://netshield.example/saml/metadata"
ACS = "https://netshield.example/api/v1/saml/acs"
NS = saml.NS


def _key_and_cert():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.example")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(datetime.datetime(2025, 1, 1))
            .not_valid_after(datetime.datetime(2030, 1, 1)).sign(key, hashes.SHA256()))
    return key, cert.public_bytes(serialization.Encoding.PEM)


def _assertion_xml(*, name_id: str = "ana", audience: str = AUDIENCE, recipient: str = ACS, not_before: str = "2020-01-01T00:00:00Z",
                   not_after: str = "2099-01-01T00:00:00Z", assertion_id: str = "_a1") -> str:
    return (
        f'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">'
        "<saml:Issuer>https://idp.example/metadata</saml:Issuer>"
        f'<saml:Subject><saml:NameID>{name_id}</saml:NameID>'
        f'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{recipient}" '
        'NotOnOrAfter="2099-01-01T00:00:00Z"/></saml:SubjectConfirmation></saml:Subject>'
        f'<saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_after}">'
        f"<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>"
        "</saml:Assertion>"
    )


def sign(key, assertion_xml: str, *, digest_override: str | None = None) -> etree._Element:
    """Sign the way an IdP does: enveloped signature inside the assertion, digest over the assertion without it."""
    a = etree.fromstring(assertion_xml.encode())
    digest = digest_override or base64.b64encode(hashlib.sha256(saml.canonical(a)).digest()).decode()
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


def wrap(assertion: etree._Element, in_response_to: str = "_r1") -> bytes:
    return etree.tostring(etree.fromstring(
        ('<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" InResponseTo="' + in_response_to + '">').encode()
        + etree.tostring(assertion) + b"</samlp:Response>"))


def test_a_correctly_signed_assertion_is_accepted_and_names_its_subject():
    key, cert = _key_and_cert()
    out = saml.verify_response(wrap(sign(key, _assertion_xml())), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert out["name_id"] == "ana" and out["assertion_id"] == "_a1" and out["in_response_to"] == "_r1"


def test_a_wrapped_assertion_is_refused_rather_than_consumed():
    """The classic: the signed assertion is real, but an unsigned one sits in front of it for the app to read."""
    key, cert = _key_and_cert()
    signed = sign(key, _assertion_xml())
    evil = etree.fromstring(_assertion_xml(name_id="admin", assertion_id="_evil").encode())
    doc = etree.fromstring(b'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"></samlp:Response>')
    doc.append(evil)
    doc.append(signed)
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(etree.tostring(doc), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "exactly one assertion" in exc.value.message and "wrapped" in exc.value.message


def test_an_assertion_with_no_signature_is_refused():
    key, cert = _key_and_cert()
    unsigned = etree.fromstring(_assertion_xml().encode())
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(wrap(unsigned), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "signatures" in exc.value.message


def test_a_signature_over_a_different_element_is_refused():
    """A signature that references another id signs something else, whatever it happens to sit next to."""
    key, cert = _key_and_cert()
    signed = sign(key, _assertion_xml())
    ref = signed.find("ds:Signature/ds:SignedInfo/ds:Reference", NS)
    ref.set("URI", "#_other")
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(wrap(signed), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "does not reference this assertion" in exc.value.message


def test_a_doctype_and_an_external_entity_are_refused_before_parsing():
    key, cert = _key_and_cert()
    doc = wrap(sign(key, _assertion_xml()))
    xxe = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>' + doc[doc.index(b"<samlp:Response"):]
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(xxe, certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "DOCTYPE" in exc.value.message


def test_a_comment_inside_the_signed_content_is_refused():
    key, cert = _key_and_cert()
    signed = sign(key, _assertion_xml())
    signed.find("saml:Issuer", NS).append(etree.Comment(" truncated "))
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(wrap(signed), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "comment" in exc.value.message


def test_a_changed_assertion_breaks_the_digest():
    key, cert = _key_and_cert()
    signed = sign(key, _assertion_xml())
    signed.find("saml:Subject/saml:NameID", NS).text = "admin"
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(wrap(signed), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "digest" in exc.value.message


def test_the_wrong_identity_provider_certificate_does_not_verify():
    key, _ = _key_and_cert()
    _, other_cert = _key_and_cert()
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(wrap(sign(key, _assertion_xml())), certs=[other_cert], audience=AUDIENCE, recipient=ACS)
    assert "does not verify" in exc.value.message


def test_an_assertion_for_another_audience_is_refused():
    key, cert = _key_and_cert()
    signed = sign(key, _assertion_xml(audience="https://someone-else.example/metadata"))
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(wrap(signed), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "not for this service" in exc.value.message


def test_an_assertion_for_another_recipient_is_refused():
    key, cert = _key_and_cert()
    signed = sign(key, _assertion_xml(recipient="https://elsewhere.example/acs"))
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(wrap(signed), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "Recipient" in exc.value.message


def test_an_expired_or_not_yet_valid_assertion_is_refused():
    key, cert = _key_and_cert()
    expired = sign(key, _assertion_xml(not_after="2020-01-02T00:00:00Z"))
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(wrap(expired), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "expired" in exc.value.message
    early = sign(key, _assertion_xml(not_before="2099-01-01T00:00:00Z"))
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(wrap(early), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "not valid yet" in exc.value.message


def test_sha1_and_a_missing_enveloped_transform_are_refused():
    key, cert = _key_and_cert()
    signed = sign(key, _assertion_xml())
    signed.find("ds:Signature/ds:SignedInfo/ds:SignatureMethod", NS).set("Algorithm", "http://www.w3.org/2000/09/xmldsig#rsa-sha1")
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(wrap(signed), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "rsa-sha256 only" in exc.value.message
    second = sign(key, _assertion_xml())
    transforms = second.find("ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms", NS)
    for t in list(transforms):
        transforms.remove(t)
    with pytest.raises(saml.SamlError) as exc:
        saml.verify_response(wrap(second), certs=[cert], audience=AUDIENCE, recipient=ACS)
    assert "enveloped-signature" in exc.value.message
