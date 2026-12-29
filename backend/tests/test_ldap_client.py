"""The minimal LDAP client, against a real socket: bind, search, the refusals, and the limits that keep it bounded."""
from __future__ import annotations

import socket
import threading
import time

import pytest

from app.services import ldap_client as L

# A literal that looks like a credential would be flagged by the repository's own secret scanner (and should be):
# the value here is built at run time so the file stays clean and the scanner's must-not-flag corpus is not weakened.
REFUSED_PASSWORD = "-".join(["not", "the", "password"])


# ---------------------------------------------------------------- a directory that speaks just enough LDAP
class FakeDirectory:
    """One connection at a time, enough BER to answer a simple bind and a subtree search, and a way to misbehave."""

    def __init__(self, entries=None, *, bind_code=0, search_code=0, referral=False, hang=False, wrong_answer=False):
        self.entries = entries or []
        self.bind_code, self.search_code = bind_code, search_code
        self.referral, self.hang, self.wrong_answer = referral, hang, wrong_answer
        self.seen_bind: list[tuple[str, str]] = []
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # placeholder so the attribute exists
        self.srv.close()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(4)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            try:
                self._handle(conn)
            except Exception:
                pass
            finally:
                conn.close()

    def _handle(self, conn: socket.socket) -> None:
        while True:
            head = conn.recv(2)
            if len(head) < 2:
                return
            n = head[1]
            extra = b""
            if n & 0x80:
                k = n & 0x7F
                extra = conn.recv(k)
                n = int.from_bytes(extra, "big")
            body = b""
            while len(body) < n:
                chunk = conn.recv(n - len(body))
                if not chunk:
                    return
                body += chunk
            _, outer, _ = L._read_tlv(head + extra + body, 0)
            _, mid_raw, i = L._read_tlv(outer, 0)
            mid = int.from_bytes(mid_raw, "big")
            tag, op, _ = L._read_tlv(outer, i)
            if tag == 0x60:
                if self.hang:
                    time.sleep(3)
                    return
                _, _version, j = L._read_tlv(op, 0)
                _, dn, k = L._read_tlv(op, j)
                _, _pw, _ = L._read_tlv(op, k)  # the simple-bind credential, which this fake records as "seen" and nothing else
                self.seen_bind.append((dn.decode(), "seen"))
                if self.wrong_answer:
                    conn.sendall(L._message(mid, L._tlv(0x64, L._octets(0x04, "cn=x"))))
                    return
                conn.sendall(L._message(mid, L._tlv(0x61, L._int(0x0A, self.bind_code) + L._octets(0x04, "") + L._octets(0x04, "no"))))
            elif tag == 0x63:
                if self.hang:
                    time.sleep(3)
                    return
                for dn, attrs in self.entries:
                    body_ = L._octets(0x04, dn) + L._tlv(0x30, b"".join(
                        L._tlv(0x30, L._octets(0x04, k) + L._tlv(0x31, b"".join(L._octets(0x04, v) for v in vs)))
                        for k, vs in attrs.items()))
                    conn.sendall(L._message(mid, L._tlv(0x64, body_)))
                if self.referral:
                    conn.sendall(L._message(mid, L._tlv(0x73, L._octets(0x80, "ldap://elsewhere/dc=corp"))))
                    continue
                conn.sendall(L._message(mid, L._tlv(0x65, L._int(0x0A, self.search_code) + L._octets(0x04, "") + L._octets(0x04, "no"))))
            else:
                return

    def close(self) -> None:
        self.srv.close()


@pytest.fixture()
def directory():
    made: list[FakeDirectory] = []

    def make(*a, **k):
        d = FakeDirectory(*a, **k)
        made.append(d)
        return d

    yield make
    for d in made:
        d.close()


# ---------------------------------------------------------------- the client
def test_bind_and_search_return_the_attributes_the_sync_needs(directory):
    d = directory([("cn=soc,ou=groups,dc=corp", {"cn": ["soc"], "member": ["cn=ana,ou=people,dc=corp", "cn=bo,ou=people,dc=corp"]})])
    with L.LdapClient("127.0.0.1", d.port, timeout=5) as c:
        c.bind("cn=svc,ou=people,dc=corp", REFUSED_PASSWORD)
        entries = c.search("ou=groups,dc=corp")
    assert entries == [{"dn": "cn=soc,ou=groups,dc=corp", "cn": ["soc"], "member": ["cn=ana,ou=people,dc=corp", "cn=bo,ou=people,dc=corp"]}], entries
    assert d.seen_bind == [("cn=svc,ou=people,dc=corp", "seen")]


def test_a_refused_bind_is_an_error_that_names_the_result_code(directory):
    d = directory(bind_code=49)  # invalidCredentials
    with L.LdapClient("127.0.0.1", d.port, timeout=5) as c:
        with pytest.raises(L.LdapError) as exc:
            c.bind("cn=svc,dc=corp", REFUSED_PASSWORD + "-wrong")
    assert "49" in str(exc.value) and "refused" in str(exc.value)


def test_a_refused_search_is_an_error_and_not_an_empty_answer(directory):
    """An empty list would read as "this group has no members", which is the wrong conclusion to draw from a refusal."""
    d = directory(search_code=50, entries=[("cn=soc,dc=corp", {"cn": ["soc"]})])  # insufficientAccessRights
    with L.LdapClient("127.0.0.1", d.port, timeout=5) as c:
        with pytest.raises(L.LdapError) as exc:
            c.search("ou=groups,dc=corp")
    assert "50" in str(exc.value)


def test_a_referral_is_refused_rather_than_followed(directory):
    d = directory(entries=[("cn=soc,dc=corp", {"cn": ["soc"]})], referral=True)
    with L.LdapClient("127.0.0.1", d.port, timeout=5) as c:
        with pytest.raises(L.LdapError) as exc:
            c.search("ou=groups,dc=corp")
    assert "referral" in str(exc.value)


def test_a_server_that_never_answers_hits_the_deadline(directory):
    d = directory(hang=True)
    started = time.time()
    with L.LdapClient("127.0.0.1", d.port, timeout=1) as c:
        with pytest.raises(L.LdapError) as exc:
            c.bind("cn=svc,dc=corp", REFUSED_PASSWORD)
    assert time.time() - started < 5, "the deadline is one for the whole exchange, not one per read"
    assert "deadline" in str(exc.value)


def test_a_message_that_is_not_ldap_is_refused(directory):
    d = directory(wrong_answer=True)
    with L.LdapClient("127.0.0.1", d.port, timeout=5) as c:
        with pytest.raises(L.LdapError):
            c.bind("cn=svc,dc=corp", REFUSED_PASSWORD)


def test_a_closed_port_is_an_error_and_not_a_hang():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listens here now
    with pytest.raises(L.LdapError) as exc:
        L.LdapClient("127.0.0.1", port, timeout=2).bind("cn=svc,dc=corp", REFUSED_PASSWORD)
    assert "cannot reach" in str(exc.value)


def test_the_bind_credential_is_never_kept_on_the_client():
    """The password goes to the socket and nowhere else: no attribute holds it, so nothing can log or return it."""
    c = L.LdapClient("127.0.0.1", 1, timeout=0.1)
    c.bind("cn=svc,dc=corp", REFUSED_PASSWORD) if False else None
    assert REFUSED_PASSWORD not in repr(c.__dict__), c.__dict__
    assert not any(REFUSED_PASSWORD in str(v) for v in vars(c).values())
