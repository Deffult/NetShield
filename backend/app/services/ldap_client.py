"""A minimal LDAP v3 client: bind and subtree search, in BER, with no third-party library.

This build ships offline, so there is no ``ldap3``. Rather than take a dependency the air-gapped installer cannot fetch,
the two operations a group sync needs are implemented here - simple bind, and a subtree search for entries carrying an
attribute - with the limits that keep a hostile or broken server from costing memory or hanging the sync:

* one total deadline for the whole exchange, not a per-read timeout that a slow server can stretch forever;
* a cap on entries and on each attribute value, so a server cannot answer with an unbounded stream;
* no logging of the bind credential, and the password is passed to the socket and dropped.

What it deliberately does not do: referrals, paged results, SASL, StartTLS, or LDAPS beyond what ``ssl`` gives the caller
through a wrapped socket. A directory that needs those is out of scope for this build, and the docs say so instead of
implying support.
"""
from __future__ import annotations

import socket
import time
from typing import Any

MAX_ENTRIES = 5000
MAX_VALUE_BYTES = 8192
DEFAULT_TIMEOUT = 10.0


class LdapError(RuntimeError):
    """A directory that refused, timed out or answered with something that is not LDAP."""


# ---------------------------------------------------------------- BER
def _tlv(tag: int, payload: bytes) -> bytes:
    n = len(payload)
    if n < 0x80:
        return bytes([tag, n]) + payload
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + payload


def _int(tag: int, value: int) -> bytes:
    if value == 0:
        return _tlv(tag, b"\x00")
    return _tlv(tag, value.to_bytes((value.bit_length() + 8) // 8, "big", signed=True))


def _octets(tag: int, value: str | bytes) -> bytes:
    return _tlv(tag, value.encode() if isinstance(value, str) else value)


def _read_tlv(buf: bytes, i: int) -> tuple[int, bytes, int]:
    if i + 2 > len(buf):
        raise LdapError("a truncated LDAP message")
    tag = buf[i]
    n = buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if k > 4 or i + k > len(buf):
            raise LdapError("an LDAP length that cannot be right")
        n = int.from_bytes(buf[i : i + k], "big")
        i += k
    if i + n > len(buf):
        raise LdapError("an LDAP message shorter than its own length field")
    return tag, buf[i : i + n], i + n


def _message(msgid: int, op: bytes) -> bytes:
    return _tlv(0x30, _int(0x02, msgid) + op)


def bind_request(msgid: int, dn: str, password: str) -> bytes:
    return _message(msgid, _tlv(0x60, _int(0x02, 3) + _octets(0x04, dn) + _octets(0x80, password)))


def search_request(msgid: int, base: str, attribute: str, wanted: list[str], size_limit: int = MAX_ENTRIES) -> bytes:
    body = (_octets(0x04, base) + _int(0x0A, 2) + _int(0x0A, 0) + _int(0x02, size_limit) + _int(0x02, 0)
            + _tlv(0x01, b"\x00") + _octets(0x87, attribute)  # [7] present: (attribute=*)
            + _tlv(0x30, b"".join(_octets(0x04, a) for a in wanted)))
    return _message(msgid, _tlv(0x63, body))


def parse_entry(content: bytes) -> tuple[str, dict[str, list[str]]]:
    """``content`` is the body of a SearchResultEntry: the object name, then the attribute list."""
    _, dn, i = _read_tlv(content, 0)
    _, attrs, _ = _read_tlv(content, i)
    out: dict[str, list[str]] = {}
    j = 0
    while j < len(attrs):
        _, one, j = _read_tlv(attrs, j)
        _, name, k = _read_tlv(one, 0)
        _, values, _ = _read_tlv(one, k)
        vals: list[str] = []
        m = 0
        while m < len(values):
            _, v, m = _read_tlv(values, m)
            if len(v) > MAX_VALUE_BYTES:
                raise LdapError("an attribute value larger than this client accepts")
            vals.append(v.decode("utf-8", "replace"))
        out[name.decode()] = vals
    return dn.decode("utf-8", "replace"), out


def parse_result(op: bytes) -> tuple[int, str]:
    _, code, i = _read_tlv(op, 0)
    _, _matched, i = _read_tlv(op, i)
    _, diagnostic, _ = _read_tlv(op, i)
    return int.from_bytes(code, "big", signed=True), diagnostic.decode("utf-8", "replace")


class LdapClient:
    """One connection, one deadline. ``bind`` then ``search``; nothing is cached between calls."""

    def __init__(self, host: str, port: int, *, timeout: float = DEFAULT_TIMEOUT):
        self.host, self.port = host, int(port)
        self.timeout = float(timeout)
        self._sock: socket.socket | None = None
        self._msgid = 0
        self._deadline = 0.0

    # -- plumbing ---------------------------------------------------------
    def _connect(self) -> socket.socket:
        if self._sock is not None:
            return self._sock
        try:
            self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as exc:
            raise LdapError(f"cannot reach the directory at {self.host}:{self.port}: {type(exc).__name__}: {exc}") from None
        self._deadline = time.time() + self.timeout
        return self._sock

    def _next_id(self) -> int:
        self._msgid += 1
        return self._msgid

    def _send(self, payload: bytes) -> None:
        sock = self._connect()
        try:
            sock.sendall(payload)
        except OSError as exc:
            raise LdapError(f"the directory connection failed while sending: {type(exc).__name__}: {exc}") from None

    def _recv_message(self) -> bytes:
        sock = self._connect()
        head = self._recv_exact(2)
        n = head[1]
        extra = b""
        if n & 0x80:
            k = n & 0x7F
            extra = self._recv_exact(k)
            n = int.from_bytes(extra, "big")
        if n > 8 * 1024 * 1024:
            raise LdapError("the directory sent a message larger than this client accepts")
        return head + extra + self._recv_exact(n)

    def _recv_exact(self, n: int) -> bytes:
        sock = self._connect()
        out = b""
        while len(out) < n:
            remaining = self._deadline - time.time()
            if remaining <= 0:
                raise LdapError("the directory did not answer before the deadline")
            sock.settimeout(min(remaining, self.timeout))
            try:
                chunk = sock.recv(n - len(out))
            except socket.timeout:
                raise LdapError("the directory did not answer before the deadline") from None
            except OSError as exc:
                raise LdapError(f"the directory connection failed while reading: {type(exc).__name__}: {exc}") from None
            if not chunk:
                raise LdapError("the directory closed the connection")
            out += chunk
        return out

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self) -> "LdapClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # -- operations -------------------------------------------------------
    def bind(self, dn: str, password: str) -> None:
        """Simple bind. The credential is used here and nowhere else: it is not stored, returned or logged."""
        self._send(bind_request(self._next_id(), dn, password))
        _, outer, _ = _read_tlv(self._recv_message(), 0)
        _, _msgid, i = _read_tlv(outer, 0)
        tag, op, _ = _read_tlv(outer, i)
        if tag != 0x61:
            raise LdapError("the directory answered a bind with something other than a bind response")
        code, diagnostic = parse_result(op)
        if code != 0:
            raise LdapError(f"the directory refused the bind: resultCode {code}{(' ' + diagnostic) if diagnostic else ''}")

    def search(self, base: str, attribute: str = "objectClass", wanted: tuple[str, ...] = ("cn", "member")) -> list[dict[str, Any]]:
        """Subtree search for entries that have ``attribute``, returning the attributes asked for."""
        self._send(search_request(self._next_id(), base, attribute, list(wanted)))
        entries: list[dict[str, Any]] = []
        while True:
            _, outer, _ = _read_tlv(self._recv_message(), 0)
            _, _msgid, i = _read_tlv(outer, 0)
            tag, op, _ = _read_tlv(outer, i)
            if tag == 0x64:
                if len(entries) >= MAX_ENTRIES:
                    raise LdapError(f"the directory returned more than {MAX_ENTRIES} entries")
                dn, attrs = parse_entry(op)
                entries.append({"dn": dn, **attrs})
            elif tag == 0x65:
                code, diagnostic = parse_result(op)
                if code != 0:
                    raise LdapError(f"the search failed: resultCode {code}{(' ' + diagnostic) if diagnostic else ''}")
                return entries
            elif tag == 0x73:  # a referral: this client does not follow them, and says so rather than guessing
                raise LdapError("the directory returned a referral; referrals are not followed by this client")
            else:
                raise LdapError(f"the directory sent an unexpected message (tag {tag:#x})")
