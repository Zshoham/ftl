"""Datagram framing and the record stream shared by every paced-stream protocol.

Every datagram is ``envelope | body | tag``: the envelope is the protocol's
two-byte magic, a kind byte and the 64-bit session; the tag is the first 16
bytes of HMAC-SHA256 over everything before it under the pre-shared key.
Datagrams are authenticated, NOT encrypted. The session ID holds the sender's
start time in its upper 32 bits.

A session carries one record stream: every file in order, each as a record
``size:u64 | path_length:u16 | path | contents``. Protocols differ in how they
cut the stream into datagrams and repair it, not in this framing.
"""
from __future__ import annotations

from collections.abc import Iterator
import hmac
import struct
from typing import Any

SETUP, DATA, REPORT, DONE, ERROR = range(1, 6)
ENVELOPE = struct.Struct("!2sBQ")
TAG_BYTES = 16
IP_UDP_BYTES = 28
_FRAGMENT_BYTES = 1480        # IPv4 payload per fragment on a 1500-byte MTU
_FRAME_HEADERS = 20 + 14      # IPv4 and Ethernet headers of every fragment
DONE_BODY = struct.Struct("!I")         # packet or block count
RECORD_HEADER = struct.Struct("!QH")    # file size, path length
FLAG_FSYNC = 1
# Largest body that keeps a datagram within one IPv4 UDP payload.
MAX_DATAGRAM = 65507
MAX_PATH_BYTES = 4096


class WireError(ValueError):
    """Unusable or unauthenticated datagram."""


def load_key(path) -> bytes:
    try:
        text = open(path, encoding="ascii").read().strip()
        key = bytes.fromhex(text)
    except (OSError, ValueError, UnicodeError) as exc:
        raise WireError("key file must contain exactly 64 hexadecimal digits") from exc
    if len(key) != 32:
        raise WireError("key file must contain exactly 64 hexadecimal digits")
    return key


def link_bytes(datagram_bytes: int) -> int:
    """Ethernet frame bytes a UDP datagram occupies on a 1500-byte-MTU IPv4 link, fragments included."""
    ip_payload = datagram_bytes + 8
    return ip_payload + -(-ip_payload // _FRAGMENT_BYTES) * _FRAME_HEADERS


class Framing:
    """The authenticated envelope of one protocol, told apart from the others by its ``magic``."""

    def __init__(self, magic: bytes):
        self.magic = magic

    def seal(self, key: bytes, kind: int, session: int, body: bytes) -> bytes:
        unsigned = ENVELOPE.pack(self.magic, kind, session) + body
        return unsigned + hmac.digest(key, unsigned, "sha256")[:TAG_BYTES]

    def open(self, key: bytes, datagram: bytes) -> tuple[int, int, memoryview]:
        """Return ``(kind, session, body)`` of an authentic datagram."""
        if len(datagram) < ENVELOPE.size + TAG_BYTES:
            raise WireError("short datagram")
        view = memoryview(datagram)
        if not hmac.compare_digest(view[-TAG_BYTES:], hmac.digest(key, view[:-TAG_BYTES], "sha256")[:TAG_BYTES]):
            raise WireError("authentication failed")
        magic, kind, session = ENVELOPE.unpack_from(datagram)
        if magic != self.magic or not SETUP <= kind <= ERROR:
            raise WireError("unsupported envelope")
        return kind, session, view[ENVELOPE.size:-TAG_BYTES]


def record_header(relative: str, size: int) -> bytes:
    path = relative.encode("utf-8")
    if not path or len(path) > MAX_PATH_BYTES:
        raise WireError("invalid path length")
    return RECORD_HEADER.pack(size, len(path)) + path


class RecordParser:
    """Incremental parser of the in-order record stream.

    ``feed`` yields ``("open", path, size)``, ``("data", bytes)`` and
    ``("close",)`` events; ``offset`` is the stream position consumed so far,
    so during an ``open`` event it is where the record's contents start.
    ``idle`` is true between records.
    """

    def __init__(self):
        self.header = bytearray()
        self.remaining = None
        self.offset = 0

    @property
    def idle(self) -> bool:
        return self.remaining is None and not self.header

    def feed(self, chunk) -> Iterator[tuple[Any, ...]]:
        view = memoryview(chunk)
        while view:
            if self.remaining is None:
                need = RECORD_HEADER.size
                if len(self.header) >= RECORD_HEADER.size:
                    need += RECORD_HEADER.unpack_from(self.header)[1]
                take = min(need - len(self.header), len(view))
                self.header += view[:take]
                view = view[take:]
                self.offset += take
                if len(self.header) < need:
                    continue
                if need == RECORD_HEADER.size:
                    length = RECORD_HEADER.unpack_from(self.header)[1]
                    if not 0 < length <= MAX_PATH_BYTES:
                        raise WireError("invalid record path length")
                    continue
                size = RECORD_HEADER.unpack_from(self.header)[0]
                try:
                    path = bytes(self.header[RECORD_HEADER.size:]).decode("utf-8")
                except UnicodeError as exc:
                    raise WireError("record path is not UTF-8") from exc
                self.header.clear()
                self.remaining = size
                yield ("open", path, size)
                if size == 0:
                    self.remaining = None
                    yield ("close",)
                continue
            take = min(self.remaining, len(view))
            self.offset += take
            self.remaining -= take
            yield ("data", view[:take])
            view = view[take:]
            if self.remaining == 0:
                self.remaining = None
                yield ("close",)


__all__ = [
    "DATA", "DONE", "DONE_BODY", "ENVELOPE", "ERROR", "FLAG_FSYNC", "Framing", "IP_UDP_BYTES", "MAX_DATAGRAM",
    "RECORD_HEADER", "REPORT", "RecordParser", "SETUP", "TAG_BYTES", "WireError", "link_bytes", "load_key",
    "record_header",
]
