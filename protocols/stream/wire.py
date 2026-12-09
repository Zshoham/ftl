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

from bisect import bisect_right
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


class CapturedRecords:
    """Where each record of one captured session's record stream lies, learned by replaying it.

    A goodput decoder feeds the stream bytes it recovers from a capture, in
    stream order, and then asks which file content a stream range carries.
    A stream that stops parsing as records is not one the decoder understands:
    it stops being placed, and ``parsed`` stops growing.
    """

    def __init__(self):
        self._parser: RecordParser | None = RecordParser()
        self._starts: list[int] = []                    # stream offset of each record header
        self._records: list[tuple[int, int, str]] = []  # (content start, size, path)
        self.parsed = 0                                 # stream bytes replayed so far

    @property
    def placing(self) -> bool:
        """Whether the stream still parses, so its next bytes can be fed."""
        return self._parser is not None

    def feed(self, chunk) -> None:
        """Replay the next ``chunk`` of stream bytes; requires ``placing``."""
        self.parsed += len(chunk)
        try:
            for event in self._parser.feed(chunk):
                if event[0] == "open":
                    path, size = event[1], event[2]
                    content = self._parser.offset
                    self._starts.append(content - RECORD_HEADER.size - len(path.encode("utf-8")))
                    self._records.append((content, size, path))
        except WireError:
            self._parser = None

    def ranges(self, session: int, start: int, end: int) -> list:
        """Content byte ranges of stream bytes ``[start, end)``, one per file, record headers excluded.

        Each range is ``((session, record index), low, high, path)``. A range
        that carries only an empty file's header yields an empty range, which
        still marks the file's first packet.
        """
        ranges = []
        index = max(0, bisect_right(self._starts, start) - 1)
        while index < len(self._records) and self._starts[index] < end:
            content, size, path = self._records[index]
            if content + size > start or (size == 0 and self._starts[index] >= start):
                low = min(max(start, content) - content, size)
                ranges.append(((session, index), low, max(low, min(end, content + size) - content), path))
            index += 1
        return ranges


__all__ = [
    "CapturedRecords", "DATA", "DONE", "DONE_BODY", "ENVELOPE", "ERROR", "FLAG_FSYNC", "Framing", "IP_UDP_BYTES",
    "MAX_DATAGRAM", "RECORD_HEADER", "REPORT", "RecordParser", "SETUP", "TAG_BYTES", "WireError", "link_bytes",
    "load_key", "record_header",
]
