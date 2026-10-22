"""Sprint version 1 datagrams and the file stream they carry.

Every datagram is ``envelope | body | tag``: the envelope is the magic ``S1``,
a kind byte and the 64-bit session; the tag is the first 16 bytes of
HMAC-SHA256 over everything before it under the pre-shared key. Datagrams are
authenticated, NOT encrypted.

A session sends one logical byte stream cut into numbered packets. The stream
is every file in order, each as a record ``size:u64 | path_length:u16 | path |
contents``. Forward datagrams carry a transmission number ``tx`` that grows with
every send, including repairs, so the receiver's largest seen ``tx`` tells the
sender exactly which older transmissions were lost on an order-preserving path.

SETUP's packet count is final unless FLAG_OPEN is set. An open stream may
append packets (including short packets) and publishes completed records
immediately; a later SETUP without FLAG_OPEN seals its final count. SETUP
transmission numbers order updates, so old probes cannot reopen a stream.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
import hmac
import struct
from typing import Any, Iterator

MAGIC = b"S1"
SETUP, DATA, REPORT, DONE, ERROR = range(1, 6)
ENVELOPE = struct.Struct("!2sBQ")
TAG_BYTES = 16
IP_UDP_BYTES = 28
_FRAGMENT_BYTES = 1480        # IPv4 payload per fragment on a 1500-byte MTU
_FRAME_HEADERS = 20 + 14      # IPv4 and Ethernet headers of every fragment
SETUP_BODY = struct.Struct("!IIHB")     # tx, packet count, ack interval ms, flags
DATA_HEADER = struct.Struct("!II")      # tx, sequence
REPORT_HEADER = struct.Struct("!IIH")   # largest tx seen, cumulative sequence, range count
RANGE = struct.Struct("!II")            # missing [first, end)
DONE_BODY = struct.Struct("!I")         # packet count
RECORD_HEADER = struct.Struct("!QH")    # file size, path length
FLAG_FSYNC = 1
FLAG_OPEN = 2
# Largest body that keeps a datagram within one IPv4 UDP payload.
MAX_DATAGRAM = 65507
MAX_PAYLOAD = MAX_DATAGRAM - ENVELOPE.size - DATA_HEADER.size - TAG_BYTES
MAX_REPORT_RANGES = 64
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


def seal(key: bytes, kind: int, session: int, body: bytes) -> bytes:
    unsigned = ENVELOPE.pack(MAGIC, kind, session) + body
    return unsigned + hmac.digest(key, unsigned, "sha256")[:TAG_BYTES]


def open_datagram(key: bytes, datagram: bytes) -> tuple[int, int, memoryview]:
    """Return ``(kind, session, body)`` of an authentic datagram."""
    if len(datagram) < ENVELOPE.size + TAG_BYTES:
        raise WireError("short datagram")
    view = memoryview(datagram)
    if not hmac.compare_digest(view[-TAG_BYTES:], hmac.digest(key, view[:-TAG_BYTES], "sha256")[:TAG_BYTES]):
        raise WireError("authentication failed")
    magic, kind, session = ENVELOPE.unpack_from(datagram)
    if magic != MAGIC or not SETUP <= kind <= ERROR:
        raise WireError("unsupported envelope")
    return kind, session, view[ENVELOPE.size:-TAG_BYTES]


def link_bytes(datagram_bytes: int) -> int:
    """Ethernet frame bytes a UDP datagram occupies on a 1500-byte-MTU IPv4 link, fragments included."""
    ip_payload = datagram_bytes + 8
    return ip_payload + -(-ip_payload // _FRAGMENT_BYTES) * _FRAME_HEADERS


def encode_report(largest_tx: int, cumulative: int, ranges) -> bytes:
    return REPORT_HEADER.pack(largest_tx, cumulative, len(ranges)) + b"".join(RANGE.pack(*item) for item in ranges)


def decode_report(body) -> tuple[int, int, list[tuple[int, int]]]:
    if len(body) < REPORT_HEADER.size:
        raise WireError("short report")
    largest_tx, cumulative, count = REPORT_HEADER.unpack_from(body)
    if count > MAX_REPORT_RANGES or len(body) != REPORT_HEADER.size + count * RANGE.size:
        raise WireError("incorrect report length")
    ranges = [RANGE.unpack_from(body, REPORT_HEADER.size + index * RANGE.size) for index in range(count)]
    previous = cumulative
    for first, end in ranges:
        if not previous <= first < end:
            raise WireError("report ranges must be ascending and disjoint")
        previous = end
    return largest_tx, cumulative, ranges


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


@dataclass(slots=True)
class _Layout:
    offsets: list = field(default_factory=list)   # stream offset of each sequence
    starts: list = field(default_factory=list)    # stream offset of each record header
    records: list = field(default_factory=list)   # (content start, size, path)
    parser: RecordParser | None = field(default_factory=RecordParser)


class CapturedFiles:
    """Goodput decoder for captured Sprint datagrams (see :mod:`ftlbench.reporting.goodput`).

    The sender's capture holds every first transmission in sequence order, so
    replaying it through a :class:`RecordParser` recovers where each record's
    header and contents lie in the stream. Each DATA datagram then maps to the
    content byte ranges of the files it carries, one stream per file, with
    record headers excluded; a datagram that carries only an empty file's
    header yields an empty range that still marks the file's first packet.
    Envelopes are cleartext, so no key is needed; the lab link carries only the
    trial's own traffic, so tags are not checked. Decode the sender's capture
    first.
    """

    def __init__(self):
        self.sessions: dict[int, _Layout] = {}

    def __call__(self, segment):
        payload = segment.payload
        if segment.transport != 17 or len(payload) < ENVELOPE.size + DATA_HEADER.size + TAG_BYTES:
            return None
        magic, kind, session = ENVELOPE.unpack_from(payload)
        if magic != MAGIC or kind != DATA:
            return None
        sequence = DATA_HEADER.unpack_from(payload, ENVELOPE.size)[1]
        body = payload[ENVELOPE.size + DATA_HEADER.size:-TAG_BYTES]
        layout = self.sessions.setdefault(session, _Layout())
        if sequence == len(layout.offsets) and layout.parser is not None:
            layout.offsets.append(layout.parser.offset)
            try:
                for event in layout.parser.feed(body):
                    if event[0] == "open":
                        path, size = event[1], event[2]
                        content = layout.parser.offset
                        layout.starts.append(content - RECORD_HEADER.size - len(path.encode("utf-8")))
                        layout.records.append((content, size, path))
            except WireError:
                layout.parser = None  # Not a stream this decoder understands; stop placing it.
        if sequence >= len(layout.offsets):
            return None
        start = layout.offsets[sequence]
        end = start + len(body)
        ranges = []
        index = max(0, bisect_right(layout.starts, start) - 1)
        while index < len(layout.records) and layout.starts[index] < end:
            content, size, path = layout.records[index]
            if content + size > start or (size == 0 and layout.starts[index] >= start):
                low = min(max(start, content) - content, size)
                ranges.append(((session, index), low, max(low, min(end, content + size) - content), path))
            index += 1
        return ranges


__all__ = [
    "CapturedFiles", "DATA", "DATA_HEADER", "DONE", "DONE_BODY", "ENVELOPE", "ERROR", "FLAG_FSYNC", "FLAG_OPEN",
    "IP_UDP_BYTES", "MAX_PAYLOAD", "MAX_REPORT_RANGES", "RECORD_HEADER", "REPORT",
    "RecordParser", "SETUP", "SETUP_BODY", "TAG_BYTES", "WireError", "decode_report", "encode_report",
    "link_bytes", "load_key", "open_datagram", "record_header", "seal",
]
