"""Sprint version 1 datagrams and the file stream they carry.

Datagrams use the paced-stream framing of :mod:`protocols.stream.wire` under the
magic ``S1``, and carry its record stream cut into numbered packets. Forward
datagrams carry a transmission number ``tx`` that grows with every send,
including repairs, so the receiver's largest seen ``tx`` tells the sender
exactly which older transmissions were lost on an order-preserving path.

SETUP's packet count is final unless FLAG_OPEN is set. An open stream may
append packets (including short packets) and publishes completed records
immediately; a later SETUP without FLAG_OPEN seals its final count. SETUP
transmission numbers order updates, so old probes cannot reopen a stream.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
import struct

from protocols.stream.wire import (
    DATA,
    DONE,
    DONE_BODY,
    ENVELOPE,
    ERROR,
    FLAG_FSYNC,
    IP_UDP_BYTES,
    MAX_DATAGRAM,
    RECORD_HEADER,
    REPORT,
    SETUP,
    TAG_BYTES,
    Framing,
    RecordParser,
    WireError,
    link_bytes,
    load_key,
    record_header,
)

MAGIC = b"S1"
SETUP_BODY = struct.Struct("!IIHB")     # tx, packet count, ack interval ms, flags
DATA_HEADER = struct.Struct("!II")      # tx, sequence
REPORT_HEADER = struct.Struct("!IIH")   # largest tx seen, cumulative sequence, range count
RANGE = struct.Struct("!II")            # missing [first, end)
FLAG_OPEN = 2
MAX_PAYLOAD = MAX_DATAGRAM - ENVELOPE.size - DATA_HEADER.size - TAG_BYTES
MAX_REPORT_RANGES = 64

FRAMING = Framing(MAGIC)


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
    "CapturedFiles", "DATA", "DATA_HEADER", "DONE", "DONE_BODY", "ENVELOPE", "ERROR", "FLAG_FSYNC", "FLAG_OPEN", "FRAMING",
    "IP_UDP_BYTES", "MAX_PAYLOAD", "MAX_REPORT_RANGES", "RECORD_HEADER", "REPORT",
    "RecordParser", "SETUP", "SETUP_BODY", "TAG_BYTES", "WireError", "decode_report", "encode_report",
    "link_bytes", "load_key", "record_header",
]
