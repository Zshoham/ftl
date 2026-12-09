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
    CapturedRecords,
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
    stream: CapturedRecords = field(default_factory=CapturedRecords)


class CapturedFiles:
    """Goodput decoder for captured Sprint datagrams (see :mod:`ftlbench.reporting.goodput`).

    The sender's capture holds every first transmission in sequence order, so
    replaying it through :class:`CapturedRecords` recovers where each record's
    header and contents lie in the stream. Each DATA datagram then maps to the
    content byte ranges of the files it carries.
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
        if sequence == len(layout.offsets) and layout.stream.placing:
            layout.offsets.append(layout.stream.parsed)
            layout.stream.feed(body)
        if sequence >= len(layout.offsets):
            return None
        start = layout.offsets[sequence]
        return layout.stream.ranges(session, start, start + len(body))


__all__ = [
    "CapturedFiles", "DATA", "DATA_HEADER", "DONE", "DONE_BODY", "ENVELOPE", "ERROR", "FLAG_FSYNC", "FLAG_OPEN", "FRAMING",
    "IP_UDP_BYTES", "MAX_PAYLOAD", "MAX_REPORT_RANGES", "RECORD_HEADER", "REPORT",
    "RecordParser", "SETUP", "SETUP_BODY", "TAG_BYTES", "WireError", "decode_report", "encode_report",
    "link_bytes", "load_key", "record_header",
]
