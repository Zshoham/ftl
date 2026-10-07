"""BSR version 1 authenticated datagrams. Integrity/authentication, NOT encryption.

All integers are network byte order. Envelope: magic(4), version(1), kind(1),
random session ID(16), body, HMAC-SHA256 truncated to 16 bytes. DATA body has
four uint64s (sequence, file ID, virtual file size, offset) then actual bytes.
Range reports have uint64 next-contiguous ID, uint16 range count, and inclusive
uint64 range pairs; single ACKs carry one uint64 sequence. Other bodies are
bounded JSON objects. IPv4/UDP adds 28 bytes to pacing/accounting, not to the
encoded datagram. Frames never exceed 1400 bytes.
"""
from dataclasses import dataclass
import hmac
import json
from pathlib import Path
import struct

from protocols.reliable import AckFrame, BatchAck, DataFrame

HELLO, WELCOME, DATA, ACK, COMMITTED, RETIRED, FIN, FIN_ACK, ERROR, PING, PONG, SINGLE_ACK = range(1, 13)
MAX_DATAGRAM = 1400
ENVELOPE = struct.Struct("!4sBB16s")
DATA_HEADER = struct.Struct("!QQQQ")
REPORT_HEADER = struct.Struct("!QH")
PAIR = struct.Struct("!QQ")
SINGLE_ACK_BODY = struct.Struct("!Q")
TAG_BYTES = 16
IP_UDP_BYTES = 28
REPORTS = (ACK, COMMITTED, RETIRED)


class WireError(ValueError):
    """Unusable or unauthenticated datagram."""


@dataclass(frozen=True, slots=True)
class Message:
    session: bytes
    kind: int
    payload: object
    body: bytes = b""


def load_key(path):
    try:
        text = Path(path).read_text(encoding="ascii").strip()
        if len(text) != 64:
            raise ValueError("expected 64 hex digits")
        key = bytes.fromhex(text)
        if len(key) != 32:
            raise ValueError("expected 32 bytes")
        return key
    except (ValueError, UnicodeError) as exc:
        raise WireError("key file must contain exactly 64 hexadecimal digits") from exc


def _check_report(report):
    if type(report) is not BatchAck or not isinstance(report.prefix, int) or isinstance(report.prefix, bool):
        raise WireError("invalid report")
    if not 0 <= report.prefix < 2**64 or len(report.ranges) > 64:
        raise WireError("report bounds exceeded")
    previous = report.prefix - 1
    for start, end in report.ranges:
        if any(isinstance(n, bool) or not isinstance(n, int) for n in (start, end)):
            raise WireError("invalid range")
        if not report.prefix <= start <= end < 2**64 or start <= previous:
            raise WireError("overlapping or unordered report")
        previous = end


def encode(session, kind, payload, key, body=b""):
    if len(session) != 16 or len(key) != 32 or kind not in range(1, 13):
        raise WireError("invalid envelope")
    try:
        if kind == DATA:
            if type(payload) is not DataFrame or len(body) != payload.payload_bytes or not body:
                raise WireError("invalid DATA body")
            if payload.offset + len(body) > payload.file_bytes:
                raise WireError("DATA exceeds file")
            contents = DATA_HEADER.pack(payload.sequence, payload.file_id, payload.file_bytes, payload.offset) + body
        elif kind in REPORTS:
            _check_report(payload)
            contents = REPORT_HEADER.pack(payload.prefix, len(payload.ranges)) + b"".join(PAIR.pack(*r) for r in payload.ranges)
        elif kind == SINGLE_ACK:
            if type(payload) is not AckFrame or isinstance(payload.sequence, bool):
                raise WireError("invalid single ACK")
            contents = SINGLE_ACK_BODY.pack(payload.sequence)
        else:
            if not isinstance(payload, dict) or body:
                raise WireError("control must be a JSON object")
            contents = json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")
        unsigned = ENVELOPE.pack(b"BSR1", 1, kind, session) + contents
    except (TypeError, ValueError, struct.error, OverflowError) as exc:
        raise WireError(str(exc)) from exc
    if len(unsigned) + TAG_BYTES > MAX_DATAGRAM:
        raise WireError("datagram exceeds 1400 bytes")
    return unsigned + hmac.digest(key, unsigned, "sha256")[:TAG_BYTES]


def decode(datagram, key):
    if not ENVELOPE.size + TAG_BYTES <= len(datagram) <= MAX_DATAGRAM or len(key) != 32:
        raise WireError("invalid datagram length")
    unsigned, tag = datagram[:-TAG_BYTES], datagram[-TAG_BYTES:]
    if not hmac.compare_digest(tag, hmac.digest(key, unsigned, "sha256")[:TAG_BYTES]):
        raise WireError("authentication failed")
    magic, version, kind, session = ENVELOPE.unpack_from(unsigned)
    if magic != b"BSR1" or version != 1 or kind not in range(1, 13):
        raise WireError("unsupported envelope")
    contents = unsigned[ENVELOPE.size:]
    try:
        if kind == DATA:
            if len(contents) <= DATA_HEADER.size:
                raise WireError("empty DATA")
            seq, file_id, total, offset = DATA_HEADER.unpack_from(contents)
            body = contents[DATA_HEADER.size:]
            if not total or offset + len(body) > total:
                raise WireError("DATA exceeds file")
            return Message(session, kind, DataFrame(seq, file_id, total, offset, len(body)), body)
        if kind in REPORTS:
            prefix, count = REPORT_HEADER.unpack_from(contents)
            if len(contents) != REPORT_HEADER.size + count * PAIR.size:
                raise WireError("incorrect report length")
            ranges = tuple(PAIR.unpack_from(contents, REPORT_HEADER.size + i * PAIR.size) for i in range(count))
            report = BatchAck(prefix, ranges)
            _check_report(report)
            return Message(session, kind, report)
        if kind == SINGLE_ACK:
            if len(contents) != SINGLE_ACK_BODY.size:
                raise WireError("incorrect single ACK length")
            return Message(session, kind, AckFrame(SINGLE_ACK_BODY.unpack(contents)[0]))
        payload = json.loads(contents.decode("utf-8"), parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
        if not isinstance(payload, dict):
            raise WireError("control must be an object")
        return Message(session, kind, payload)
    except (ValueError, TypeError, UnicodeError, struct.error, RecursionError) as exc:
        raise WireError(str(exc)) from exc


def frame_size(payload, nominal_wire_bytes):
    if isinstance(payload, DataFrame):
        content = DATA_HEADER.size + payload.payload_bytes
    elif isinstance(payload, BatchAck):
        content = REPORT_HEADER.size + PAIR.size * len(payload.ranges)
    elif isinstance(payload, AckFrame):
        content = SINGLE_ACK_BODY.size
    else:
        raise WireError("unsupported engine frame")
    return ENVELOPE.size + content + TAG_BYTES + IP_UDP_BYTES


class CapturedFiles:
    """Goodput decoder for captured BSR datagrams (see :mod:`ftlbench.reporting.goodput`).

    Only DATA bodies carry file bytes. Each file's virtual byte space starts with
    a manifest (a uint32 length, then JSON naming the file's path); those header
    bytes are excluded, so ranges are offsets into the file's contents and the
    manifest names the file. The envelope and DATA header are cleartext, so no
    key is needed; the lab link carries only the trial's own traffic, so tags
    are not checked. Decode the sender's capture first: it holds every file's
    first frame, and with it the manifest, even when the link dropped it.
    """

    def __init__(self):
        self.manifests = {}

    def __call__(self, segment):
        payload = segment.payload
        if segment.transport != 17 or len(payload) <= ENVELOPE.size + DATA_HEADER.size + TAG_BYTES:
            return None
        magic, version, kind, session = ENVELOPE.unpack_from(payload)
        if magic != b"BSR1" or version != 1 or kind != DATA:
            return None
        _sequence, file_id, _total, offset = DATA_HEADER.unpack_from(payload, ENVELOPE.size)
        body = payload[ENVELOPE.size + DATA_HEADER.size:-TAG_BYTES]
        stream = (session, file_id)
        if offset == 0 and stream not in self.manifests and len(body) >= 4:
            header = 4 + int.from_bytes(body[:4], "big")
            path = None
            if len(body) >= header:
                try:
                    path = json.loads(body[4:header].decode("utf-8")).get("path")
                except (ValueError, UnicodeError, AttributeError):
                    path = None
            self.manifests[stream] = (header, path if isinstance(path, str) else None)
        header, path = self.manifests.get(stream, (0, None))
        start = max(offset, header) - header
        return stream, start, max(start, offset + len(body) - header), path
