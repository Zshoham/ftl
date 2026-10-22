"""RaptorQ transfer version 1 datagrams, block layout and capture decoder.

Every datagram is ``envelope | body | tag``: the envelope is the magic ``Q1``,
a kind byte and the 64-bit session; the tag is the first 16 bytes of
HMAC-SHA256 over everything before it under the pre-shared key. Datagrams are
authenticated, NOT encrypted.

The session carries Sprint's record stream (every file in order as
``size:u64 | path_length:u16 | path | contents``, see
:mod:`protocols.sprint.wire`). The stream is cut into ``T``-byte symbols and
the symbols are partitioned into source blocks of at most ``max_block_symbols``
as RFC 6330 section 4.4.1.2 partitions them: the first blocks get one symbol
more than the rest. Each block is one RaptorQ object (one source block, no
sub-blocks), so encoding symbol ``esi < K`` is stream bytes
``[start + esi*T, start + (esi+1)*T)`` and higher ESIs are repair symbols. A
block's last source symbol travels without its zero padding.

``DATA`` bodies are ``tx:u32 | block:u32 | sbn:u8 (0) | esi:u24 | symbol``: the
last five fields are the RFC 6330 packet the RaptorQ decoder consumes. ``tx``
grows with every forward datagram, so the receiver's largest seen ``tx`` tells
the sender which older transmissions were lost on an order-preserving path.

Streaming sessions set ``FLAG_STREAM`` in SETUP. Its length field is then the
currently announced block count, not the byte length; ``FLAG_FINAL`` seals
that count only when the producer is closed. Each ready arrival batch adds
independently partitioned blocks without changing prior block boundaries.
Streaming DATA uses ``tx:u32 | block:u32 | start:u64 | length:u32`` before the
RFC packet, so lost announcements do not hide a block's coding layout.
DONE retains the final block count and is sent only after all records publish.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
import hmac
import struct

from protocols.sprint.wire import (
    IP_UDP_BYTES,
    RECORD_HEADER,
    RecordParser,
    WireError,
    link_bytes,
    load_key,
    record_header,
)

MAGIC = b"Q1"
SETUP, DATA, REPORT, DONE, ERROR = range(1, 6)
ENVELOPE = struct.Struct("!2sBQ")
TAG_BYTES = 16
# tx, stream length (streaming: announced block count), symbol bytes, max block symbols, ack interval ms, flags
SETUP_BODY = struct.Struct("!IQHHHB")
DATA_HEADER = struct.Struct("!II")        # tx, block
STREAM_DATA_HEADER = struct.Struct("!IIQI")  # tx, block, stream start, block length
PAYLOAD_ID = struct.Struct("!I")          # sbn:u8 (always 0) | esi:u24
# largest tx seen, forward datagrams received, decoded block prefix, entry count
REPORT_HEADER = struct.Struct("!IIIH")
ENTRY = struct.Struct("!IH")              # block, symbols still needed
DONE_BODY = struct.Struct("!I")           # block count
FLAG_FSYNC = 1
FLAG_STREAM = 2
FLAG_FINAL = 4
ALIGNMENT = 8                             # RaptorQ symbol alignment of the codec
MAX_DATAGRAM = 65507
DATA_OVERHEAD = ENVELOPE.size + DATA_HEADER.size + PAYLOAD_ID.size + TAG_BYTES
MAX_SYMBOL = (MAX_DATAGRAM - DATA_OVERHEAD) // ALIGNMENT * ALIGNMENT
# Largest single-frame symbol: a 1500-byte MTU leaves 1472 UDP payload bytes.
FRAME_SYMBOL = (1472 - DATA_OVERHEAD) // ALIGNMENT * ALIGNMENT
MAX_BLOCK_SYMBOLS = 56403                 # RFC 6330 K'_max
MAX_ESI = (1 << 24) - 1
# The codec splits blocks larger than its working memory into sub-blocks,
# which would break the systematic stream mapping; stay well below it.
MAX_BLOCK_BYTES = 8 * 1024 * 1024
MAX_REPORT_ENTRIES = 64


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


@dataclass(frozen=True, slots=True)
class Block:
    start: int     # stream offset of its first byte
    length: int    # stream bytes
    symbols: int   # source symbols K


def partition(stream_length: int, symbol_bytes: int, max_block_symbols: int) -> list[Block]:
    """The source blocks of a stream (RFC 6330 section 4.4.1.2, one block per object)."""
    total = -(-stream_length // symbol_bytes)
    if total == 0:
        return []
    count = -(-total // max_block_symbols)
    large, small = -(-total // count), total // count
    large_count = total - small * count
    blocks, start = [], 0
    for index in range(count):
        symbols = large if index < large_count else small
        length = min(symbols * symbol_bytes, stream_length - start)
        blocks.append(Block(start, length, symbols))
        start += length
    return blocks


def encode_report(largest_tx: int, received: int, prefix: int, entries) -> bytes:
    return (REPORT_HEADER.pack(largest_tx, received, prefix, len(entries))
            + b"".join(ENTRY.pack(*entry) for entry in entries))


def decode_report(body) -> tuple[int, int, int, list[tuple[int, int]]]:
    if len(body) < REPORT_HEADER.size:
        raise WireError("short report")
    largest_tx, received, prefix, count = REPORT_HEADER.unpack_from(body)
    if count > MAX_REPORT_ENTRIES or len(body) != REPORT_HEADER.size + count * ENTRY.size:
        raise WireError("incorrect report length")
    entries = [ENTRY.unpack_from(body, REPORT_HEADER.size + index * ENTRY.size) for index in range(count)]
    previous = prefix - 1
    for block, _needed in entries:
        if block <= previous:
            raise WireError("report blocks must be ascending and beyond the prefix")
        previous = block
    return largest_tx, received, prefix, entries


@dataclass(slots=True)
class _Layout:
    blocks: list | None = None
    symbol_bytes: int = 0
    starts: list = field(default_factory=list)    # stream offset of each record header
    records: list = field(default_factory=list)   # (content start, size, path)
    parser: RecordParser | None = field(default_factory=RecordParser)
    parsed_to: int = 0                            # stream offset the parser has consumed
    last_tx: int = 0
    streaming: bool = False
    seen: dict = field(default_factory=dict)      # block -> distinct ESIs seen in this capture


class CapturedFiles:
    """Goodput decoder for captured RaptorQ datagrams (see :mod:`ftlbench.reporting.goodput`).

    A fountain-coded symbol carries no particular stream bytes: any ``K``
    distinct symbols of a block rebuild it. So the ``n``-th distinct symbol of
    a block to reach a capture point counts as the ``n``-th symbol of the
    block's stream bytes, while ``n < K``; later symbols carry nothing new and
    map onto bytes the block already has (symbol ``n mod K``), so they count
    as duplicates. Goodput therefore measures decoding progress, and a lost
    source symbol's bytes are credited to whichever symbol replaces it.

    The sender's capture holds the ``SETUP`` (block layout) and every source
    symbol in stream order, which a :class:`RecordParser` turns into the
    record layout. ``tx`` restarting marks the switch to the receiver's
    capture, which resets the per-block counts. Envelopes are cleartext, so no
    key is needed; the lab link carries only the trial's own traffic, so tags
    are not checked. Decode the sender's capture first.
    """

    def __init__(self):
        self.sessions: dict[int, _Layout] = {}

    def __call__(self, segment):
        payload = segment.payload
        if segment.transport != 17 or len(payload) < ENVELOPE.size + DATA_HEADER.size + TAG_BYTES:
            return None
        magic, kind, session = ENVELOPE.unpack_from(payload)
        if magic != MAGIC or kind not in (SETUP, DATA):
            return None
        layout = self.sessions.setdefault(session, _Layout())
        tx = DATA_HEADER.unpack_from(payload, ENVELOPE.size)[0]
        if tx <= layout.last_tx:
            layout.seen.clear()  # The receiver's capture starts over from the first datagram.
        layout.last_tx = tx
        if kind == SETUP:
            if len(payload) == ENVELOPE.size + SETUP_BODY.size + TAG_BYTES:
                _tx, length, symbol_bytes, max_symbols, _ack, flags = SETUP_BODY.unpack_from(payload, ENVELOPE.size)
                if symbol_bytes and max_symbols:
                    layout.streaming = bool(flags & FLAG_STREAM)
                    if layout.blocks is None:
                        layout.blocks = [] if layout.streaming else partition(length, symbol_bytes, max_symbols)
                    layout.symbol_bytes = symbol_bytes
            return None
        if layout.blocks is None or len(payload) < ENVELOPE.size + DATA_HEADER.size + PAYLOAD_ID.size + TAG_BYTES:
            return None
        header = STREAM_DATA_HEADER if layout.streaming else DATA_HEADER
        if len(payload) < ENVELOPE.size + header.size + PAYLOAD_ID.size + TAG_BYTES:
            return None
        values = header.unpack_from(payload, ENVELOPE.size)
        block_index = values[1]
        if layout.streaming:
            _, _, start, length = values
            if not length:
                return None
            while len(layout.blocks) <= block_index:
                layout.blocks.append(None)
            layout.blocks[block_index] = Block(start, length, -(-length // layout.symbol_bytes))
        if block_index >= len(layout.blocks) or layout.blocks[block_index] is None:
            return None
        block = layout.blocks[block_index]
        esi = PAYLOAD_ID.unpack_from(payload, ENVELOPE.size + header.size)[0] & MAX_ESI
        size = layout.symbol_bytes
        if esi < block.symbols and block.start + esi * size == layout.parsed_to and layout.parser is not None:
            symbol = payload[ENVELOPE.size + header.size + PAYLOAD_ID.size:-TAG_BYTES]
            layout.parsed_to += len(symbol)
            try:
                for event in layout.parser.feed(symbol):
                    if event[0] == "open":
                        path, file_size = event[1], event[2]
                        content = layout.parser.offset
                        layout.starts.append(content - RECORD_HEADER.size - len(path.encode("utf-8")))
                        layout.records.append((content, file_size, path))
            except WireError:
                layout.parser = None  # Not a stream this decoder understands; stop placing it.
        seen = layout.seen.setdefault(block_index, {})
        rank = seen.get(esi)
        if rank is None:
            # A symbol beyond K replaces nothing: it repeats bytes the block already has.
            rank = seen[esi] = len(seen) % block.symbols
        start = block.start + rank * size
        end = min(start + size, block.start + block.length)
        if end > layout.parsed_to:
            return None  # Beyond the stream layout learned so far.
        ranges = []
        index = max(0, bisect_right(layout.starts, start) - 1)
        while index < len(layout.records) and layout.starts[index] < end:
            content, file_size, path = layout.records[index]
            if content + file_size > start or (file_size == 0 and layout.starts[index] >= start):
                low = min(max(start, content) - content, file_size)
                ranges.append(((session, index), low, max(low, min(end, content + file_size) - content), path))
            index += 1
        return ranges


__all__ = [
    "ALIGNMENT", "Block", "CapturedFiles", "DATA", "DATA_HEADER", "DATA_OVERHEAD", "DONE", "DONE_BODY", "ENTRY",
    "ENVELOPE", "ERROR", "FLAG_FSYNC", "FLAG_STREAM", "FLAG_FINAL", "STREAM_DATA_HEADER", "FRAME_SYMBOL", "IP_UDP_BYTES", "MAX_BLOCK_BYTES", "MAX_BLOCK_SYMBOLS",
    "MAX_ESI", "MAX_REPORT_ENTRIES", "MAX_SYMBOL", "PAYLOAD_ID", "REPORT", "REPORT_HEADER", "SETUP", "SETUP_BODY",
    "TAG_BYTES", "WireError", "decode_report", "encode_report", "link_bytes", "load_key", "open_datagram",
    "partition", "record_header", "seal",
]
