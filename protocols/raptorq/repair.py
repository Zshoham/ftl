r"""RaptorQ: one paced, fountain-coded UDP stream of every file.

The sender packs all files into Sprint's record stream, cuts it into
``symbol_bytes`` symbols and groups them into RaptorQ (RFC 6330) source blocks
of at most ``max_block_symbols`` (see :mod:`.wire`). It sends each block's
source symbols in order at a fixed ``rate_Bps`` from the first datagram, then
fresh repair symbols for the measured loss rate: the expected loss while more
source follows, and at the tail the margin that minimizes expected completion
time given the measured round trip. Any ``K`` distinct symbols of a block
(rarely one or two more) rebuild it, so the receiver never asks for particular
packets: it reports per block how many symbols it still needs, and the sender
answers with new repair symbols.

The receiver consumes source symbols that arrive in order directly, so files
are published as soon as their bytes are in, exactly as Sprint does; a lost
source symbol holds the stream until its block decodes. Each file is written
into a private staging directory and renamed into place once complete;
``DONE`` means every file is at its final path.

Feedback is sparse: the receiver reports its largest transmission number, the
number of forward datagrams it received, its decoded block prefix and each
undecoded block's remaining need when it notices a gap, when a tail probe
arrives and every ``ack_interval_s`` while data flows. Symbols sent after the
reported transmission are still in flight, so stale reports never cause
duplicate repairs, and the datagram counts give the sender its loss estimate.

Fixed pacing is not congestion control: set ``rate_Bps`` to the bottleneck
rate of a dedicated link. Datagrams are authenticated, NOT encrypted; sessions
carry their start time and the receiver ignores sessions older than two
minutes, so recorded traffic cannot be replayed into later sessions.

This module is RaptorQ's repair adapter for :mod:`protocols.stream.transport`:
``RaptorQSender`` sends source symbols, sizes repair symbols from the loss
estimate and answers need reports; ``RaptorQReassembly`` decodes blocks.

Example (copy the key securely to both endpoints):
    python -m protocols.raptorq keygen --output raptorq.key
    python -m protocols.raptorq receive --bind 0.0.0.0:9200 --output received \
        --key-file raptorq.key
    python -m protocols.raptorq send --to 192.0.2.1:9200 --key-file raptorq.key \
        --rate-Bps 1000000 outbox
"""
from __future__ import annotations

from bisect import bisect_right
from collections import deque
from dataclasses import dataclass
import math
import time

from ftlbench.api import Settings, boolean, integer, number
from protocols.stream.transport import Reassembly, SenderRepair, StreamOptions, StreamProtocol, TransferError

from . import wire
from .encoder import Encoder, encode

# Beta prior of the forward loss estimate: 0.1% loss, worth 100 datagrams.
_PRIOR_LOST, _PRIOR_SENT = 0.1, 100.0
_MIN_REPAIR_BATCH = 32


@dataclass(frozen=True, slots=True)
class RaptorQOptions(StreamOptions):
    """Sender-chosen session behavior; the receiver learns the layout and feedback period from SETUP."""

    label = "raptorq"

    # Paced link bytes per second: every IPv4 fragment is charged with its IP and
    # Ethernet headers (1500-byte MTU), as a shaped Ethernet link counts them.
    rate_Bps: float = 1_000_000.0
    # Bytes per symbol, a multiple of 8. The default fills one 1500-byte frame;
    # larger symbols span IPv4 fragments and lose a symbol with any fragment.
    symbol_bytes: int = wire.FRAME_SYMBOL
    max_block_symbols: int = 1024         # source symbols per RaptorQ block (K)
    window_bytes: int = 64 * 1024 * 1024  # stream bytes in flight beyond the receiver's decoded prefix
    ack_interval_s: float = 0.1           # receiver report period while data flows
    fsync: bool = False                   # fsync each file and its directory before publishing it

    def validate(self):
        if not wire.ALIGNMENT <= self.symbol_bytes <= wire.MAX_SYMBOL or self.symbol_bytes % wire.ALIGNMENT:
            raise TransferError(f"symbol_bytes must be a multiple of {wire.ALIGNMENT} within "
                                f"{wire.ALIGNMENT}..{wire.MAX_SYMBOL}")
        if not 1 <= self.max_block_symbols <= wire.MAX_BLOCK_SYMBOLS:
            raise TransferError(f"max_block_symbols must be within 1..{wire.MAX_BLOCK_SYMBOLS}")
        block_bytes = self.symbol_bytes * self.max_block_symbols
        if block_bytes > wire.MAX_BLOCK_BYTES:
            raise TransferError(f"symbol_bytes * max_block_symbols must not exceed {wire.MAX_BLOCK_BYTES}")
        if not block_bytes <= self.window_bytes <= 1 << 40:
            raise TransferError("window_bytes must be within one block (symbol_bytes * max_block_symbols)..2**40")


_DEFAULTS = RaptorQOptions()
SETTINGS = Settings("raptorq-options", "RaptorQ protocol options", {
    "rate_Bps": number(default=_DEFAULTS.rate_Bps, exclusive_minimum=0),
    "symbol_bytes": integer(default=_DEFAULTS.symbol_bytes, minimum=wire.ALIGNMENT, maximum=wire.MAX_SYMBOL),
    "max_block_symbols": integer(default=_DEFAULTS.max_block_symbols, minimum=1, maximum=wire.MAX_BLOCK_SYMBOLS),
    "window_bytes": integer(default=_DEFAULTS.window_bytes, minimum=1, maximum=1 << 40),
    "ack_interval_s": number(default=_DEFAULTS.ack_interval_s, minimum=0.001, maximum=60),
    "fsync": boolean(default=_DEFAULTS.fsync),
})


def required_symbols(needed: int, loss: float, margin: float = 0.0) -> int:
    """Sends whose expected arrivals at ``loss`` reach ``needed`` plus ``margin`` symbols.

    With no margin the expected count is rounded to the nearest symbol: a shortfall
    then costs a pipelined top-up, and rounding up would add a symbol to every
    block of a nearly clean link.
    """
    if needed <= 0:
        return 0
    keep = 1.0 - loss
    if margin <= 0:
        return max(needed, math.floor(needed / keep + 0.5))
    return max(needed, math.ceil((needed + margin) / keep - 1e-9))


class LinkEstimate:
    """Forward loss and shortest round trip, as the receiver's reports measure them.

    Loss is a Beta posterior with a prior worth 100 datagrams at 0.1%, so a
    sender that has heard little is uncertain (``variance``) and plans a
    conservative tail.
    """

    def __init__(self):
        self.lost = _PRIOR_LOST
        self.counted = _PRIOR_SENT
        self.min_rtt = None          # smallest datagram-to-report delay seen

    @property
    def loss(self):
        return self.lost / self.counted

    @property
    def variance(self):
        """Variance of the loss rate's posterior."""
        return self.lost * (self.counted - self.lost) / (self.counted * self.counted * (self.counted + 1))

    def observe(self, largest_tx, received, rtt=None):
        """A report: ``received`` of the ``largest_tx`` forward datagrams arrived, and ``rtt`` is the delay
        from sending the last one. Every datagram up to ``largest_tx`` either arrived or was lost
        (order-preserving path)."""
        if rtt is not None:
            self.min_rtt = rtt if self.min_rtt is None else min(self.min_rtt, rtt)
        self.lost = _PRIOR_LOST + (largest_tx - received)
        self.counted = _PRIOR_SENT + largest_tx


class _Outgoing:
    """Sender state of one source block."""

    __slots__ = ("block", "next_source", "sends", "queued", "requested", "repairs", "next_repair", "needed",
                 "done")

    def __init__(self, block):
        self.block = block
        self.next_source = 0
        self.sends = []          # tx of every symbol sent, ascending
        self.queued = 0          # repair symbols waiting in the sender's repair queue
        self.requested = 0       # repair packets asked of the encoder and not yet answered
        self.repairs = []        # encoded repair packets, ESI K upwards
        self.next_repair = 0
        self.needed = None       # symbols still needed, as of the latest report listing the block
        self.done = False


class RaptorQSender(SenderRepair):
    """Source symbols block by block, then repair symbols sized from the measured loss and the need reports."""

    def __init__(self, options, outbound):
        super().__init__(options, outbound)
        if self.queue is not None and options.symbol_bytes + wire.DATA_OVERHEAD + 12 > wire.MAX_DATAGRAM:
            raise TransferError("streaming symbol exceeds maximum UDP datagram")
        self.unit_bytes = options.symbol_bytes
        self.blocks = [_Outgoing(block) for block in
                       wire.partition(self.stream.length, options.symbol_bytes, options.max_block_symbols)]
        largest = (options.max_block_symbols if self.queue is not None else
                   max((item.block.symbols for item in self.blocks), default=1)) * options.symbol_bytes
        self.window = max(1, min(wire.MAX_REPORT_ENTRIES, options.window_bytes // largest))
        self.setup_flags = (wire.FLAG_FSYNC if options.fsync else 0) | (wire.FLAG_STREAM if self.queue is not None else 0)
        self.tx = 0
        self.sent_at = []            # monotonic send time of every tx
        self.reported_tx = 0         # largest tx of the latest report
        self.current = 0             # block whose source symbols are being sent
        self.prefix = 0              # receiver's decoded block prefix
        self.repair_queue = deque()  # block indexes, one per repair symbol
        self.estimate = LinkEstimate()
        self.data_payload = self.repair_payload = 0
        self.reports = 0
        self.encoder = None          # the encoder process, started by start()

    @property
    def units(self):
        return len(self.blocks)

    def start(self):
        if self.blocks:
            self.encoder = Encoder(self.stream.records, self.options.symbol_bytes + wire.PAYLOAD_ID.size)

    def close(self):
        if self.encoder is not None:
            self.encoder.close()

    def waitables(self):
        return [] if self.encoder is None else [self.encoder]

    def service(self):
        if self.encoder is not None:
            self._collect()

    def arrived(self, start, first):
        for block in wire.partition(self.stream.length - start, self.options.symbol_bytes,
                                    self.options.max_block_symbols):
            self.blocks.append(_Outgoing(wire.Block(start + block.start, block.length, block.symbols)))
        if self.encoder is None:
            self.encoder = Encoder(self.stream.records, self.options.symbol_bytes + wire.PAYLOAD_ID.size)
        else:
            self.encoder.append(self.stream.records[first:])
        return True  # The announced block count grew.

    def setup(self):
        self.tx += 1
        self.sent_at.append(time.monotonic())
        flags = self.setup_flags
        if self.queue is not None and self.queue.closed:
            flags |= wire.FLAG_FINAL
        length = len(self.blocks) if self.queue is not None else self.stream.length
        body = wire.SETUP_BODY.pack(self.tx, length, self.options.symbol_bytes,
                                    self.options.max_block_symbols, self.options.ack_ms, flags)
        return self.seal(wire.SETUP, body)

    def _symbol(self, index, packet):
        self.tx += 1
        self.sent_at.append(time.monotonic())
        self.blocks[index].sends.append(self.tx)
        block = self.blocks[index].block
        header = (wire.STREAM_DATA_HEADER.pack(self.tx, index, block.start, block.length)
                  if self.queue is not None else wire.DATA_HEADER.pack(self.tx, index))
        return self.seal(wire.DATA, header + packet)

    def _source(self, index):
        state = self.blocks[index]
        block, esi = state.block, state.next_source
        state.next_source += 1
        start = block.start + esi * self.options.symbol_bytes
        data = self.stream.read(start, min(start + self.options.symbol_bytes, block.start + block.length))
        self.data_payload += len(data)
        return self._symbol(index, wire.PAYLOAD_ID.pack(esi) + data)

    def _prepare(self, index, count, *, wait):
        """Have at least ``count`` repair packets of a block encoded.

        The codec holds the GIL, and a stall of the pacing loop idles the link, so
        blocks are encoded by the encoder process, asked as soon as repairs are
        foreseen; ``wait`` blocks until they are there, or encodes here while the
        process is still starting.
        """
        state = self.blocks[index]
        while count > len(state.repairs):
            if not state.requested:
                block = state.block
                request = min(max(count, _MIN_REPAIR_BATCH, 2 * len(state.repairs)),
                              wire.MAX_ESI + 1 - block.symbols)
                if request <= len(state.repairs):
                    raise TransferError(f"block {index} ran out of RaptorQ repair symbols")
                self.encoder.request(index, block.start, block.length, block.symbols, request)
                state.requested = request
            if not wait:
                return
            self._collect()
            if count <= len(state.repairs):
                return
            if not self.encoder.ready:
                block = state.block
                state.repairs = encode(self.stream.read(block.start, block.start + block.length),
                                       self.options.symbol_bytes + wire.PAYLOAD_ID.size, block.symbols,
                                       state.requested)
                continue
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("raptorq transfer deadline exceeded")
            self._collect(min(remaining, 0.05))

    def _collect(self, timeout=0.0):
        """Take the encoder's finished answers."""
        for index, packets in self.encoder.answers(timeout):
            state = self.blocks[index]
            state.requested = 0
            if not state.done and len(packets) > len(state.repairs):
                state.repairs = packets

    def _repair(self, index):
        state = self.blocks[index]
        self._prepare(index, state.next_repair + state.queued + 1, wait=True)
        packet = state.repairs[state.next_repair]
        state.next_repair += 1
        self.repair_payload += len(packet) - wire.PAYLOAD_ID.size
        return self._symbol(index, packet)

    def _queue_repairs(self, index, count):
        if count > 0:
            self.blocks[index].queued += count
            self.repair_queue.extend([index] * count)

    def next_datagram(self, now):
        while self.repair_queue:
            index = self.repair_queue.popleft()
            state = self.blocks[index]
            state.queued -= 1
            if not state.done:
                return self._repair(index)
        if self.current < len(self.blocks) and self.current < self.prefix + self.window:
            index = self.current
            state = self.blocks[index]
            symbols = state.block.symbols
            if state.next_source == 0:
                # Start encoding while the source goes out if the block will want repairs.
                expected = self.target(symbols + 1, now, self.unsent() - state.block.length) - symbols
                if expected > 0:
                    self._prepare(index, expected, wait=False)
            datagram = self._source(index)
            if state.next_source == symbols:
                self.current += 1
                # Proactive repair, so most blocks decode without a round trip. Once the
                # source is exhausted every open block is planned again for the tail.
                for item in (range(self.current) if self.current == len(self.blocks) else (index,)):
                    self._plan(item, now)
            return datagram
        return None

    def pending(self):
        return bool(self.repair_queue) or (self.current < len(self.blocks) and self.current < self.prefix + self.window)

    def report(self, body):
        largest_tx, received, prefix, entries = wire.decode_report(body)
        count = len(self.blocks)
        if (largest_tx > self.tx or received > largest_tx or prefix > count
                or any(block >= count for block, _ in entries)):
            raise TransferError("receiver reported datagrams or blocks that were never sent")
        if largest_tx < self.reported_tx:
            return  # Overtaken by a newer report.
        self.reports += 1
        sample = time.monotonic() - self.sent_at[largest_tx - 1] if largest_tx else None
        self.estimate.observe(largest_tx, received, sample)
        for index in range(self.prefix, prefix):
            self._finish(index)
        self.prefix = max(self.prefix, prefix)
        self.reported_tx = largest_tx
        listed = dict(entries)
        # The receiver lists every undecoded block of its window, so an unlisted one decoded.
        for index in range(self.prefix, min(count, self.prefix + wire.MAX_REPORT_ENTRIES, self.current)):
            if (index not in listed and self.blocks[index].sends
                    and self.blocks[index].sends[-1] <= largest_tx):
                self._finish(index)
        now = time.monotonic()
        for index, needed in entries:
            self.blocks[index].needed = needed
            # Blocks still sending source get their repairs planned when the source ends.
            if index < self.current:
                self._plan(index, now)

    def _plan(self, index, now):
        """Queue the repair symbols a block still wants beyond those in flight or queued."""
        state = self.blocks[index]
        if state.done:
            return
        symbols = state.block.symbols
        needed = symbols if state.needed is None else state.needed
        reached = bisect_right(state.sends, self.reported_tx)
        outstanding = len(state.sends) - reached + state.queued
        target = self.target(needed, now, self.unsent())
        # Repair symbols in play: the rare RaptorQ decode failure at exactly K costs a round trip.
        if target > needed or reached + needed > symbols:
            target = self.target(needed + 1, now, self.unsent())
        self._queue_repairs(index, target - outstanding)
        if state.queued:
            self._prepare(index, state.next_repair + state.queued, wait=False)

    def unsent(self):
        """Stream bytes whose source symbols have not been sent yet."""
        return self.stream.length - self.data_payload

    def target(self, needed, now, unsent):
        """Sends that should deliver ``needed`` more symbols of a block at the estimated loss.

        A block that falls short learns it a round trip ``R`` later and gets a top-up
        then. That is free while ``unsent`` source bytes still fill the link for longer
        than ``R``; otherwise the link idles for the difference ``D``. So the target
        covers the expected loss plus the margin of ``z`` standard deviations that
        minimizes ``m * c + P(short) * D`` for ``c`` the link time of one symbol:
        ``phi(z) = c * sigma / (D * (1 - loss))``. ``sigma`` covers both the chance of
        loss and the uncertainty of the loss estimate (its Beta posterior), which
        dominates until reports arrive, so a blind tail is planned conservatively.
        """
        loss = self.estimate.loss
        margin = 0.0
        if needed > 0:
            frame = wire.link_bytes(self.options.symbol_bytes + wire.DATA_OVERHEAD) / self.options.rate_Bps
            # Before any report the round trip exceeds the time since the first datagram;
            # having waited that long, expect as long again (twice the elapsed time).
            delay = (self.estimate.min_rtt if self.estimate.min_rtt is not None
                     else 2 * (now - (self.sent_at[0] if self.sent_at else now)))
            idle = delay + self.options.probe_interval - max(0, unsent) / self.options.symbol_bytes * frame
            if idle > 0:
                sends = needed / (1 - loss)
                variance = self.estimate.variance
                sigma = math.sqrt(sends * loss * (1 - loss) + sends * sends * variance)
                ratio = idle * (1 - loss) / (frame * sigma * math.sqrt(2 * math.pi))
                if ratio > 1:
                    margin = sigma * math.sqrt(2 * math.log(ratio))
        return required_symbols(needed, loss, margin)

    def _finish(self, index):
        state = self.blocks[index]
        state.done = True
        state.repairs = []

    def counters(self):
        return {"blocks": len(self.blocks), "datagrams": self.tx, "reports": self.reports,
                "data_payload_bytes": self.data_payload, "repair_payload_bytes": self.repair_payload,
                "loss_estimate": self.estimate.loss}


class _Incoming:
    """Receiver state of one undelivered source block."""

    __slots__ = ("decoder", "esis", "decoded", "pending")

    def __init__(self, block, symbol_bytes):
        import raptorq  # The codec is an optional dependency (the ``lab`` extra).

        self.decoder = raptorq.Decoder.with_defaults(block.length, symbol_bytes + wire.PAYLOAD_ID.size)
        self.esis = set()        # distinct symbols received
        self.decoded = None      # the block's bytes once decoded
        self.pending = {}        # out-of-order source symbols, by ESI


class RaptorQReassembly(Reassembly):
    """Symbols decoded block by block; reports the decoded prefix and each undecoded block's remaining need."""

    def __init__(self, session):
        super().__init__(session)
        self.blocks: list[wire.Block] | None = None
        self.streaming = False
        self.final = True
        self.max_symbols = 0
        self.setup_tx = 0
        self.symbol_bytes = 0
        self.early = []               # (block, packet) that arrived before SETUP
        self.incoming: dict[int, _Incoming] = {}
        self.block = 0                # first undelivered block (the decoded prefix)
        self.esi = 0                  # next source symbol of that block to consume
        self.held = 0                 # symbol bytes held for undelivered blocks
        self.last_source = (0, -1)    # previous source symbol received, for gap detection
        self.largest_tx = 0

    @property
    def units(self):
        return len(self.blocks)

    @property
    def complete(self):
        return self.final and self.blocks is not None and self.block >= len(self.blocks)

    def setup(self, body, now):
        if len(body) != wire.SETUP_BODY.size:
            raise TransferError("malformed SETUP")
        tx, length, symbol_bytes, max_symbols, ack_ms, flags = wire.SETUP_BODY.unpack(body)
        self.largest_tx = max(self.largest_tx, tx)
        if tx < self.setup_tx:
            return False
        self.setup_tx = tx
        if self.blocks is None:
            if (not symbol_bytes or symbol_bytes % wire.ALIGNMENT or not 1 <= max_symbols <= wire.MAX_BLOCK_SYMBOLS
                    or symbol_bytes * max_symbols > wire.MAX_BLOCK_BYTES or ack_ms == 0):
                raise TransferError("inconsistent SETUP")
            self.streaming = bool(flags & wire.FLAG_STREAM)
            self.final = not self.streaming
            self.max_symbols = max_symbols
            self.blocks = [] if self.streaming else wire.partition(length, symbol_bytes, max_symbols)
            self.symbol_bytes = symbol_bytes
            self.session.configure(ack_ms / 1000, bool(flags & wire.FLAG_FSYNC))
            early, self.early = self.early, []
            self.held = 0
            if self.streaming:
                self.blocks.extend([None] * length)
            for data in early:
                self.data(data, now)
        if self.streaming:
            if (symbol_bytes != self.symbol_bytes or max_symbols != self.max_symbols
                    or not flags & wire.FLAG_STREAM or (self.final and length != len(self.blocks))):
                raise TransferError("inconsistent streaming SETUP")
            if length > len(self.blocks):
                self.blocks.extend([None] * (length - len(self.blocks)))
            if flags & wire.FLAG_FINAL:
                if length != len(self.blocks):
                    raise TransferError("inconsistent final block count")
                self.final = True
        return True

    def data(self, body, now):
        if len(body) <= wire.DATA_HEADER.size + wire.PAYLOAD_ID.size:
            raise TransferError("empty DATA")
        tx, index = wire.DATA_HEADER.unpack_from(body)
        self.largest_tx = max(self.largest_tx, tx)
        if self.blocks is None:
            if self.held + len(body) <= self.session.max_buffer_bytes:
                self.early.append(bytes(body))
                self.held += len(body)
            return
        if self.streaming:
            if len(body) <= wire.STREAM_DATA_HEADER.size + wire.PAYLOAD_ID.size:
                raise TransferError("empty streaming DATA")
            _, _, start, length = wire.STREAM_DATA_HEADER.unpack_from(body)
            if not 0 < length <= self.symbol_bytes * self.max_symbols:
                raise TransferError("invalid streaming block length")
            if index >= len(self.blocks):
                if self.final or index > len(self.blocks) + wire.MAX_REPORT_ENTRIES:
                    raise TransferError("DATA beyond streaming window")
                self.blocks.extend([None] * (index + 1 - len(self.blocks)))
            block = wire.Block(start, length, -(-length // self.symbol_bytes))
            if self.blocks[index] is not None and self.blocks[index] != block:
                raise TransferError("streaming block layout changed")
            self.blocks[index] = block
            packet = body[wire.STREAM_DATA_HEADER.size:]
        else:
            packet = body[wire.DATA_HEADER.size:]
        self._symbol(index, packet)

    def _symbol(self, index, packet):
        blocks = self.blocks
        if index >= len(blocks):
            raise TransferError("DATA beyond the announced stream")
        payload_id = wire.PAYLOAD_ID.unpack_from(packet)[0]
        if payload_id > wire.MAX_ESI:
            raise TransferError("DATA with a nonzero source block number")
        if index < self.block:
            return
        block, size = blocks[index], self.symbol_bytes
        if self.streaming and index == self.block and block.start + self.esi * size != self.session.parser.offset:
            raise TransferError("noncontiguous streaming block")
        esi, symbol = payload_id, packet[wire.PAYLOAD_ID.size:]
        last = block.length - (block.symbols - 1) * size
        if len(symbol) != (last if esi == block.symbols - 1 else size):
            raise TransferError("DATA symbol of the wrong size")
        state = self.incoming.get(index)
        if state is None:
            if index != self.block and self.held + size > self.session.max_buffer_bytes:
                return  # Beyond the reassembly budget; reported as still needed and repaired later.
            state = self.incoming[index] = _Incoming(block, size)
        if state.decoded is not None or esi in state.esis:
            return
        if esi < block.symbols:
            previous_block, previous_esi = self.last_source
            previous = blocks[previous_block]
            if previous is None or previous_esi + 1 < previous.symbols:
                successor = (previous_block, previous_esi + 1)
            else:
                successor = (previous_block + 1, 0)
            if (index, esi) > successor:
                self.session.report_due = True  # A source symbol was skipped: a new gap.
            self.last_source = max(self.last_source, (index, esi))
        state.esis.add(esi)
        self.held += size
        if len(symbol) < size:
            packet = bytes(packet) + bytes(size - len(symbol))
        decoded = state.decoder.decode(bytes(packet))
        if decoded is not None:
            state.decoded = decoded
            state.decoder = None
            state.pending.clear()
        elif esi < block.symbols:
            if index == self.block and esi == self.esi:
                self.session.consume(symbol)
                self.esi += 1
            else:
                state.pending[esi] = bytes(symbol)
        self._advance()

    def _advance(self):
        blocks, size = self.blocks, self.symbol_bytes
        consume = self.session.consume
        while self.block < len(blocks):
            state = self.incoming.get(self.block)
            if state is None:
                return
            block = blocks[self.block]
            if self.streaming and block.start + min(self.esi * size, block.length) != self.session.parser.offset:
                raise TransferError("noncontiguous streaming block")
            if state.decoded is not None:
                consume(memoryview(state.decoded)[self.esi * size:])
            else:
                while self.esi in state.pending:
                    consume(state.pending.pop(self.esi))
                    self.esi += 1
                if self.esi < block.symbols:
                    return
            self.held -= len(state.esis) * size
            del self.incoming[self.block]
            self.block += 1
            self.esi = 0

    def needs(self):
        """``(block, symbols still needed)`` of every undecoded block in the report window."""
        if self.blocks is None:
            return []
        entries = []
        for index in range(self.block, min(len(self.blocks), self.block + wire.MAX_REPORT_ENTRIES)):
            state = self.incoming.get(index)
            if state is None:
                block = self.blocks[index]
                entries.append((index, block.symbols if block is not None else 1))
            elif state.decoded is None:
                entries.append((index, max(1, self.blocks[index].symbols - len(state.esis))))
        return entries

    def report(self):
        return wire.encode_report(self.largest_tx, self.session.received, self.block, self.needs())

    def release(self):
        self.incoming.clear()
        self.early.clear()
        self.held = 0


RAPTORQ = StreamProtocol(
    name="raptorq",
    title="RaptorQ",
    summary="paced fountain-coded UDP stream with need-report repair",
    module="protocols.raptorq",
    port=9200,
    framing=wire.FRAMING,
    options=RaptorQOptions,
    settings=SETTINGS,
    sender=RaptorQSender,
    reassembly=RaptorQReassembly,
    decoder=wire.CapturedFiles,
    description=__doc__,
    caveats=(
        "RaptorQ goodput counts the n-th distinct symbol of a block as its n-th symbol of stream bytes "
        "while n < K, so it measures decoding progress rather than which bytes a symbol carried.",
    ),
    python_modules=(("raptorq", "the RaptorQ (RFC 6330) codec of both endpoints"),),
)

__all__ = ["LinkEstimate", "RAPTORQ", "RaptorQOptions", "RaptorQReassembly", "RaptorQSender", "SETTINGS", "required_symbols"]
