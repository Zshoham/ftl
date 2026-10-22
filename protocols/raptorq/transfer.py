r"""RaptorQ transfer: one paced, fountain-coded UDP stream of every file.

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

Example (copy the key securely to both endpoints):
    python -m protocols.raptorq.transfer keygen --output raptorq.key
    python -m protocols.raptorq.transfer receive --bind 0.0.0.0:9200 --output received \
        --key-file raptorq.key
    python -m protocols.raptorq.transfer send --to 192.0.2.1:9200 --key-file raptorq.key \
        --rate-Bps 1000000 outbox
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import deque
from dataclasses import dataclass, fields
import json
import math
import os
from pathlib import Path
import secrets
import select
import socket
import sys
import time

from ftlbench.api import FileQueue

from protocols.sprint.transfer import SourceStream, TransferError, parse_address, walk_sources

from . import wire
from .encoder import Encoder, encode

STAGING_DIR_NAME = ".raptorq-staging"
SESSION_MAX_AGE_S = 120.0
FINISHED_SESSION_TTL_S = 300.0
SETUP_COPIES = 2
# Beta prior of the forward loss estimate: 0.1% loss, worth 100 datagrams.
_PRIOR_LOST, _PRIOR_SENT = 0.1, 100.0
_MIN_REPAIR_BATCH = 32


@dataclass(frozen=True, slots=True)
class RaptorQOptions:
    """Sender-chosen session behavior; the receiver learns the layout and feedback period from SETUP."""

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

    @classmethod
    def from_mapping(cls, mapping) -> "RaptorQOptions":
        known = {item.name for item in fields(cls)}
        unknown = set(mapping) - known
        if unknown:
            raise TransferError(f"unknown raptorq options: {', '.join(sorted(unknown))}")
        options = cls(**{key: mapping[key] for key in known if key in mapping})
        if not (math.isfinite(options.rate_Bps) and options.rate_Bps > 0):
            raise TransferError("rate_Bps must be finite and positive")
        if not wire.ALIGNMENT <= options.symbol_bytes <= wire.MAX_SYMBOL or options.symbol_bytes % wire.ALIGNMENT:
            raise TransferError(f"symbol_bytes must be a multiple of {wire.ALIGNMENT} within "
                                f"{wire.ALIGNMENT}..{wire.MAX_SYMBOL}")
        if not 1 <= options.max_block_symbols <= wire.MAX_BLOCK_SYMBOLS:
            raise TransferError(f"max_block_symbols must be within 1..{wire.MAX_BLOCK_SYMBOLS}")
        block_bytes = options.symbol_bytes * options.max_block_symbols
        if block_bytes > wire.MAX_BLOCK_BYTES:
            raise TransferError(f"symbol_bytes * max_block_symbols must not exceed {wire.MAX_BLOCK_BYTES}")
        if not block_bytes <= options.window_bytes <= 1 << 40:
            raise TransferError("window_bytes must be within one block (symbol_bytes * max_block_symbols)..2**40")
        if not 0.001 <= options.ack_interval_s <= 60:
            raise TransferError("ack_interval_s must be within 0.001..60")
        return options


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


def _wire_bytes(datagram):
    return len(datagram) + wire.IP_UDP_BYTES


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


class Sender:
    def __init__(self, to, key, entries, options: RaptorQOptions, timeout):
        self.queue = entries if isinstance(entries, FileQueue) else None
        self.deadline = time.monotonic() + timeout
        if self.queue is not None:
            self.deadline = min(self.deadline, self.queue.deadline)
        if self.queue is not None and options.symbol_bytes + wire.DATA_OVERHEAD + 12 > wire.MAX_DATAGRAM:
            raise TransferError("streaming symbol exceeds maximum UDP datagram")
        self.key = key
        self.options = options
        self.peer = parse_address(to)
        self.session = (int(time.time()) << 32) | secrets.randbits(32)
        self.stream = SourceStream([] if self.queue is not None else entries)
        self.files = len(self.stream.records)
        self.blocks = [_Outgoing(block) for block in
                       wire.partition(self.stream.length, options.symbol_bytes, options.max_block_symbols)]
        largest = (options.max_block_symbols if self.queue is not None else
                   max((item.block.symbols for item in self.blocks), default=1)) * options.symbol_bytes
        self.window = max(1, min(wire.MAX_REPORT_ENTRIES, options.window_bytes // largest))
        self.setup_flags = (wire.FLAG_FSYNC if options.fsync else 0) | (wire.FLAG_STREAM if self.queue is not None else 0)
        self.ack_ms = max(1, min(65535, round(options.ack_interval_s * 1000)))
        self.probe_interval = options.ack_interval_s / 4
        self.tx = 0
        self.sent_at = []            # monotonic send time of every tx
        self.min_rtt = None          # smallest datagram-to-report delay seen
        self.reported_tx = 0         # largest tx of the latest report
        self.current = 0             # block whose source symbols are being sent
        self.prefix = 0              # receiver's decoded block prefix
        self.repair_queue = deque()  # block indexes, one per repair symbol
        self.lost = _PRIOR_LOST
        self.counted = _PRIOR_SENT
        self.setups_sent = 0
        self.next_probe = 0.0
        self.done = False
        self.sent_bytes = self.received_bytes = 0
        self.data_payload = self.repair_payload = self.local_drops = 0
        self.reports = 0
        self.encoder = None          # the encoder process, started by run()
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        self.socket.connect(self.peer)
        self.socket.setblocking(False)

    def _arrivals(self):
        if self.queue is None:
            return
        entries = self.queue.poll()
        if not entries:
            return
        start, first = self.stream.length, len(self.stream.records)
        self.stream.append((entry.relative, entry.path) for entry in entries)
        self.files = len(self.stream.records)
        for block in wire.partition(self.stream.length - start, self.options.symbol_bytes,
                                    self.options.max_block_symbols):
            self.blocks.append(_Outgoing(wire.Block(start + block.start, block.length, block.symbols)))
        if self.encoder is None:
            self.encoder = Encoder(self.stream.records, self.options.symbol_bytes + wire.PAYLOAD_ID.size)
        else:
            self.encoder.append(self.stream.records[first:])
        self.setups_sent = 0

    @property
    def loss(self):
        return self.lost / self.counted

    def _setup(self):
        self.tx += 1
        self.sent_at.append(time.monotonic())
        flags = self.setup_flags
        if self.queue is not None and self.queue.closed:
            flags |= wire.FLAG_FINAL
        length = len(self.blocks) if self.queue is not None else self.stream.length
        body = wire.SETUP_BODY.pack(self.tx, length, self.options.symbol_bytes,
                                    self.options.max_block_symbols, self.ack_ms, flags)
        return wire.seal(self.key, wire.SETUP, self.session, body)

    def _symbol(self, index, packet):
        self.tx += 1
        self.sent_at.append(time.monotonic())
        self.blocks[index].sends.append(self.tx)
        block = self.blocks[index].block
        header = (wire.STREAM_DATA_HEADER.pack(self.tx, index, block.start, block.length)
                  if self.queue is not None else wire.DATA_HEADER.pack(self.tx, index))
        return wire.seal(self.key, wire.DATA, self.session, header + packet)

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

    def _next(self, now):
        """The next datagram to transmit, or ``None`` when only waiting remains."""
        if self.setups_sent < SETUP_COPIES:
            self.setups_sent += 1
            return self._setup()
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
                expected = self._target(symbols + 1, now, self._unsent() - state.block.length) - symbols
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
        if now >= self.next_probe:
            self.next_probe = now + self.probe_interval
            return self._setup()
        return None

    def _pending(self):
        return (self.setups_sent < SETUP_COPIES or bool(self.repair_queue)
                or (self.current < len(self.blocks) and self.current < self.prefix + self.window))

    def _receive(self):
        while True:
            try:
                datagram = self.socket.recv(65535)
            except (BlockingIOError, InterruptedError):
                return
            except ConnectionRefusedError:
                continue  # ICMP from a receiver not yet listening; keep sending.
            self.received_bytes += _wire_bytes(datagram)
            try:
                kind, session, body = wire.open_datagram(self.key, datagram)
            except wire.WireError:
                continue
            if session != self.session:
                continue
            if kind == wire.REPORT:
                try:
                    report = wire.decode_report(body)
                except wire.WireError:
                    continue
                self._report(*report)
            elif kind == wire.DONE:
                if (len(body) == wire.DONE_BODY.size and wire.DONE_BODY.unpack(body)[0] == len(self.blocks)
                        and (self.queue is None or self.queue.closed)):
                    self.done = True
                    return
            elif kind == wire.ERROR:
                raise TransferError("receiver: " + bytes(body[:512]).decode("utf-8", "replace"))

    def _report(self, largest_tx, received, prefix, entries):
        count = len(self.blocks)
        if (largest_tx > self.tx or received > largest_tx or prefix > count
                or any(block >= count for block, _ in entries)):
            raise TransferError("receiver reported datagrams or blocks that were never sent")
        if largest_tx < self.reported_tx:
            return  # Overtaken by a newer report.
        self.reports += 1
        if largest_tx:
            sample = time.monotonic() - self.sent_at[largest_tx - 1]
            self.min_rtt = sample if self.min_rtt is None else min(self.min_rtt, sample)
        # Every datagram up to largest_tx either arrived or was lost (order-preserving path).
        self.lost = _PRIOR_LOST + (largest_tx - received)
        self.counted = _PRIOR_SENT + largest_tx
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
        target = self._target(needed, now, self._unsent())
        # Repair symbols in play: the rare RaptorQ decode failure at exactly K costs a round trip.
        if target > needed or reached + needed > symbols:
            target = self._target(needed + 1, now, self._unsent())
        self._queue_repairs(index, target - outstanding)
        if state.queued:
            self._prepare(index, state.next_repair + state.queued, wait=False)

    def _unsent(self):
        """Stream bytes whose source symbols have not been sent yet."""
        return self.stream.length - self.data_payload

    def _target(self, needed, now, unsent):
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
        loss = self.loss
        margin = 0.0
        if needed > 0:
            frame = wire.link_bytes(self.options.symbol_bytes + wire.DATA_OVERHEAD) / self.options.rate_Bps
            # Before any report the round trip exceeds the time since the first datagram;
            # having waited that long, expect as long again (twice the elapsed time).
            delay = self.min_rtt if self.min_rtt is not None else 2 * (now - (self.sent_at[0] if self.sent_at else now))
            idle = delay + self.probe_interval - max(0, unsent) / self.options.symbol_bytes * frame
            if idle > 0:
                sends = needed / (1 - loss)
                lost, counted = self.lost, self.counted
                variance = lost * (counted - lost) / (counted * counted * (counted + 1))
                sigma = math.sqrt(sends * loss * (1 - loss) + sends * sends * variance)
                ratio = idle * (1 - loss) / (frame * sigma * math.sqrt(2 * math.pi))
                if ratio > 1:
                    margin = sigma * math.sqrt(2 * math.log(ratio))
        return required_symbols(needed, loss, margin)

    def _finish(self, index):
        state = self.blocks[index]
        state.done = True
        state.repairs = []

    def run(self):
        rate = self.options.rate_Bps
        burst = max(2.0 * wire.link_bytes(self.options.symbol_bytes + 64), rate * 0.01)
        tokens, last = 0.0, time.monotonic()
        started = last
        try:
            if self.blocks:
                self.encoder = Encoder(self.stream.records, self.options.symbol_bytes + wire.PAYLOAD_ID.size)
            while True:
                now = time.monotonic()
                if now >= self.deadline:
                    raise TimeoutError("raptorq transfer deadline exceeded")
                self._arrivals()
                self._receive()
                if self.encoder is not None:
                    self._collect()
                if self.done:
                    break
                tokens = min(burst, tokens + (now - last) * rate)
                last = now
                while tokens > 0:
                    datagram = self._next(now)
                    if datagram is None:
                        break
                    try:
                        self.socket.send(datagram)
                        self.sent_bytes += _wire_bytes(datagram)
                    except (BlockingIOError, InterruptedError, ConnectionRefusedError):
                        self.local_drops += 1  # Counted as loss by the next report and repaired.
                    tokens -= wire.link_bytes(len(datagram))
                if self._pending():
                    wait = max(0.0, -tokens / rate)
                else:
                    wait = max(0.0, self.next_probe - now)
                wait = min(wait, 0.05, max(0.0, self.deadline - now))
                if self.queue is not None and self.queue.next_arrival_s is not None:
                    wait = min(wait, max(0.0, self.queue.started + self.queue.next_arrival_s - now))
                select.select([self.socket] if self.encoder is None else [self.socket, self.encoder], [], [], wait)
            elapsed = time.monotonic() - started
            return {
                "status": "ok", "completed_files": self.files,
                "committed_bytes": sum(record[2] for record in self.stream.records),
                "elapsed_s": elapsed, "blocks": len(self.blocks), "datagrams": self.tx, "reports": self.reports,
                "forward_wire_bytes": self.sent_bytes, "reverse_wire_bytes": self.received_bytes,
                "data_payload_bytes": self.data_payload, "repair_payload_bytes": self.repair_payload,
                "loss_estimate": self.loss, "local_queue_drops": self.local_drops,
            }
        finally:
            self.stream.close()
            self.socket.close()
            if self.encoder is not None:
                self.encoder.close()


def send(to, key, entries, options: RaptorQOptions, timeout):
    """Deliver ``entries`` (``(relative, path)`` pairs, in order) and return transfer counters."""
    return Sender(to, key, entries, options, timeout).run()


def _destination_parts(name):
    parts = name.split("/")
    if ("\\" in name or "\x00" in name or any(part in ("", ".", "..") for part in parts)
            or parts[0] == STAGING_DIR_NAME):
        raise TransferError(f"unsafe destination name: {name[:200]!r}")
    return parts


class _Incoming:
    """Receiver state of one undelivered source block."""

    __slots__ = ("decoder", "esis", "decoded", "pending")

    def __init__(self, block, symbol_bytes):
        import raptorq  # The codec is an optional dependency (the ``lab`` extra).

        self.decoder = raptorq.Decoder.with_defaults(block.length, symbol_bytes + wire.PAYLOAD_ID.size)
        self.esis = set()        # distinct symbols received
        self.decoded = None      # the block's bytes once decoded
        self.pending = {}        # out-of-order source symbols, by ESI


class _Session:
    def __init__(self, receiver, peer, session, now):
        self.receiver = receiver
        self.peer = peer
        self.session = session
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
        self.received = 0
        self.ack_interval = 0.1
        self.fsync = False
        self.parser = wire.RecordParser()
        self.current: tuple[str, int, list[str]] | None = None  # (staging name, fd, destination)
        self.files = 0
        self.done = False
        self.error: bytes | None = None  # set once the session failed; its datagrams get ERROR again
        self.report_due = False
        self.fresh = False            # a datagram arrived since the last report
        self.last_report = -math.inf
        self.next_periodic = now
        self.last_activity = now
        self.last_done = -math.inf

    # -- forward datagrams -------------------------------------------------
    def on_setup(self, body, now):
        if len(body) != wire.SETUP_BODY.size:
            raise TransferError("malformed SETUP")
        tx, length, symbol_bytes, max_symbols, ack_ms, flags = wire.SETUP_BODY.unpack(body)
        self.largest_tx = max(self.largest_tx, tx)
        if tx < self.setup_tx:
            return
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
            self.ack_interval = ack_ms / 1000
            self.fsync = bool(flags & wire.FLAG_FSYNC)
            early, self.early = self.early, []
            self.held = 0
            if self.streaming:
                self.blocks.extend([None] * length)
            for data in early:
                self.on_data(data, now)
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
        self._check_complete(now)
        if not self.done:
            self.report_due = True

    def on_data(self, body, now):
        if len(body) <= wire.DATA_HEADER.size + wire.PAYLOAD_ID.size:
            raise TransferError("empty DATA")
        tx, index = wire.DATA_HEADER.unpack_from(body)
        self.largest_tx = max(self.largest_tx, tx)
        if self.blocks is None:
            if self.held + len(body) <= self.receiver.max_buffer_bytes:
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
        self._check_complete(now)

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
        if self.streaming and index == self.block and block.start + self.esi * size != self.parser.offset:
            raise TransferError("noncontiguous streaming block")
        esi, symbol = payload_id, packet[wire.PAYLOAD_ID.size:]
        last = block.length - (block.symbols - 1) * size
        if len(symbol) != (last if esi == block.symbols - 1 else size):
            raise TransferError("DATA symbol of the wrong size")
        state = self.incoming.get(index)
        if state is None:
            if index != self.block and self.held + size > self.receiver.max_buffer_bytes:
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
                self.report_due = True  # A source symbol was skipped: a new gap.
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
                self._consume(symbol)
                self.esi += 1
            else:
                state.pending[esi] = bytes(symbol)
        self._advance()

    def _advance(self):
        blocks, size = self.blocks, self.symbol_bytes
        while self.block < len(blocks):
            state = self.incoming.get(self.block)
            if state is None:
                return
            block = blocks[self.block]
            if self.streaming and block.start + min(self.esi * size, block.length) != self.parser.offset:
                raise TransferError("noncontiguous streaming block")
            if state.decoded is not None:
                self._consume(memoryview(state.decoded)[self.esi * size:])
            else:
                while self.esi in state.pending:
                    self._consume(state.pending.pop(self.esi))
                    self.esi += 1
                if self.esi < block.symbols:
                    return
            self.held -= len(state.esis) * size
            del self.incoming[self.block]
            self.block += 1
            self.esi = 0

    def _consume(self, payload):
        for event in self.parser.feed(payload):
            kind = event[0]
            if kind == "open":
                destination = _destination_parts(event[1])
                staged = f"{self.session:016x}-{self.files}"
                fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o644,
                             dir_fd=self.receiver.staging_fd)
                self.current = (staged, fd, destination)
                self.files += 1
                continue
            current = self.current
            assert current is not None  # the parser opens a record before its data and close
            if kind == "data":
                view = event[1]
                while view:
                    view = view[os.write(current[1], view):]
            else:
                self._publish(*current)
                self.current = None

    def _publish(self, staged, fd, destination):
        try:
            if self.fsync:
                os.fsync(fd)
        finally:
            os.close(fd)
        parent = self.receiver.directory(destination[:-1])
        try:
            os.rename(staged, destination[-1], src_dir_fd=self.receiver.staging_fd, dst_dir_fd=parent)
            if self.fsync:
                os.fsync(parent)
        finally:
            os.close(parent)

    def _check_complete(self, now):
        if self.done or not self.final or self.blocks is None or self.block < len(self.blocks):
            return
        if not self.parser.idle:
            raise TransferError("stream ended inside a file record")
        self.done = True
        self.incoming.clear()
        self.held = 0
        self.send_done(now)

    def send_done(self, now):
        if now - self.last_done >= min(0.01, self.ack_interval):
            self.last_done = now
            self.receiver.emit(self, wire.DONE, wire.DONE_BODY.pack(len(self.blocks)))

    # -- feedback -----------------------------------------------------------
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

    def tick(self, now):
        """Send a due report; return when the next one could be due."""
        if self.done or self.error is not None:
            return math.inf
        spacing = self.ack_interval / 4
        if self.report_due and now - self.last_report >= spacing:
            self._report(now)
        elif self.fresh and now >= self.next_periodic:
            self._report(now)
        if self.report_due:
            return self.last_report + spacing
        return self.next_periodic if self.fresh else math.inf

    def _report(self, now):
        body = wire.encode_report(self.largest_tx, self.received, self.block, self.needs())
        self.receiver.emit(self, wire.REPORT, body)
        self.report_due = self.fresh = False
        self.last_report = now
        self.next_periodic = now + self.ack_interval

    def close(self):
        if self.current is not None:
            staged, fd, _destination = self.current
            os.close(fd)
            try:
                os.unlink(staged, dir_fd=self.receiver.staging_fd)
            except FileNotFoundError:
                pass
        self.current = None
        self.incoming.clear()
        self.early.clear()
        self.held = 0


class Receiver:
    def __init__(self, bind, output, key, *, staging=None, max_buffer_bytes=256 * 1024 * 1024,
                 idle_timeout=300.0):
        """``staging`` holds files until they are published by rename, so it must be on the
        output's filesystem; by default it is ``.raptorq-staging`` inside ``output``."""
        self.key = key
        self.max_buffer_bytes = max_buffer_bytes
        self.idle_timeout = idle_timeout
        output = Path(output)
        output.mkdir(parents=True, exist_ok=True)
        self.root_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
        try:
            staging = output / STAGING_DIR_NAME if staging is None else Path(staging)
            staging.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.staging_fd = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            if os.fstat(self.staging_fd).st_dev != os.fstat(self.root_fd).st_dev:
                os.close(self.staging_fd)
                raise TransferError("the staging directory must be on the output's filesystem")
        except BaseException:
            os.close(self.root_fd)
            raise
        self.created = set()
        self.sessions = {}
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
        self.socket.bind(bind)
        self.socket.setblocking(False)

    def directory(self, parts):
        """An owned descriptor of the destination directory ``parts``, created as needed."""
        fd = os.dup(self.root_fd)
        try:
            for index, part in enumerate(parts):
                if tuple(parts[:index + 1]) not in self.created:
                    try:
                        os.mkdir(part, 0o755, dir_fd=fd)
                    except FileExistsError:
                        pass
                    self.created.add(tuple(parts[:index + 1]))
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            return fd
        except BaseException:
            os.close(fd)
            raise

    def emit(self, session, kind, body):
        try:
            self.socket.sendto(wire.seal(self.key, kind, session.session, body), session.peer)
        except (BlockingIOError, InterruptedError):
            pass  # Feedback is idempotent; the next report repeats it.

    def _datagram(self, datagram, peer, now):
        try:
            kind, session_id, body = wire.open_datagram(self.key, datagram)
        except wire.WireError:
            return
        if kind not in (wire.SETUP, wire.DATA):
            return
        session = self.sessions.get(session_id)
        if session is None:
            if abs(time.time() - (session_id >> 32)) > SESSION_MAX_AGE_S:
                return
            session = self.sessions[session_id] = _Session(self, peer, session_id, now)
        elif session.peer != peer:
            return
        session.last_activity = now
        if session.error is not None:
            if now - session.last_done >= 0.01:
                session.last_done = now
                self.emit(session, wire.ERROR, session.error)
            return
        if session.done:
            session.send_done(now)
            return
        session.fresh = True
        session.received += 1
        try:
            if kind == wire.DATA:
                session.on_data(body, now)
            else:
                session.on_setup(body, now)
        except (OSError, ValueError, TransferError) as exc:
            print(f"raptorq: session {session_id:016x} failed: {exc}", file=sys.stderr, flush=True)
            session.close()
            # The session stays known until it expires, so its datagrams cannot restart it.
            session.error = str(exc)[:512].encode("utf-8", "replace")
            session.last_done = now
            self.emit(session, wire.ERROR, session.error)

    def serve(self, until=None):
        wake = math.inf
        while until is None or not until():
            now = time.monotonic()
            timeout = min(1.0, max(0.0, wake - now))
            if select.select([self.socket], [], [], timeout)[0]:
                for _ in range(1024):
                    try:
                        datagram, peer = self.socket.recvfrom(65535)
                    except (BlockingIOError, InterruptedError):
                        break
                    self._datagram(datagram, peer, time.monotonic())
            now = time.monotonic()
            wake = math.inf
            for session_id, session in list(self.sessions.items()):
                finished = session.done or session.error is not None
                ttl = FINISHED_SESSION_TTL_S if finished else self.idle_timeout
                if now - session.last_activity > ttl:
                    session.close()
                    del self.sessions[session_id]
                    continue
                wake = min(wake, session.tick(now))

    def close(self):
        for session in self.sessions.values():
            session.close()
        os.close(self.staging_fd)
        os.close(self.root_fd)
        self.socket.close()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m protocols.raptorq.transfer", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser("keygen", help="create a private 256-bit shared authentication key")
    keygen.add_argument("--output", required=True, type=Path)
    receive = commands.add_parser("receive", help="receive sessions into a directory until interrupted")
    receive.add_argument("--bind", required=True)
    receive.add_argument("--output", required=True, type=Path)
    receive.add_argument("--staging", type=Path,
                         help="directory on the output's filesystem for unpublished files "
                              f"(default: OUTPUT/{STAGING_DIR_NAME})")
    receive.add_argument("--key-file", required=True, type=Path)
    receive.add_argument("--max-buffer-bytes", type=int, default=256 * 1024 * 1024,
                         help="symbol bytes held for undelivered blocks per session (default: 256 MiB)")
    receive.add_argument("--idle-timeout", type=float, default=300.0)
    send_command = commands.add_parser("send", help="send files and directory trees")
    send_command.add_argument("--to", required=True)
    send_command.add_argument("--key-file", required=True, type=Path)
    send_command.add_argument("--timeout", type=float, default=3600.0)
    defaults = RaptorQOptions()
    for item in fields(RaptorQOptions):
        flag = "--" + item.name.replace("_", "-")
        if item.type in (bool, "bool"):
            send_command.add_argument(flag, action="store_true")
        else:
            kind = int if item.type in (int, "int") else float
            send_command.add_argument(flag, dest=item.name, type=kind, default=getattr(defaults, item.name))
    send_command.add_argument("paths", nargs="+")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                stream.write(secrets.token_hex(32) + "\n")
        elif args.command == "receive":
            receiver = Receiver(parse_address(args.bind, bind=True), args.output, wire.load_key(args.key_file),
                                staging=args.staging, max_buffer_bytes=args.max_buffer_bytes,
                                idle_timeout=args.idle_timeout)
            try:
                host, port = receiver.socket.getsockname()
                print(f"Listening on {host}:{port}", flush=True)
                receiver.serve()
            finally:
                receiver.close()
        else:
            options = RaptorQOptions.from_mapping({item.name: getattr(args, item.name)
                                                   for item in fields(RaptorQOptions)})
            result = send(args.to, wire.load_key(args.key_file), list(walk_sources(args.paths)), options,
                          args.timeout)
            print(json.dumps(result, sort_keys=True), flush=True)
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TransferError, TimeoutError) as exc:
        print(f"raptorq: {exc}", file=sys.stderr, flush=True)
        return 1


__all__ = ["RaptorQOptions", "Receiver", "STAGING_DIR_NAME", "Sender", "TransferError", "main",
           "required_symbols", "send"]


if __name__ == "__main__":
    raise SystemExit(main())
