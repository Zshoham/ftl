r"""Sprint: one paced UDP stream of every file, repaired by receiver loss reports.

The sender packs all files into one record stream (see :mod:`.wire`), cuts it
into ``payload_bytes`` packets and sends them at a fixed ``rate_Bps`` from the
first datagram: there is no handshake, because the pre-shared key already
authenticates the session. The receiver reassembles the stream in order,
writes each file into a private staging directory and renames it into place
once complete, then reports ``DONE``.

Feedback is sparse, for links with little reverse capacity: the receiver
reports its cumulative sequence, the largest transmission number it has seen
and the missing sequence ranges when it notices a new gap, when a tail probe
arrives with data still missing, and every ``ack_interval_s`` while data flows.
Every forward datagram carries a transmission number, so on an order-preserving
path a missing sequence whose last transmission is older than the largest one
received is lost; the sender repairs it immediately, ahead of new data, without
round-trip timers. After the last packet the sender sends small ``SETUP`` probes
so tail losses are detected too.

Fixed pacing is not congestion control: set ``rate_Bps`` to the bottleneck
rate of a dedicated link. Datagrams are authenticated, NOT encrypted. Sessions
carry their start time and the receiver ignores sessions older than two
minutes, so recorded traffic cannot be replayed into later sessions.

This module is Sprint's repair adapter for :mod:`protocols.stream.transport`:
``SprintSender`` sends numbered packets and repairs what loss reports name;
``SprintReassembly`` puts them back in order.

Example (copy the key securely to both endpoints):
    python -m protocols.sprint keygen --output sprint.key
    python -m protocols.sprint receive --bind 0.0.0.0:9100 --output received \
        --key-file sprint.key
    python -m protocols.sprint send --to 192.0.2.1:9100 --key-file sprint.key \
        --rate-Bps 1000000 outbox
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from ftlbench.api import Settings, boolean, integer, number
from protocols.stream.transport import Reassembly, SenderRepair, StreamOptions, StreamProtocol, TransferError

from . import wire


@dataclass(frozen=True, slots=True)
class SprintOptions(StreamOptions):
    """Sender-chosen session behavior; the receiver learns the feedback settings from SETUP."""

    label = "sprint"

    # Paced link bytes per second: every IPv4 fragment is charged with its IP and
    # Ethernet headers (1500-byte MTU), as a shaped Ethernet link counts them.
    rate_Bps: float = 1_000_000.0
    # Stream bytes per datagram. 1437 fills one 1500-byte frame; the default fills
    # exactly eight IPv4 fragments (8 * 1480 - 8 - 35), which saves ~2.5% of
    # per-frame overhead but loses a whole datagram with any one fragment.
    # Use 1437 on lossy links or paths that drop fragments.
    payload_bytes: int = 11797
    window_bytes: int = 64 * 1024 * 1024  # stream bytes in flight beyond the receiver's cumulative point
    ack_interval_s: float = 0.1           # receiver report period while data flows
    fsync: bool = False                   # fsync each file and its directory before publishing it

    def validate(self):
        if not 1 <= self.payload_bytes <= wire.MAX_PAYLOAD:
            raise TransferError(f"payload_bytes must be within 1..{wire.MAX_PAYLOAD}")
        if not self.payload_bytes <= self.window_bytes <= 1 << 40:
            raise TransferError("window_bytes must be within payload_bytes..2**40")


_DEFAULTS = SprintOptions()
SETTINGS = Settings("sprint-options", "Sprint protocol options", {
    "rate_Bps": number(default=_DEFAULTS.rate_Bps, exclusive_minimum=0),
    "payload_bytes": integer(default=_DEFAULTS.payload_bytes, minimum=1, maximum=wire.MAX_PAYLOAD),
    "window_bytes": integer(default=_DEFAULTS.window_bytes, minimum=1, maximum=1 << 40),
    "ack_interval_s": number(default=_DEFAULTS.ack_interval_s, minimum=0.001, maximum=60),
    "fsync": boolean(default=_DEFAULTS.fsync),
})


class SprintSender(SenderRepair):
    """Numbered packets; a packet a loss report names is resent ahead of new data."""

    def __init__(self, options, outbound):
        super().__init__(options, outbound)
        self.unit_bytes = options.payload_bytes
        self.count = -(-self.stream.length // options.payload_bytes)
        # Queue packets seal their byte bounds at release, including short tails.
        # Later arrivals append bytes, never extend a retransmittable packet.
        self.spans = [] if self.queue is not None else None
        self.window = max(1, options.window_bytes // options.payload_bytes)
        self.setup_flags = wire.FLAG_FSYNC if options.fsync else 0
        self.tx = 0
        self.last_tx = [0] * self.count
        self.next_sequence = 0
        self.cumulative = 0
        self.repairs = deque()
        self.repair_set = set()
        self.data_payload = self.repair_payload = 0

    @property
    def units(self):
        return self.count

    def arrived(self, start, first):
        payload = self.options.payload_bytes
        for offset in range(start, self.stream.length, payload):
            self.spans.append((offset, min(offset + payload, self.stream.length)))
            self.last_tx.append(0)
        self.count = len(self.spans)
        return False  # Probes and DATA past the announced count carry the growth.

    def setup(self):
        self.tx += 1
        flags = self.setup_flags
        if self.queue is not None and not self.queue.closed:
            flags |= wire.FLAG_OPEN
        body = wire.SETUP_BODY.pack(self.tx, self.count, self.options.ack_ms, flags)
        return self.seal(wire.SETUP, body)

    def data(self, sequence):
        """The DATA datagram of packet ``sequence`` and its payload size."""
        self.tx += 1
        self.last_tx[sequence] = self.tx
        if self.spans is None:
            start = sequence * self.options.payload_bytes
            end = min(start + self.options.payload_bytes, self.stream.length)
        else:
            start, end = self.spans[sequence]
        payload = self.stream.read(start, end)
        return self.seal(wire.DATA, wire.DATA_HEADER.pack(self.tx, sequence) + payload), len(payload)

    def next_datagram(self, now):
        while self.repairs:
            sequence = self.repairs.popleft()
            self.repair_set.discard(sequence)
            if sequence >= self.cumulative:
                datagram, size = self.data(sequence)
                self.repair_payload += size
                return datagram
        if self.next_sequence < min(self.count, self.cumulative + self.window):
            datagram, size = self.data(self.next_sequence)
            self.next_sequence += 1
            self.data_payload += size
            return datagram
        return None

    def pending(self):
        return bool(self.repairs) or self.next_sequence < min(self.count, self.cumulative + self.window)

    def report(self, body):
        largest_tx, cumulative, ranges = wire.decode_report(body)
        if cumulative > self.count or largest_tx > self.tx or any(end > self.count for _, end in ranges):
            raise TransferError("receiver reported sequences that were never sent")
        self.cumulative = max(self.cumulative, cumulative)
        last_tx = self.last_tx
        for first, end in ranges:
            for sequence in range(max(first, self.cumulative), min(end, self.next_sequence)):
                if last_tx[sequence] < largest_tx and sequence not in self.repair_set:
                    self.repair_set.add(sequence)
                    self.repairs.append(sequence)

    def counters(self):
        return {"packets": self.count, "data_payload_bytes": self.data_payload,
                "repair_payload_bytes": self.repair_payload}


class SprintReassembly(Reassembly):
    """Packets back into stream order; reports the cumulative sequence and the missing ranges."""

    def __init__(self, session):
        super().__init__(session)
        self.cumulative = 0
        self.buffer = {}
        self.buffered = 0             # bytes held in buffer
        self.max_seen = -1
        self.largest_tx = 0
        self.count: int | None = None
        self.open = False
        self.setup_tx = -1

    @property
    def units(self):
        return self.count

    @property
    def complete(self):
        return self.count is not None and not self.open and self.cumulative >= self.count

    def setup(self, body, now):
        if len(body) != wire.SETUP_BODY.size:
            raise TransferError("malformed SETUP")
        tx, count, ack_ms, flags = wire.SETUP_BODY.unpack(body)
        if tx <= self.setup_tx:
            return False  # Delayed probes cannot reopen or shrink the announced stream.
        opened = bool(flags & wire.FLAG_OPEN)
        if self.count is not None and (count < self.count or (not self.open and (opened or count != self.count))):
            raise TransferError("SETUP changed the sealed packet count")
        if (not opened and (count < self.cumulative or self.max_seen >= count)) or ack_ms == 0:
            raise TransferError("inconsistent SETUP")
        self.largest_tx = max(self.largest_tx, tx)
        self.setup_tx = tx
        first_setup = self.count is None
        self.count = count
        self.open = opened
        if first_setup:
            self.session.configure(ack_ms / 1000, bool(flags & wire.FLAG_FSYNC))
        return True

    def data(self, body, now):
        if len(body) <= wire.DATA_HEADER.size:
            raise TransferError("empty DATA")
        tx, sequence = wire.DATA_HEADER.unpack_from(body)
        self.largest_tx = max(self.largest_tx, tx)
        if self.count is not None and not self.open and sequence >= self.count:
            raise TransferError("DATA beyond the announced stream")
        if sequence < self.cumulative or sequence in self.buffer:
            return
        payload = body[wire.DATA_HEADER.size:]
        if sequence != self.cumulative:
            if self.buffered + len(payload) > self.session.max_buffer_bytes:
                return  # Beyond the reassembly budget; reported missing and repaired later.
            self.buffer[sequence] = bytes(payload)
            self.buffered += len(payload)
        if sequence > self.max_seen + 1:
            self.session.report_due = True
        self.max_seen = max(self.max_seen, sequence)
        if sequence != self.cumulative:
            return
        self.session.consume(payload)
        self.cumulative += 1
        buffer = self.buffer
        while self.cumulative in buffer:
            payload = buffer.pop(self.cumulative)
            self.buffered -= len(payload)
            self.session.consume(payload)
            self.cumulative += 1

    def missing(self):
        ranges = []
        previous = self.cumulative
        for sequence in sorted(self.buffer):
            if sequence > previous:
                ranges.append((previous, sequence))
                if len(ranges) == wire.MAX_REPORT_RANGES:
                    return ranges
            previous = sequence + 1
        if self.count is not None and previous < self.count:
            ranges.append((previous, self.count))
        return ranges

    def report(self):
        return wire.encode_report(self.largest_tx, self.cumulative, self.missing())

    def release(self):
        self.buffer.clear()
        self.buffered = 0


SPRINT = StreamProtocol(
    name="sprint",
    title="Sprint",
    summary="paced UDP stream with loss-report repair",
    module="protocols.sprint",
    port=9100,
    framing=wire.FRAMING,
    options=SprintOptions,
    settings=SETTINGS,
    sender=SprintSender,
    reassembly=SprintReassembly,
    decoder=wire.CapturedFiles,
    description=__doc__,
)

__all__ = ["SETTINGS", "SPRINT", "SprintOptions", "SprintReassembly", "SprintSender"]
