"""Reliability strategies shared by the stop-and-wait, selective-repeat and BSR transports.

All candidates use the same immutable DATA description: a globally increasing
chunk sequence number, file identity and size, byte offset, and payload length.
DATA costs 40 bytes plus its payload.  SelectiveRepeat returns a
16-byte ACK per packet; BatchedSelectiveRepeat returns a cumulative prefix and
up to ``ack_max_ranges`` positive received ranges at a cost of 24 + 16 bytes
per range.  StopAndWait is SelectiveRepeat with a one-packet window.

Forward DATA and repairs share one byte-rate pacer, and all feedback shares a
separate pacer.  Retransmission is selective and deadline-driven.  Files are
chunked only as pacer/window space becomes available, so the strategy never
allocates payloads or a file-sized chunk list.  The strategies decide what to
send and when; ``protocols.bsr.transfer`` drives them through a
context and supplies the payload, authenticated framing and durable storage.
``retry_timeout_s`` must cover the link's round-trip delay and normal
serialization queues; too small a value creates needless repairs, while too
large a value needs a correspondingly long drain after tail loss or an outage.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import heapq
import math
from types import MappingProxyType
from typing import Any

__all__ = [
    "AckFrame", "BatchAck", "BatchedSelectiveRepeat", "DEFAULT_OPTIONS", "DataFrame", "File", "MODES",
    "Packet", "ProtocolOptions", "SelectiveRepeat", "StopAndWait",
]

_DATA_HEADER_BYTES = 40
_ACK_BYTES = 16
_BATCH_BASE_BYTES = 24
_BATCH_RANGE_BYTES = 16
_EPSILON = 1e-12

DEFAULT_OPTIONS = MappingProxyType({
    "send_rate_Bps": 3_800_000,
    "feedback_rate_Bps": 4_000,
    "payload_bytes": 1024,
    "window_packets": 65_536,
    "retry_timeout_s": 10.0,
    "ack_interval_s": 0.5,
    "ack_max_ranges": 64,
})
_INTEGER_OPTIONS = frozenset(("payload_bytes", "window_packets", "ack_max_ranges"))
_FLOAT_OPTIONS = frozenset(("send_rate_Bps", "feedback_rate_Bps", "retry_timeout_s", "ack_interval_s"))


@dataclass(frozen=True, slots=True)
class File:
    id: int
    size_bytes: int


@dataclass(frozen=True, slots=True)
class Packet:
    wire_bytes: int
    payload: Any = None
    category: str = "data"


@dataclass(frozen=True, slots=True)
class ProtocolOptions:
    send_rate_Bps: float
    feedback_rate_Bps: float
    payload_bytes: int
    window_packets: int
    retry_timeout_s: float
    ack_interval_s: float
    ack_max_ranges: int

    @classmethod
    def from_mapping(cls, supplied: Any, *, stop_and_wait: bool = False) -> "ProtocolOptions":
        if not hasattr(supplied, "items"):
            raise TypeError("protocol_options must be a mapping")
        unknown = set(supplied) - set(DEFAULT_OPTIONS)
        if unknown:
            raise ValueError("unknown protocol option(s): " + ", ".join(sorted(map(str, unknown))))
        values = dict(DEFAULT_OPTIONS)
        values.update(supplied)
        for key in _INTEGER_OPTIONS:
            value = values[key]
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{key} must be a positive integer")
        for key in _FLOAT_OPTIONS:
            value = values[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"{key} must be finite and positive")
            values[key] = float(value)
        if stop_and_wait:
            values["window_packets"] = 1
        return cls(
            send_rate_Bps=values["send_rate_Bps"],
            feedback_rate_Bps=values["feedback_rate_Bps"],
            payload_bytes=int(values["payload_bytes"]),
            window_packets=int(values["window_packets"]),
            retry_timeout_s=values["retry_timeout_s"],
            ack_interval_s=values["ack_interval_s"],
            ack_max_ranges=int(values["ack_max_ranges"]),
        )


@dataclass(frozen=True, slots=True)
class _QueuedFile:
    file_id: int
    size_bytes: int


@dataclass(frozen=True, slots=True)
class DataFrame:
    sequence: int
    file_id: int
    file_bytes: int
    offset: int
    payload_bytes: int


@dataclass(frozen=True, slots=True)
class AckFrame:
    sequence: int


@dataclass(frozen=True, slots=True)
class BatchAck:
    prefix: int
    ranges: tuple[tuple[int, int], ...]


@dataclass(slots=True)
class _Transmission:
    data: DataFrame
    deadline: float = 0.0
    generation: int = 0
    attempts: int = 0


@dataclass(slots=True)
class _Assembly:
    file_bytes: int
    next_offset: int
    offsets: set[int]
    max_sequence: int


class _Sender:
    def __init__(self, context: Any, options: ProtocolOptions, batched: bool):
        self.context = context
        self.options = options
        self.batched = batched
        self.files: deque[_QueuedFile] = deque()
        self.current_file: _QueuedFile | None = None
        self.current_offset = 0
        self.next_sequence = 0
        self.base_sequence = 0
        self.outstanding: dict[int, _Transmission] = {}
        self.deadlines: list[tuple[float, int, int]] = []
        self.next_send_at = 0.0
        self.wake_at: float | None = None
        self.wake_generation = 0
        self.recent_reports: deque[BatchAck] = deque()
        self.recent_report_set: set[BatchAck] = set()

    def on_start(self) -> None:
        pass

    def on_file(self, file: Any) -> None:
        file_id = getattr(file, "id", None)
        size = getattr(file, "size_bytes", None)
        if isinstance(file_id, bool) or not isinstance(file_id, int) or file_id < 0:
            raise ValueError("file id must be a non-negative integer")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise ValueError("file size must be a positive integer")
        self.files.append(_QueuedFile(file_id, size))
        self._pump()

    def on_packet(self, packet: Any) -> None:
        payload = getattr(packet, "payload", None)
        if self.batched:
            if type(payload) is not BatchAck or not self._valid_batch_packet(packet, payload):
                return
            if payload in self.recent_report_set:
                return
            self.recent_reports.append(payload)
            self.recent_report_set.add(payload)
            if len(self.recent_reports) > 128:
                self.recent_report_set.remove(self.recent_reports.popleft())
            self._ack_before(payload.prefix)
            for start, end in payload.ranges:
                for sequence in range(start, end + 1):
                    self._ack_one(sequence)
        else:
            if (type(payload) is not AckFrame or getattr(packet, "wire_bytes", None) != _ACK_BYTES
                    or getattr(packet, "category", None) != "control"):
                return
            self._ack_one(payload.sequence)
        self._advance_base()
        self._compact_deadlines()
        self._pump()

    def on_timer(self, token: Any) -> None:
        if token != ("sender", self.wake_generation):
            return
        self.wake_at = None
        self._pump()

    def _valid_batch_packet(self, packet: Any, ack: BatchAck) -> bool:
        if getattr(packet, "category", None) != "control":
            return False
        if isinstance(ack.prefix, bool) or not isinstance(ack.prefix, int) or not 0 <= ack.prefix <= self.next_sequence:
            return False
        if not isinstance(ack.ranges, tuple) or len(ack.ranges) > self.options.ack_max_ranges:
            return False
        previous_end = ack.prefix - 1
        for item in ack.ranges:
            if (not isinstance(item, tuple) or len(item) != 2
                    or any(isinstance(value, bool) or not isinstance(value, int) for value in item)):
                return False
            start, end = item
            if start < ack.prefix or start <= previous_end or end < start or end >= self.next_sequence:
                return False
            previous_end = end
        return getattr(packet, "wire_bytes", None) == _BATCH_BASE_BYTES + _BATCH_RANGE_BYTES * len(ack.ranges)

    def _ack_before(self, prefix: int) -> None:
        # This walk is amortized: base advances across each assigned sequence once.
        sequence = self.base_sequence
        while sequence < prefix:
            self.outstanding.pop(sequence, None)
            sequence += 1

    def _ack_one(self, sequence: int) -> None:
        if isinstance(sequence, bool) or not isinstance(sequence, int):
            return
        if self.base_sequence <= sequence < self.next_sequence:
            self.outstanding.pop(sequence, None)

    def _advance_base(self) -> None:
        while self.base_sequence < self.next_sequence and self.base_sequence not in self.outstanding:
            self.base_sequence += 1

    def _compact_deadlines(self) -> None:
        if not self.outstanding:
            self.deadlines.clear()
        elif len(self.deadlines) > max(1024, 2 * len(self.outstanding) + 64):
            self.deadlines = [
                (record.deadline, record.generation, sequence)
                for sequence, record in self.outstanding.items()
            ]
            heapq.heapify(self.deadlines)

    def _discard_stale_deadlines(self) -> None:
        while self.deadlines:
            _, generation, sequence = self.deadlines[0]
            record = self.outstanding.get(sequence)
            if record is not None and record.generation == generation:
                break
            heapq.heappop(self.deadlines)

    def _can_create(self) -> bool:
        has_file = self.current_file is not None or bool(self.files)
        return (has_file and len(self.outstanding) < self.options.window_packets
                and self.next_sequence - self.base_sequence < self.options.window_packets)

    def _new_transmission(self) -> _Transmission | None:
        if self.current_file is None:
            if not self.files:
                return None
            self.current_file = self.files.popleft()
            self.current_offset = 0
        file = self.current_file
        remaining = file.size_bytes - self.current_offset
        payload_bytes = min(self.options.payload_bytes, remaining)
        data = DataFrame(self.next_sequence, file.file_id, file.size_bytes, self.current_offset, payload_bytes)
        record = _Transmission(data)
        self.outstanding[self.next_sequence] = record
        self.next_sequence += 1
        self.current_offset += payload_bytes
        if self.current_offset == file.size_bytes:
            self.current_file = None
            self.current_offset = 0
        return record

    def _pump(self) -> None:
        now = self.context.now
        if now + _EPSILON < self.next_send_at:
            self._schedule(self.next_send_at)
            return
        self._discard_stale_deadlines()
        record: _Transmission | None = None
        if self.deadlines and self.deadlines[0][0] <= now + _EPSILON:
            _, generation, sequence = heapq.heappop(self.deadlines)
            candidate = self.outstanding.get(sequence)
            if candidate is not None and candidate.generation == generation:
                record = candidate
        if record is None and self._can_create():
            record = self._new_transmission()
        if record is not None:
            category = "data" if record.attempts == 0 else "repair"
            wire_bytes = _DATA_HEADER_BYTES + record.data.payload_bytes
            self.context.send(wire_bytes, record.data, category)
            record.attempts += 1
            record.generation += 1
            record.deadline = now + self.options.retry_timeout_s
            heapq.heappush(self.deadlines, (record.deadline, record.generation, record.data.sequence))
            self.next_send_at = now + self.context.frame_size(record.data, wire_bytes) / self.options.send_rate_Bps
        self._plan_wake()

    def _plan_wake(self) -> None:
        self._discard_stale_deadlines()
        candidates: list[float] = []
        if self._can_create():
            candidates.append(max(self.context.now, self.next_send_at))
        if self.deadlines:
            candidates.append(max(self.next_send_at, self.deadlines[0][0]))
        if candidates:
            self._schedule(min(candidates))

    def _schedule(self, when: float) -> None:
        when = max(when, self.context.now + 1e-9)
        if self.wake_at is not None and self.wake_at <= when + _EPSILON:
            return
        self.wake_generation += 1
        self.wake_at = when
        self.context.call_later(when - self.context.now, ("sender", self.wake_generation))


class _ReceiverBase:
    def __init__(self, context: Any, options: ProtocolOptions):
        self.context = context
        self.options = options
        self.prefix = 0
        self.received: set[int] = set()
        self.seen_metadata: dict[int, tuple[int, int, int, int]] = {}
        self.assemblies: dict[int, _Assembly] = {}
        # A tombstone is retained only until every sequence belonging to the
        # completed file is below the compacted receive prefix.
        self.completed: set[int] = set()
        self.completed_order: list[tuple[int, int]] = []

    def on_start(self) -> None:
        pass

    def on_file(self, file: Any) -> None:
        # File admission is a sender-side callback.
        pass

    def _accept(self, packet: Any) -> DataFrame | None:
        data = getattr(packet, "payload", None)
        if type(data) is not DataFrame or getattr(packet, "category", None) not in ("data", "repair"):
            return None
        integers = (data.sequence, data.file_id, data.file_bytes, data.offset, data.payload_bytes)
        if any(isinstance(value, bool) or not isinstance(value, int) for value in integers):
            return None
        if getattr(packet, "wire_bytes", None) != _DATA_HEADER_BYTES + data.payload_bytes:
            return None
        if data.sequence < 0 or data.file_id < 0 or data.file_bytes <= 0:
            return None
        if not (0 < data.payload_bytes <= self.options.payload_bytes):
            return None
        if data.offset < 0 or data.offset % self.options.payload_bytes != 0:
            return None
        expected_payload = min(self.options.payload_bytes, data.file_bytes - data.offset)
        if expected_payload <= 0 or data.payload_bytes != expected_payload:
            return None
        metadata = (data.file_id, data.file_bytes, data.offset, data.payload_bytes)
        if data.sequence < self.prefix:
            return data
        if data.sequence >= self.prefix + self.options.window_packets:
            return None
        if data.sequence in self.received:
            return data if self.seen_metadata.get(data.sequence) == metadata else None
        if data.file_id in self.completed:
            return None
        assembly = self.assemblies.get(data.file_id)
        if assembly is None:
            assembly = _Assembly(data.file_bytes, 0, set(), data.sequence)
            self.assemblies[data.file_id] = assembly
        elif assembly.file_bytes != data.file_bytes:
            return None
        # Offsets below next_offset have already been compacted.  A different
        # sequence claiming one is malformed rather than useful duplication.
        if data.offset < assembly.next_offset or data.offset in assembly.offsets:
            return None
        assembly.offsets.add(data.offset)
        assembly.max_sequence = max(assembly.max_sequence, data.sequence)
        while assembly.next_offset in assembly.offsets:
            assembly.offsets.remove(assembly.next_offset)
            assembly.next_offset += min(
                self.options.payload_bytes, assembly.file_bytes - assembly.next_offset
            )
        self.received.add(data.sequence)
        self.seen_metadata[data.sequence] = metadata
        self._compact_prefix()
        if assembly.next_offset == assembly.file_bytes:
            del self.assemblies[data.file_id]
            if assembly.max_sequence >= self.prefix:
                self.completed.add(data.file_id)
                heapq.heappush(self.completed_order, (assembly.max_sequence, data.file_id))
            self.context.commit(data.file_id)
        return data

    def _compact_prefix(self) -> None:
        while self.prefix in self.received:
            self.received.remove(self.prefix)
            self.seen_metadata.pop(self.prefix, None)
            self.prefix += 1
        self._prune_completed()

    def _prune_completed(self) -> None:
        while self.completed_order and self.completed_order[0][0] < self.prefix:
            _, file_id = heapq.heappop(self.completed_order)
            self.completed.remove(file_id)


class _AckReceiver(_ReceiverBase):
    def __init__(self, context: Any, options: ProtocolOptions):
        super().__init__(context, options)
        self.pending: deque[int] = deque()
        self.pending_set: set[int] = set()
        self.next_send_at = 0.0
        self.wake_at: float | None = None
        self.wake_generation = 0

    def on_packet(self, packet: Any) -> None:
        data = self._accept(packet)
        if data is None:
            return
        sequence = data.sequence
        if sequence not in self.pending_set:
            if len(self.pending) >= self.options.window_packets:
                discarded = self.pending.popleft()
                self.pending_set.remove(discarded)
            self.pending.append(sequence)
            self.pending_set.add(sequence)
        self._pump()

    def on_timer(self, token: Any) -> None:
        if token != ("ack", self.wake_generation):
            return
        self.wake_at = None
        self._pump()

    def _pump(self) -> None:
        if not self.pending:
            return
        now = self.context.now
        if now + _EPSILON < self.next_send_at:
            self._schedule(self.next_send_at)
            return
        sequence = self.pending.popleft()
        self.pending_set.remove(sequence)
        ack = AckFrame(sequence)
        self.context.send(_ACK_BYTES, ack, "control")
        self.next_send_at = now + self.context.frame_size(ack, _ACK_BYTES) / self.options.feedback_rate_Bps
        if self.pending:
            self._schedule(self.next_send_at)

    def _schedule(self, when: float) -> None:
        when = max(when, self.context.now + 1e-9)
        if self.wake_at is not None and self.wake_at <= when + _EPSILON:
            return
        self.wake_generation += 1
        self.wake_at = when
        self.context.call_later(when - self.context.now, ("ack", self.wake_generation))


class _BatchReceiver(_ReceiverBase):
    def __init__(self, context: Any, options: ProtocolOptions):
        super().__init__(context, options)
        self.dirty = False
        self.next_send_at = 0.0
        self.wake_at: float | None = None
        self.wake_generation = 0
        self.range_cursor = 0

    def on_packet(self, packet: Any) -> None:
        if self._accept(packet) is None:
            return
        self.dirty = True
        self._schedule(max(self.context.now + self.options.ack_interval_s, self.next_send_at))

    def on_timer(self, token: Any) -> None:
        if token != ("batch", self.wake_generation):
            return
        self.wake_at = None
        if not self.dirty and not self.received:
            return
        now = self.context.now
        if now + _EPSILON < self.next_send_at:
            self._schedule(self.next_send_at)
            return
        ranges = self._selected_ranges()
        ack = BatchAck(self.prefix, ranges)
        wire_bytes = _BATCH_BASE_BYTES + _BATCH_RANGE_BYTES * len(ranges)
        self.context.send(wire_bytes, ack, "control")
        self.next_send_at = now + self.context.frame_size(ack, wire_bytes) / self.options.feedback_rate_Bps
        self.dirty = False
        # Positive ranges prove there is a gap, hence unresolved sender state.
        # Continue periodic reports; a fully cumulative report stops until new
        # or duplicate DATA reawakens feedback (including after final ACK loss).
        if self.received:
            self._schedule(max(now + self.options.ack_interval_s, self.next_send_at))

    def _selected_ranges(self) -> tuple[tuple[int, int], ...]:
        ordered = sorted(self.received)
        ranges: list[tuple[int, int]] = []
        for sequence in ordered:
            if ranges and sequence == ranges[-1][1] + 1:
                ranges[-1] = (ranges[-1][0], sequence)
            else:
                ranges.append((sequence, sequence))
        if len(ranges) <= self.options.ack_max_ranges:
            self.range_cursor = 0
            return tuple(ranges)
        start = self.range_cursor % len(ranges)
        count = self.options.ack_max_ranges
        selected = [ranges[(start + index) % len(ranges)] for index in range(count)]
        self.range_cursor = (start + count) % len(ranges)
        selected.sort()
        return tuple(selected)

    def _schedule(self, when: float) -> None:
        when = max(when, self.context.now + 1e-9)
        if self.wake_at is not None and self.wake_at <= when + _EPSILON:
            return
        self.wake_generation += 1
        self.wake_at = when
        self.context.call_later(when - self.context.now, ("batch", self.wake_generation))


class _ProtocolFactory:
    _batched = False
    _stop_and_wait = False

    def __new__(cls, context: Any) -> Any:
        options = ProtocolOptions.from_mapping(context.options, stop_and_wait=cls._stop_and_wait)
        if context.side == "sender":
            return _Sender(context, options, cls._batched)
        if context.side == "receiver":
            receiver_type = _BatchReceiver if cls._batched else _AckReceiver
            return receiver_type(context, options)
        raise ValueError("context side must be sender or receiver")


class StopAndWait(_ProtocolFactory):
    """Reliable one-packet-at-a-time transfer with an ACK for every DATA."""

    _stop_and_wait = True


class SelectiveRepeat(_ProtocolFactory):
    """Paced sliding-window transfer with selective repair and per-DATA ACKs."""


class BatchedSelectiveRepeat(_ProtocolFactory):
    """Selective repeat using periodic cumulative and positive-range ACKs."""

    _batched = True


# Every reliable strategy by its protocol ID; the physical sender and receiver
# and the registry all select a strategy from this one table.
MODES = MappingProxyType({
    "stop-and-wait": StopAndWait,
    "selective-repeat": SelectiveRepeat,
    "bsr": BatchedSelectiveRepeat,
})
