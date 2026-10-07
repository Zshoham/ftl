"""Goodput from packet captures: transfer payload that reached the receiver for the first time.

A protocol's lab integration supplies a *decoder* that maps one captured
forward segment to the byte range of the transfer it carries,
``(stream, start, end, file)``: ``stream`` identifies one byte space (a TCP
connection, a BSR file), ``[start, end)`` the payload bytes in it, and ``file``
the relative path of the workload file the segment belongs to, or ``None`` when
the protocol does not reveal it. A segment that packs several files may map to
a list of such ranges. Segments that carry no transfer payload map to
``None``, or to an empty range when they still mark a file's first packet.

:func:`wire_delivery` runs one decoder over the sender's capture first (when
each file's first packet was sent) and then over the receiver's capture, where
a :class:`Coverage` of the byte ranges already received splits every arrival
into first-time bytes (goodput) and bytes the receiver already had
(duplicates). A retransmission that fills a hole counts; one that repeats bytes
that had already arrived does not.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections.abc import Callable, Hashable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from ftlbench.reporting.capture import TCP, Segment, forward_segments

PayloadRange = tuple[Hashable, int, int, str | None]
Decoder = Callable[[Segment], PayloadRange | list[PayloadRange] | None]


def _ranges(decoded: PayloadRange | list[PayloadRange] | None) -> list[PayloadRange]:
    if decoded is None:
        return []
    return decoded if isinstance(decoded, list) else [decoded]


_SEQUENCE_SPACE = 1 << 32


class Coverage:
    """The byte ranges received so far per stream, as sorted disjoint intervals."""

    def __init__(self) -> None:
        self._streams: dict[Hashable, tuple[list[int], list[int]]] = {}

    def add(self, stream: Hashable, start: int, end: int) -> int:
        """Record ``[start, end)`` and return how many of its bytes were not covered before."""
        if end <= start:
            return 0
        starts, ends = self._streams.setdefault(stream, ([], []))
        # Every interval that overlaps or touches [start, end) merges into one.
        low = bisect_left(ends, start)
        high = bisect_right(starts, end)
        covered = sum(max(0, min(ends[index], end) - max(starts[index], start)) for index in range(low, high))
        new = end - start - covered
        if low < high:
            start, end = min(start, starts[low]), max(end, ends[high - 1])
        starts[low:high] = [start]
        ends[low:high] = [end]
        return new


class TcpStreams:
    """Decoder for TCP transfers: each connection's payload is one byte stream.

    Sequence numbers are made relative to the first byte after the SYN (or to
    the first segment seen) and unwrapped across the 32-bit space. Connections
    to ``exclude_ports`` (an FTP control connection) carry no transfer payload.
    With ``files``, the n-th other connection carries ``files[n]``, which holds
    for a client that opens one data connection per file in order (FTP).
    """

    def __init__(self, *, exclude_ports: Iterable[int] = (), files: Sequence[str] | None = None) -> None:
        self.exclude_ports = frozenset(exclude_ports)
        self.files = None if files is None else tuple(files)
        self._streams: dict[tuple, tuple[int, int, str | None]] = {}

    def __call__(self, segment: Segment) -> PayloadRange | None:
        if segment.transport != TCP or segment.destination_port in self.exclude_ports:
            return None
        key = (segment.source, segment.source_port, segment.destination, segment.destination_port)
        stream = self._streams.get(key)
        first = segment.sequence + segment.syn
        if stream is None:
            index = len(self._streams)
            path = self.files[index] if self.files is not None and index < len(self.files) else None
            stream = (first, 0, path)
        reference, last, path = stream
        relative = (first - reference) % _SEQUENCE_SPACE
        relative += (last - relative + _SEQUENCE_SPACE // 2) // _SEQUENCE_SPACE * _SEQUENCE_SPACE
        self._streams[key] = (reference, max(last, relative), path)
        return key, relative, relative + len(segment.payload), path


@dataclass(frozen=True, slots=True)
class WireDelivery:
    """What one trial's captures say about payload delivery.

    ``goodput`` holds ``(arrival_ns, bytes)`` of first-time payload at the
    receiver; ``duplicate_bytes`` the payload that arrived again;
    ``first_sent_ns`` the first packet the sender sent for each attributed file.
    """

    goodput: tuple[tuple[int, int], ...]
    duplicate_bytes: int
    first_sent_ns: Mapping[str, int]


def wire_delivery(sender_capture: Path, receiver_capture: Path, *, sender_ip: str, receiver_ip: str,
                  decoder: Decoder) -> WireDelivery:
    """Run one fresh ``decoder`` over the sender's forward frames, then over the receiver's."""
    endpoints = {"sender_ip": sender_ip, "receiver_ip": receiver_ip}
    first_sent: dict[str, int] = {}
    for timestamp, segment in forward_segments(sender_capture, **endpoints):
        for decoded in _ranges(decoder(segment)):
            if decoded[3] is not None:
                first_sent.setdefault(decoded[3], timestamp)
    coverage = Coverage()
    goodput: list[tuple[int, int]] = []
    duplicate = 0
    for timestamp, segment in forward_segments(receiver_capture, **endpoints):
        new_bytes = 0
        for stream, start, end, _path in _ranges(decoder(segment)):
            new = coverage.add(stream, start, end)
            duplicate += max(end - start, 0) - new
            new_bytes += new
        if new_bytes:
            goodput.append((timestamp, new_bytes))
    return WireDelivery(tuple(goodput), duplicate, first_sent)


__all__ = ["Coverage", "Decoder", "PayloadRange", "TcpStreams", "WireDelivery", "wire_delivery"]
