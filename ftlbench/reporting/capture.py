"""Packet-capture reading for the lab's per-trial captures.

The reader understands classic PCAP (both byte orders, microsecond and
nanosecond timestamps) and PCAPNG (section header, interface description, and
enhanced packet blocks, including per-interface timestamp resolution/offset and
sections that switch byte order). It yields the sender/receiver frames of one
capture and, from captures at both ends of a link, which frames one end sent
and the other never received. Timestamps are kept as integer nanoseconds, and
malformed, truncated, untimestamped, or unsupported records raise instead of
being guessed at.
"""
from __future__ import annotations

import hashlib
import ipaddress
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
LINKTYPE_LINUX_SLL2 = 276

_ETHERTYPE_IPV4 = 0x0800
_ETHERTYPE_IPV6 = 0x86DD
_ETHERTYPE_VLAN = (0x8100, 0x88A8, 0x9100)
_MAX_VLAN_TAGS = 4

_MAX_BLOCK_BYTES = 1 << 26
_MAX_FRAME_BYTES = 1 << 26
_SKIP_CHUNK = 1 << 16

_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000),  # little endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1_000),  # big endian, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1),  # little endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1),  # big endian, nanoseconds
}
_PCAPNG_BLOCK_TYPE_SHB = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BOM_BIG = b"\x1a\x2b\x3c\x4d"
_PCAPNG_BOM_LITTLE = b"\x4d\x3c\x2b\x1a"

_BLOCK_IDB = 1
_BLOCK_OBSOLETE_PACKET = 2
_BLOCK_SIMPLE_PACKET = 3
_BLOCK_EPB = 6

_OPT_END = 0
_OPT_IF_TSRESOL = 9
_OPT_IF_TSOFFSET = 14

_FORWARD = 0
_REVERSE = 1
_OTHER = 2

_PCAPNG_DEFAULT_RESOLUTION = (1_000, 1)  # multiplier, divisor


class CaptureError(ValueError):
    """Malformed, truncated, or unsupported capture file."""


@dataclass(frozen=True, slots=True)
class _Record:
    timestamp_ns: int
    linktype: int
    original_length: int
    header: bytes


@dataclass(frozen=True, slots=True)
class _Interface:
    linktype: int
    multiplier: int
    divisor: int
    offset_ns: int


class _Reader:
    """Bounded reader that knows the file size when the stream is seekable."""

    __slots__ = ("stream", "size")

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream
        try:
            seekable = bool(stream.seekable())
        except (AttributeError, OSError, ValueError):
            seekable = False
        self.size: int | None = None
        if seekable:
            stream.seek(0, 2)
            self.size = stream.tell()
            stream.seek(0)

    def read_exact(self, count: int, what: str) -> bytes:
        if count <= 0:
            return b""
        if self.size is not None and self.stream.tell() + count > self.size:
            raise CaptureError(f"truncated {what}")
        data = self.stream.read(count)
        while len(data) < count:
            more = self.stream.read(count - len(data))
            if not more:
                raise CaptureError(f"truncated {what}")
            data += more
        return data

    def skip(self, count: int, what: str) -> None:
        if count <= 0:
            return
        if self.size is not None:
            end = self.stream.tell() + count
            if end > self.size:
                raise CaptureError(f"truncated {what}")
            self.stream.seek(end)
            return
        while count > 0:
            chunk = self.stream.read(min(count, _SKIP_CHUNK))
            if not chunk:
                raise CaptureError(f"truncated {what}")
            count -= len(chunk)


def _check_block_length(length: int, what: str) -> int:
    if length < 12 or length % 4 != 0 or length > _MAX_BLOCK_BYTES:
        raise CaptureError(f"{what} declares an invalid block length of {length} bytes")
    return length


def _check_frame_lengths(captured: int, original: int, what: str) -> None:
    if captured > _MAX_FRAME_BYTES:
        raise CaptureError(f"{what} captured length of {captured} bytes exceeds the supported frame bound")
    if original > _MAX_FRAME_BYTES:
        raise CaptureError(f"{what} original length of {original} bytes exceeds the supported frame bound")
    if original < captured:
        raise CaptureError(f"{what} original length of {original} bytes is shorter than its captured length")


def _iter_records(reader: _Reader) -> Iterator[_Record]:
    magic = reader.read_exact(4, "capture file header")
    if magic == _PCAPNG_BLOCK_TYPE_SHB:
        yield from _iter_pcapng(reader, magic)
    elif magic in _PCAP_MAGIC:
        yield from _iter_pcap(reader, magic)
    else:
        raise CaptureError("file is neither a classic PCAP nor a PCAPNG capture")


def _iter_pcap(reader: _Reader, magic: bytes) -> Iterator[_Record]:
    endian, fraction_scale = _PCAP_MAGIC[magic]
    body = reader.read_exact(20, "PCAP file header")
    major, minor = struct.unpack(endian + "HH", body[:4])
    if major != 2:
        raise CaptureError(f"unsupported PCAP version {major}.{minor}; only version 2 is understood")
    _thiszone, _sigfigs, snaplen, network = struct.unpack(endian + "iIII", body[4:20])
    if snaplen == 0:
        raise CaptureError("PCAP header declares a zero snapshot length")
    linktype = network & 0x0FFFFFFF
    fraction_limit = 1_000_000 if fraction_scale == 1_000 else 1_000_000_000
    unit = "microsecond" if fraction_scale == 1_000 else "nanosecond"
    index = 0
    while True:
        index += 1
        head = reader.stream.read(16)
        if not head:
            return
        if len(head) < 16:
            raise CaptureError(f"truncated PCAP record header at packet {index}")
        seconds, fraction, captured, original = struct.unpack(endian + "IIII", head)
        if fraction >= fraction_limit:
            raise CaptureError(
                f"PCAP packet {index} has a {unit} timestamp fraction of {fraction}, beyond the {unit} range"
            )
        _check_frame_lengths(captured, original, f"PCAP packet {index}")
        timestamp_ns = seconds * 1_000_000_000 + fraction * fraction_scale
        header = reader.read_exact(captured, f"PCAP packet {index} data")
        yield _Record(timestamp_ns, linktype, original, header)


def _iter_pcapng(reader: _Reader, pending: bytes) -> Iterator[_Record]:
    endian: str | None = None
    interfaces: list[_Interface] = []
    first = True
    while True:
        if first and pending:
            head = pending + reader.read_exact(4, "pcapng block header")
        else:
            head = reader.stream.read(8)
            if not head:
                return
            if len(head) < 8:
                raise CaptureError("truncated pcapng block header")
        first = False
        if head == b"\x00" * 8:
            return  # trailing zero padding after the last block
        if head[:4] == _PCAPNG_BLOCK_TYPE_SHB:
            magic = reader.read_exact(4, "pcapng section header byte-order magic")
            if magic == _PCAPNG_BOM_BIG:
                endian = ">"
            elif magic == _PCAPNG_BOM_LITTLE:
                endian = "<"
            else:
                raise CaptureError("invalid pcapng section header byte-order magic")
            length = _check_block_length(struct.unpack(endian + "I", head[4:8])[0], "pcapng section header block")
            if length < 28:
                raise CaptureError("pcapng section header block is too short")
            version = struct.unpack(endian + "HH", reader.read_exact(4, "pcapng section header version"))
            if version[0] != 1:
                raise CaptureError(f"unsupported pcapng version {version[0]}.{version[1]}")
            reader.read_exact(8, "pcapng section length")
            reader.skip(length - 28, "pcapng section header block")
            _check_trailer(reader, endian, length, "pcapng section header block")
            interfaces = []
            continue
        if endian is None:
            raise CaptureError("pcapng file does not begin with a section header block")
        block_type, length = struct.unpack(endian + "II", head)
        _check_block_length(length, f"pcapng block of type {block_type}")
        if block_type == _BLOCK_IDB:
            if length < 20:
                raise CaptureError("pcapng interface description block is too short")
            linktype, _reserved, _snaplen = struct.unpack(
                endian + "HHI", reader.read_exact(8, "pcapng interface description block")
            )
            options = reader.read_exact(length - 20, "pcapng interface options")
            _check_trailer(reader, endian, length, "pcapng interface description block")
            interfaces.append(_Interface(linktype, *_interface_options(options, endian, len(interfaces))))
            continue
        if block_type == _BLOCK_EPB:
            if length < 32:
                raise CaptureError("pcapng enhanced packet block is too short")
            interface_id, ts_high, ts_low, captured, original = struct.unpack(
                endian + "IIIII", reader.read_exact(20, "pcapng enhanced packet block")
            )
            if interface_id >= len(interfaces):
                raise CaptureError(
                    f"pcapng packet references interface {interface_id} but the section describes {len(interfaces)}"
                )
            _check_frame_lengths(captured, original, f"pcapng packet on interface {interface_id}")
            padded = (captured + 3) & ~3
            available = length - 32
            if padded > available:
                raise CaptureError("pcapng enhanced packet block packet data exceeds its block length")
            header = reader.read_exact(captured, "pcapng packet data")
            reader.skip(available - captured, "pcapng enhanced packet block")
            _check_trailer(reader, endian, length, "pcapng enhanced packet block")
            interface = interfaces[interface_id]
            ticks = (ts_high << 32) | ts_low
            timestamp_ns = (
                ticks * interface.multiplier + interface.divisor // 2
            ) // interface.divisor + interface.offset_ns
            yield _Record(timestamp_ns, interface.linktype, original, header)
            continue
        if block_type in (_BLOCK_OBSOLETE_PACKET, _BLOCK_SIMPLE_PACKET):
            name = "obsolete packet block" if block_type == _BLOCK_OBSOLETE_PACKET else "simple packet block"
            raise CaptureError(
                f"unsupported pcapng {name} (type {block_type}); packet timestamps cannot be recovered from it"
            )
        reader.skip(length - 12, f"pcapng block of type {block_type}")
        _check_trailer(reader, endian, length, f"pcapng block of type {block_type}")


def _check_trailer(reader: _Reader, endian: str, length: int, what: str) -> None:
    trailer = struct.unpack(endian + "I", reader.read_exact(4, f"{what} trailer"))[0]
    if trailer != length:
        raise CaptureError(f"{what} repeats a trailing length of {trailer} instead of {length}")


def _interface_options(options: bytes, endian: str, index: int) -> tuple[int, int, int]:
    multiplier, divisor = _PCAPNG_DEFAULT_RESOLUTION
    offset_ns = 0
    position = 0
    while position + 4 <= len(options):
        code, size = struct.unpack_from(endian + "HH", options, position)
        position += 4
        if code == _OPT_END:
            if size != 0:
                raise CaptureError(f"pcapng interface {index} end-of-options marker has a nonzero length")
            break
        padded = (size + 3) & ~3
        if position + padded > len(options):
            raise CaptureError(f"pcapng interface {index} option {code} overruns its block")
        value = options[position : position + size]
        position += padded
        if code == _OPT_IF_TSRESOL:
            if size != 1:
                raise CaptureError(f"pcapng interface {index} if_tsresol option must be exactly one byte")
            multiplier, divisor = _resolution(value[0])
        elif code == _OPT_IF_TSOFFSET:
            if size != 8:
                raise CaptureError(f"pcapng interface {index} if_tsoffset option must be exactly eight bytes")
            offset_ns = struct.unpack(endian + "q", value)[0] * 1_000_000_000
    if position < len(options) and any(options[position:]):
        raise CaptureError(f"pcapng interface {index} has unexpected data after its options")
    return multiplier, divisor, offset_ns


def _resolution(exponent: int) -> tuple[int, int]:
    """Map an if_tsresol byte to nanosecond scaling: ns = ticks * multiplier / divisor."""
    if exponent & 0x80:
        return 1_000_000_000, 1 << (exponent & 0x7F)
    if exponent <= 9:
        return 10 ** (9 - exponent), 1
    return 1, 10 ** (exponent - 9)


def _addresses(frame: bytes, offset: int, version: int) -> tuple[int, bytes, bytes] | None:
    if version == 4:
        if len(frame) < offset + 20 or frame[offset] >> 4 != 4 or frame[offset] & 0x0F < 5:
            return None
        return 4, frame[offset + 12 : offset + 16], frame[offset + 16 : offset + 20]
    if version == 6:
        if len(frame) < offset + 40 or frame[offset] >> 4 != 6:
            return None
        return 6, frame[offset + 8 : offset + 24], frame[offset + 24 : offset + 40]
    return None


def _tagged_offset(frame: bytes, ethertype: int, offset: int) -> tuple[int, int] | None:
    tags = 0
    while ethertype in _ETHERTYPE_VLAN:
        if tags >= _MAX_VLAN_TAGS or len(frame) < offset + 4:
            return None
        ethertype = int.from_bytes(frame[offset + 2 : offset + 4], "big")
        offset += 4
        tags += 1
    if ethertype == _ETHERTYPE_IPV4:
        return 4, offset
    if ethertype == _ETHERTYPE_IPV6:
        return 6, offset
    return None


def _ip_offset(frame: bytes, linktype: int) -> tuple[int, int] | None:
    """The IP version and the offset of the IP header in one link-layer frame."""
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        return _tagged_offset(frame, int.from_bytes(frame[12:14], "big"), 14)
    if linktype == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            return None
        return _tagged_offset(frame, int.from_bytes(frame[14:16], "big"), 16)
    if linktype == LINKTYPE_LINUX_SLL2:
        if len(frame) < 20:
            return None
        return _tagged_offset(frame, int.from_bytes(frame[0:2], "big"), 20)
    if linktype == LINKTYPE_RAW:
        return (frame[0] >> 4, 0) if frame else None
    if linktype == LINKTYPE_IPV4:
        return 4, 0
    if linktype == LINKTYPE_IPV6:
        return 6, 0
    return None


def _ip_endpoints(frame: bytes, linktype: int) -> tuple[int, bytes, bytes] | None:
    located = _ip_offset(frame, linktype)
    return None if located is None else _addresses(frame, located[1], located[0])


TCP = 6
UDP = 17


@dataclass(frozen=True, slots=True)
class Segment:
    """One captured TCP segment or UDP datagram.

    ``transport`` is the IP protocol number (:data:`TCP` or :data:`UDP`);
    ``sequence`` is the TCP sequence number of the first payload byte (0 for
    UDP) and ``syn`` whether the TCP SYN flag is set. The payload ends where the
    IP packet ends, so link-layer padding is never payload.
    """

    transport: int
    source: bytes
    destination: bytes
    source_port: int
    destination_port: int
    sequence: int
    syn: bool
    payload: bytes


def _segment(frame: bytes, linktype: int) -> Segment | None:
    """The TCP or UDP segment in one frame; ``None`` for other traffic, IP fragments and truncated frames."""
    located = _ip_offset(frame, linktype)
    if located is None:
        return None
    version, offset = located
    if version == 4:
        if len(frame) < offset + 20 or frame[offset] >> 4 != 4:
            return None
        header = (frame[offset] & 0x0F) * 4
        end = offset + int.from_bytes(frame[offset + 2 : offset + 4], "big")
        # A set more-fragments flag or a nonzero fragment offset: not a whole segment.
        if header < 20 or end < offset + header or int.from_bytes(frame[offset + 6 : offset + 8], "big") & 0x3FFF:
            return None
        transport, start = frame[offset + 9], offset + header
        source, destination = frame[offset + 12 : offset + 16], frame[offset + 16 : offset + 20]
    elif version == 6:
        # Extension headers are not followed: the lab never sends them.
        if len(frame) < offset + 40 or frame[offset] >> 4 != 6:
            return None
        transport, start = frame[offset + 6], offset + 40
        end = start + int.from_bytes(frame[offset + 4 : offset + 6], "big")
        source, destination = frame[offset + 8 : offset + 24], frame[offset + 24 : offset + 40]
    else:
        return None
    if end > len(frame):
        return None
    body = frame[start:end]
    if transport == TCP:
        data = (body[12] >> 4) * 4 if len(body) >= 20 else 0
        if not 20 <= data <= len(body):
            return None
        source_port, destination_port, sequence = struct.unpack_from("!HHI", body)
        return Segment(TCP, source, destination, source_port, destination_port, sequence,
                       bool(body[13] & 0x02), body[data:])
    if transport == UDP:
        length = int.from_bytes(body[4:6], "big") if len(body) >= 8 else 0
        if not 8 <= length <= len(body):
            return None
        source_port, destination_port = struct.unpack_from("!HH", body)
        return Segment(UDP, source, destination, source_port, destination_port, 0, False, body[8:length])
    return None


_MAX_PENDING_DATAGRAMS = 4096


def _reassembled(frame: bytes, linktype: int, pending: dict) -> bytes | None:
    """``frame`` itself, unless it is an IPv4 fragment: then the whole datagram once its last piece arrives.

    Pieces of incomplete datagrams wait in ``pending`` (bounded; the oldest is
    evicted), keyed like the kernel's reassembly queue. A lost fragment loses
    the whole datagram, as it does at the receiver.
    """
    located = _ip_offset(frame, linktype)
    if located is None or located[0] != 4:
        return frame
    offset = located[1]
    if len(frame) < offset + 20:
        return frame
    flags = int.from_bytes(frame[offset + 6 : offset + 8], "big")
    if not flags & 0x3FFF:
        return frame
    header = (frame[offset] & 0x0F) * 4
    end = offset + int.from_bytes(frame[offset + 2 : offset + 4], "big")
    if header < 20 or end > len(frame) or end < offset + header:
        return None
    key = (frame[offset + 12 : offset + 20], frame[offset + 9], frame[offset + 4 : offset + 6])
    pieces = pending.pop(key, None) or {}
    start = (flags & 0x1FFF) * 8
    pieces[start] = frame[offset + header : end]
    if not flags & 0x2000:
        # The last piece ends the datagram; its headers stand in for the whole one.
        pieces[None] = (frame[: offset + header], start + len(pieces[start]))
    if None in pieces:
        prefix, total = pieces[None]
        body, position = bytearray(), 0
        while position < total and pieces.get(position):
            body += pieces[position]
            position += len(pieces[position])
        if position == total:
            whole = bytearray(prefix)
            whole[offset + 2 : offset + 4] = (header + total).to_bytes(2, "big")
            whole[offset + 6 : offset + 8] = b"\x00\x00"
            return bytes(whole) + bytes(body)
    pending[key] = pieces
    if len(pending) > _MAX_PENDING_DATAGRAMS:
        pending.pop(next(iter(pending)))
    return None


def forward_segments(path: Path, *, sender_ip: str, receiver_ip: str) -> Iterator[tuple[int, Segment]]:
    """``(timestamp_ns, segment)`` of every sender-to-receiver TCP or UDP frame, in capture order.

    An IPv4 datagram split into fragments is one segment, stamped with the
    arrival of the fragment that completed it.
    """
    endpoints = _endpoints(sender_ip, receiver_ip)
    pending: dict = {}
    with Path(path).open("rb") as stream:
        for record in _iter_records(_Reader(stream)):
            if _classify(record.header, record.linktype, endpoints) == _FORWARD:
                frame = _reassembled(record.header, record.linktype, pending)
                segment = None if frame is None else _segment(frame, record.linktype)
                if segment is not None:
                    yield record.timestamp_ns, segment


@dataclass(frozen=True, slots=True)
class _Endpoints:
    version: int
    sender: bytes
    receiver: bytes


def _parse_address(value: str, label: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be an IP address string")
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ValueError(f"{label} is not a valid IP address: {value!r}") from exc


def _endpoints(sender_ip: str, receiver_ip: str) -> _Endpoints:
    sender = _parse_address(sender_ip, "sender_ip")
    receiver = _parse_address(receiver_ip, "receiver_ip")
    if sender == receiver:
        raise ValueError(
            "sender_ip and receiver_ip are the same address; captured forward and reverse traffic cannot be told apart"
        )
    if sender.version != receiver.version:
        raise ValueError("sender_ip and receiver_ip must be the same address family")
    return _Endpoints(sender.version, sender.packed, receiver.packed)


def _classify(frame: bytes, linktype: int, endpoints: _Endpoints) -> int:
    parsed = _ip_endpoints(frame, linktype)
    if parsed is None:
        return _OTHER
    version, source, destination = parsed
    if version != endpoints.version:
        return _OTHER
    if source == endpoints.sender and destination == endpoints.receiver:
        return _FORWARD
    if source == endpoints.receiver and destination == endpoints.sender:
        return _REVERSE
    return _OTHER


@dataclass(frozen=True, slots=True)
class DirectionLoss:
    """One direction's frames as sent at one tap and received at the other.

    ``attempted_*`` count every frame the sending side's tap recorded.
    ``lost_*`` count attempted frames up to ``until`` that the receiving side's
    tap never recorded; unmatched frames attempted later were still unresolved
    when the captures stopped and are neither lost nor delivered.
    ``unmatched_arrivals`` counts received frames that no attempt accounts for,
    which only a capture that missed frames (or a duplicating link) produces.
    ``lost_times_ns`` holds the attempt timestamp and length of each lost frame.
    """

    attempted_frames: int
    attempted_bytes: int
    lost_frames: int
    lost_bytes: int
    unresolved_frames: int
    unmatched_arrivals: int
    lost_times_ns: tuple[tuple[int, int], ...]


def flow_frames(path: Path, *, sender_ip: str, receiver_ip: str) -> tuple[dict[str, list[tuple[int, int, bytes]]], int]:
    """Sender/receiver frames of one capture, per direction, in time order.

    Returns ``({"forward": [...], "reverse": [...]}, other)`` where each frame is
    ``(timestamp_ns, original_length, digest)``; the digest covers the whole
    captured frame, so the same frame captured at both ends of a link that does
    not rewrite frames has the same digest. ``other`` counts every frame that is
    not sender/receiver IP traffic.
    """
    endpoints = _endpoints(sender_ip, receiver_ip)
    frames: dict[str, list[tuple[int, int, bytes]]] = {"forward": [], "reverse": []}
    names = {_FORWARD: "forward", _REVERSE: "reverse"}
    other = 0
    with Path(path).open("rb") as stream:
        for record in _iter_records(_Reader(stream)):
            direction = names.get(_classify(record.header, record.linktype, endpoints))
            if direction is None:
                other += 1
            else:
                digest = hashlib.blake2b(record.header, digest_size=16).digest()
                frames[direction].append((record.timestamp_ns, record.original_length, digest))
    for series in frames.values():
        series.sort(key=lambda item: item[0])
    return frames, other


def _match(sent: list[tuple[int, int, bytes]], received: list[tuple[int, int, bytes]],
           until_ns: int | None) -> DirectionLoss:
    # Every arrival counts, even one recorded after ``until_ns``: a frame the link
    # released before then can reach the far tap a little later.
    arrivals: dict[bytes, int] = {}
    for _timestamp, _length, digest in received:
        arrivals[digest] = arrivals.get(digest, 0) + 1
    lost: list[tuple[int, int]] = []
    unresolved = 0
    for timestamp, length, digest in sent:
        if arrivals.get(digest):
            arrivals[digest] -= 1
        elif until_ns is not None and timestamp > until_ns:
            unresolved += 1
        else:
            lost.append((timestamp, length))
    return DirectionLoss(
        attempted_frames=len(sent),
        attempted_bytes=sum(length for _timestamp, length, _digest in sent),
        lost_frames=len(lost),
        lost_bytes=sum(length for _timestamp, length in lost),
        unresolved_frames=unresolved,
        unmatched_arrivals=sum(arrivals.values()),
        lost_times_ns=tuple(lost),
    )


def link_loss(sender_capture: Path, receiver_capture: Path, *, sender_ip: str, receiver_ip: str,
              until_epoch_s: float | None = None) -> dict:
    """Per-direction attempts and losses from captures taken at both ends of an impaired link.

    The sender's capture records forward frames as sent and reverse frames as
    received; the receiver's capture the opposite. Frames are matched by a
    digest of their full captured bytes, so the link must not rewrite frames
    and both captures must record whole frames. ``until_epoch_s`` is the time by
    which the link had delivered or dropped every frame sent before it; later
    attempts are reported as unresolved rather than lost. Returns
    ``{"forward": DirectionLoss, "reverse": DirectionLoss, "other_frames": int}``
    where ``other_frames`` counts frames in either capture that are not
    sender/receiver IP traffic.
    """
    at_sender, other_sender = flow_frames(sender_capture, sender_ip=sender_ip, receiver_ip=receiver_ip)
    at_receiver, other_receiver = flow_frames(receiver_capture, sender_ip=sender_ip, receiver_ip=receiver_ip)
    until_ns = None if until_epoch_s is None else int(until_epoch_s * 1_000_000_000)
    return {
        "forward": _match(at_sender["forward"], at_receiver["forward"], until_ns),
        "reverse": _match(at_receiver["reverse"], at_sender["reverse"], until_ns),
        "other_frames": other_sender + other_receiver,
    }
