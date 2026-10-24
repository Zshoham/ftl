"""Native Kermit framing and capture goodput (not a reliable carrier).

Frame layout, sequence numbers, quoting and repeats are specified at
https://www.kermitproject.org/kpackets.html. The native endpoints negotiate
block check 3, an eight-bit channel, '#' quoting and '~' repeats; locking
shift is disabled. Capture decoding deliberately does not verify data CRCs.
"""
from dataclasses import dataclass

from ftlbench.api import PayloadRange, Segment


MAX_DATA = 9024
MAX_PACKET = MAX_DATA + 8
SLOT_BYTES = MAX_DATA * 94


def wire_name(relative: str) -> bytes:
    """The as-name the sender gives C-Kermit and the F packet carries.

    The explicit ``./`` keeps a name literal and relative. The adapter encodes
    it and the capture decoder matches it, so both must use this one function.
    """
    return ("./" + relative).encode("utf-8")


def _packet_size(packet: bytes | bytearray) -> int | None:
    """Validate an available header and return its total wire length."""
    if not packet or packet[0] != 1:
        raise ValueError("Kermit packet must start with SOH")
    if len(packet) < 2:
        return None
    length = packet[1] - 32
    if length != 0 and not 3 <= length <= 95:
        raise ValueError("invalid Kermit packet length")
    if len(packet) >= 3 and not 32 <= packet[2] <= 95:
        raise ValueError("invalid Kermit sequence")
    if len(packet) >= 4 and not 65 <= packet[3] <= 90:
        raise ValueError("invalid Kermit packet type")
    if length:
        return length + 3
    for value in packet[4:6]:
        if not 32 <= value <= 126:
            raise ValueError("invalid Kermit long length")
    if len(packet) < 7:
        return None
    if not 32 <= packet[6] <= 95:
        raise ValueError("invalid Kermit header check")
    length = (packet[4] - 32) * 95 + packet[5] - 32
    if not 1 <= length <= MAX_DATA:
        raise ValueError("invalid Kermit long packet length")
    return length + 8


def extract_packets(buffer: bytearray) -> list[bytes]:
    """Consume complete packets, discarding native preamble text and padding.

    Length fields, not control-character delimiters, locate packet ends. An
    incomplete final packet remains in ``buffer`` for the next stream read.
    Malformed framing raises ``ValueError`` rather than silently resyncing.
    """
    packets = []
    while buffer:
        start = buffer.find(b"\x01")
        if start < 0:
            buffer.clear()
            break
        if start:
            del buffer[:start]
        size = _packet_size(buffer)
        if size is None or len(buffer) < size:
            break
        if buffer[size - 1] != 13:
            raise ValueError("Kermit packet must end with CR")
        packets.append(bytes(buffer[:size]))
        del buffer[:size]
    return packets


def _decode(data: bytes) -> bytes:
    """Undo control quoting and repeat compression, preserving the high bit."""
    decoded = bytearray()
    index = 0
    while index < len(data):
        count = 1
        value = data[index]
        index += 1
        if value == ord("~"):
            if index + 1 >= len(data) or not 33 <= data[index] <= 126:
                raise ValueError("invalid Kermit repeat")
            count = data[index] - 32
            value = data[index + 1]
            index += 2
        if value == ord("#"):
            if index >= len(data):
                raise ValueError("incomplete Kermit control quote")
            value = data[index]
            index += 1
            if 63 <= (value & 127) <= 95:
                value ^= 64
        decoded.extend(bytes((value,)) * count)
    return bytes(decoded)


@dataclass
class _Flow:
    sequence: int = 0
    relative: str | None = None


class CapturedKermit:
    """Map F/D packets to file ranges; replay sender then receiver capture.

    Each S packet resets flow-local sequence unwrapping, including when the
    receiver capture starts after the entire sender capture. Kermit windows
    hold at most 32 slots (FAST uses 30), so the nearest six-bit sequence is
    unambiguous except the exact half turn, which is ignored. Repeated D
    packets return the same range, allowing goodput coverage to exclude
    retransmissions.
    Slots need not be contiguous file offsets: a repeat can expand each wire
    byte up to 94 times. F marks first-sent even for an empty file.
    """

    def __init__(self, files):
        self.names = {wire_name(relative): relative for relative in files}
        self.flows: dict[tuple, _Flow] = {}

    def __call__(self, segment: Segment) -> PayloadRange | None:
        packet = segment.payload
        if segment.transport != 17:
            return None
        try:
            size = _packet_size(packet)
        except ValueError:
            return None
        if size != len(packet) or packet[-1] != 13:
            return None
        kind = packet[3]
        check = 1 if kind == ord("S") else 3
        start = 7 if packet[1] == 32 else 4
        if len(packet) < start + check + 1:
            return None
        if any(not 32 <= value <= 95 for value in packet[-check - 1:-1]):
            return None
        flow_key = (segment.source, segment.source_port, segment.destination, segment.destination_port)
        sequence = packet[2] - 32
        if kind == ord("S"):
            if sequence == 0:
                self.flows[flow_key] = _Flow()
            return None
        flow = self.flows.get(flow_key)
        if flow is None or kind not in b"FADZB":
            return None
        if kind in b"FD":
            try:
                data = _decode(packet[start:-check - 1])
            except ValueError:
                return None
            if kind == ord("F"):
                relative = self.names.get(data)
                if relative is None:
                    return None
                if flow.relative != relative:
                    flow.relative = relative
                    flow.sequence = sequence
                return (flow_key, relative), 0, 0, relative
        delta = (sequence - flow.sequence + 32) % 64 - 32
        slot = flow.sequence + delta
        if delta == -32 or slot < 0:
            return None
        flow.sequence = max(flow.sequence, slot)
        if kind != ord("D") or flow.relative is None or len(data) > SLOT_BYTES:
            return None
        start = slot * SLOT_BYTES
        return (flow_key, flow.relative), start, start + len(data), flow.relative
