"""Goodput counts transfer payload the first time it reaches the receiver, and nothing else."""
import json
import struct
import tempfile
import unittest
from pathlib import Path

from protocols.bsr import wire
from protocols.sprint import wire as sprint_wire
from protocols.reliable import DataFrame
from ftlbench.reporting.capture import flow_frames
from ftlbench.reporting.goodput import TcpStreams
from ftlbench.reporting.wire import observe_wire

EPOCH = 1_700_000_000
SENDER, RECEIVER = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])
ENDS = {"sender_ip": "10.0.0.1", "receiver_ip": "10.0.0.2"}


def _ethernet(ip_packet):
    frame = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack("!H", 0x0800) + ip_packet
    return frame + b"\x00" * max(0, 60 - len(frame))  # link padding for short frames


def _ipv4(protocol, body):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0x4000, 64, protocol, 0,
                       SENDER, RECEIVER) + body


def tcp(source_port, destination_port, sequence, payload=b"", syn=False):
    header = struct.pack("!HHIIBBHHH", source_port, destination_port, sequence % (1 << 32), 0, 5 << 4,
                         0x02 if syn else 0x18, 65535, 0, 0)
    return _ethernet(_ipv4(6, header + payload))


def udp(payload):
    return _ethernet(_ipv4(17, struct.pack("!HHHH", 5000, 9000, 8 + len(payload), 0) + payload))


def pcap(frames):
    out = bytearray(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 65535, 1))
    for index, frame in enumerate(frames):
        out += struct.pack("<IIII", EPOCH + index, 0, len(frame), len(frame)) + frame
    return bytes(out)


def delivery(sent, received, decoder):
    with tempfile.TemporaryDirectory() as directory:
        sender, receiver = Path(directory) / "s.pcap", Path(directory) / "r.pcap"
        sender.write_bytes(pcap(sent))
        receiver.write_bytes(pcap(received))
        return observe_wire(sender, receiver, **ENDS, decoder=decoder).delivery


class TcpGoodputTests(unittest.TestCase):
    def test_retransmissions_count_only_the_bytes_the_receiver_lacked(self):
        # The initial sequence number sits just below the 32-bit wrap.
        isn = (1 << 32) - 1500
        a, b, c = (tcp(4000, 80, isn + 1 + 1000 * index, bytes(1000)) for index in range(3))
        retransmission = tcp(4000, 80, isn + 1 + 1000, bytes(1500))  # repeats B and half of C
        keepalive = tcp(4000, 80, isn + 1, b"\x00")  # one byte the receiver already has
        sent = [tcp(4000, 80, isn, syn=True), a, b, c, retransmission, keepalive]
        received = [tcp(4000, 80, isn, syn=True), a, c, retransmission, keepalive]  # B was lost
        result = delivery(sent, received, TcpStreams())
        self.assertEqual(sum(size for _, size in result.goodput), 3000)
        self.assertEqual(result.duplicate_bytes, 501)
        self.assertEqual(result.first_sent_ns, {})

    def test_ftp_goodput_skips_the_control_connection_and_names_each_data_connection_file(self):
        control = [tcp(4000, 21, 100, b"STOR first.bin\r\n"), tcp(4000, 21, 116, b"STOR second.bin\r\n")]
        first = [tcp(4001, 50000, 7, syn=True), tcp(4001, 50000, 8, b"x" * 300)]
        second = [tcp(4002, 50001, 9, syn=True), tcp(4002, 50001, 10, b"y" * 200)]
        frames = [control[0], *first, control[1], *second]
        result = delivery(frames, frames, TcpStreams(exclude_ports=(21,), files=["first.bin", "second.bin"]))
        self.assertEqual(sum(size for _, size in result.goodput), 500)
        self.assertEqual(result.first_sent_ns, {"first.bin": (EPOCH + 1) * 10**9,
                                                "second.bin": (EPOCH + 4) * 10**9})


class BsrGoodputTests(unittest.TestCase):
    def test_file_bytes_exclude_the_manifest_and_duplicates_count_once(self):
        key, session = bytes(32), bytes(range(16))
        content = bytes(range(256)) * 8  # 2048 file bytes
        manifest = json.dumps({"path": "dir/data.bin", "size": len(content)}).encode()
        virtual = struct.pack("!I", len(manifest)) + manifest + content

        def datagram(sequence, offset, length):
            body = virtual[offset:offset + length]
            return udp(wire.encode(session, wire.DATA, DataFrame(sequence, 3, len(virtual), offset, len(body)),
                                   key, body))

        frames = [datagram(index, offset, 1024) for index, offset in enumerate(range(0, len(virtual), 1024))]
        received = [frames[0], frames[2], frames[1], frames[2]]  # the last frame arrives twice
        result = delivery(frames, received, wire.CapturedFiles())
        self.assertEqual(sum(size for _, size in result.goodput), len(content))
        self.assertEqual(result.duplicate_bytes, len(virtual) - 2048)
        self.assertEqual(result.first_sent_ns, {"dir/data.bin": EPOCH * 10**9})


class SprintGoodputTests(unittest.TestCase):
    def test_packed_files_map_to_their_contents_and_repairs_fill_only_holes(self):
        files = [("a/first.bin", bytes(range(90))), ("empty", b""), ("second.bin", b"z" * 25)]
        stream = b"".join(sprint_wire.record_header(name, len(data)) + data for name, data in files)
        size = 40

        def datagram(tx, sequence):
            body = sprint_wire.DATA_HEADER.pack(tx, sequence) + stream[sequence * size:(sequence + 1) * size]
            return udp(sprint_wire.FRAMING.seal(bytes(32), sprint_wire.DATA, 7, body))

        count = -(-len(stream) // size)
        sent = [datagram(sequence + 1, sequence) for sequence in range(count)]
        repair = datagram(count + 1, 1)
        received = [sent[0], *sent[2:], repair, sent[3]]  # sequence 1 lost, then repaired; 3 arrives twice
        result = delivery([*sent, repair], received, sprint_wire.CapturedFiles())
        self.assertEqual(sum(size for _, size in result.goodput), 115)
        # Sequence 3 is stream bytes [120, 160): the rest of a header, then 14 bytes of second.bin.
        self.assertEqual(result.duplicate_bytes, 14)
        # Headers are excluded, and every file, even an empty one, has a first packet.
        self.assertEqual(set(result.first_sent_ns), {"a/first.bin", "empty", "second.bin"})
        self.assertEqual(result.first_sent_ns["a/first.bin"], EPOCH * 10**9)


class FragmentTests(unittest.TestCase):
    def test_a_fragmented_datagram_is_one_segment_once_every_piece_arrived(self):
        def fragments(identification, payload, keep=lambda index: True):
            datagram = struct.pack("!HHHH", 5000, 9000, 8 + len(payload), 0) + payload
            pieces = [datagram[start:start + 1480] for start in range(0, len(datagram), 1480)]
            frames = []
            for index, piece in enumerate(pieces):
                flags = (0x2000 if index < len(pieces) - 1 else 0) | index * 1480 // 8
                header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(piece), identification, flags, 64, 17, 0,
                                     SENDER, RECEIVER)
                if keep(index):
                    frames.append(_ethernet(header + piece))
            return frames

        whole = bytes(range(256)) * 16
        frames = [*fragments(1, whole[:3000]), *fragments(2, whole, keep=lambda index: index != 1), udp(b"single")]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "c.pcap"
            path.write_bytes(pcap(frames))
            segments = []
            flow_frames(path, **ENDS, on_segment=lambda timestamp, segment: segments.append((timestamp, segment)))
        # The second datagram lost a fragment, so it never becomes a segment.
        self.assertEqual([segment.payload for _, segment in segments], [whole[:3000], b"single"])
        self.assertEqual(segments[0][0], (EPOCH + 2) * 10**9)  # stamped when its last fragment arrived


if __name__ == "__main__":
    unittest.main()
