import struct
import tempfile
import unittest
from pathlib import Path

from ftlbench.reporting.capture import CaptureError, flow_frames
from ftlbench.reporting.wire import observe_wire


def _no_payload(segment):
    return None


EPOCH = 1_700_000_000
SENDER = "10.0.0.1"
RECEIVER = "10.0.0.2"
OTHER = "192.168.0.9"

_PCAP_MAGIC = {
    ("<", 1_000): b"\xd4\xc3\xb2\xa1",
    (">", 1_000): b"\xa1\xb2\xc3\xd4",
    ("<", 1): b"\x4d\x3c\xb2\xa1",
    (">", 1): b"\xa1\xb2\x3c\x4d",
}
_BOM = {">": b"\x1a\x2b\x3c\x4d", "<": b"\x4d\x3c\x2b\x1a"}
_SHB = 0x0A0D0D0A


def ipv4(source, destination, size=20):
    header = bytes([0x45]) + b"\x00" * 11 + source + destination
    return header + b"\x00" * (size - len(header))


def ipv6(source, destination):
    return bytes([0x60]) + b"\x00" * 7 + source + destination


def ethernet(payload, ethertype=0x0800, vlan_tags=()):
    frame = b"\xaa" * 6 + b"\xbb" * 6
    for tag in vlan_tags:
        frame += struct.pack("!HH", 0x8100, tag)
    return frame + struct.pack("!H", ethertype) + payload


def cooked(payload, linktype=113):
    if linktype == 113:
        return struct.pack("!HHH", 0, 1, 6) + b"\x00" * 8 + struct.pack("!H", 0x0800) + payload
    return struct.pack("!HHIHBB", 0x0800, 0, 1, 1, 0, 6) + b"\x00" * 8 + payload


def pcap(packets, *, endian="<", scale=1_000, linktype=1, snaplen=65535):
    out = bytearray(_PCAP_MAGIC[(endian, scale)])
    out += struct.pack(endian + "HHiIII", 2, 4, 0, 0, snaplen, linktype)
    for seconds, fraction, frame, original in packets:
        out += struct.pack(endian + "IIII", seconds, fraction, len(frame), original) + frame
    return bytes(out)


def fraction(seconds, scale):
    return int(seconds * 1_000_000_000 / scale)


def block(block_type, body, endian="<"):
    body += b"\x00" * (-len(body) % 4)
    length = 12 + len(body)
    return struct.pack(endian + "II", block_type, length) + body + struct.pack(endian + "I", length)


def section(endian="<", version=(1, 0)):
    return block(_SHB, _BOM[endian] + struct.pack(endian + "HHq", version[0], version[1], -1), endian)


def interface(*, endian="<", linktype=1, tsresol=None, tsoffset=None):
    body = struct.pack(endian + "HHI", linktype, 0, 65535)
    if tsresol is not None:
        body += struct.pack(endian + "HH", 9, 1) + bytes([tsresol]) + b"\x00" * 3
    if tsoffset is not None:
        body += struct.pack(endian + "HH", 14, 8) + struct.pack(endian + "q", tsoffset)
    return block(1, body + struct.pack(endian + "HH", 0, 0), endian)


def enhanced(ticks, frame, *, endian="<", interface_id=0, original=None):
    original = len(frame) if original is None else original
    body = struct.pack(endian + "IIIII", interface_id, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), original)
    return block(6, body + frame, endian)


def ns(seconds, nanoseconds=0):
    return seconds * 1_000_000_000 + nanoseconds


class CaptureTests(unittest.TestCase):
    def read(self, data, sender_ip=SENDER, receiver_ip=RECEIVER):
        """``(forward, reverse, other)``: each direction as ``(timestamp_ns, original_length)`` pairs."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.bin"
            path.write_bytes(data)
            frames, other = flow_frames(path, sender_ip=sender_ip, receiver_ip=receiver_ip)
        pairs = {key: [(timestamp, length) for timestamp, length, _ in series] for key, series in frames.items()}
        return pairs["forward"], pairs["reverse"], other

    def assertRejected(self, data):
        with self.assertRaises(CaptureError):
            self.read(data)

    def test_pcap_byte_orders_and_timestamp_units_agree(self):
        forward = ethernet(ipv4(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])))
        reverse = ethernet(ipv4(bytes([10, 0, 0, 2]), bytes([10, 0, 0, 1])))
        for endian, scale in sorted(_PCAP_MAGIC):
            with self.subTest(endian=endian, scale=scale):
                packets = [
                    (EPOCH, 0, forward, len(forward)),
                    (EPOCH, fraction(0.1, scale), forward, len(forward)),
                    (EPOCH, fraction(0.25, scale), reverse, len(reverse)),
                ]
                sent, received, other = self.read(pcap(packets, endian=endian, scale=scale))
                self.assertEqual(sent, [(ns(EPOCH), len(forward)), (ns(EPOCH, 100_000_000), len(forward))])
                self.assertEqual(received, [(ns(EPOCH, 250_000_000), len(reverse))])
                self.assertEqual(other, 0)

    def test_pcapng_interfaces_apply_their_own_resolution_and_offset(self):
        forward = ethernet(ipv4(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])))
        data = (
            section()
            + interface(tsresol=9)
            + block(4, b"\x00" * 8)
            + interface(tsresol=0x86, tsoffset=1)
            + enhanced(0, forward, interface_id=0)
            + enhanced(32, forward, interface_id=1)
        )
        sent, _, _ = self.read(data)
        # Interface 1 counts 2^-6 s ticks and is offset by 1 s: 32 ticks is 1.5 s.
        self.assertEqual(sent, [(0, len(forward)), (1_500_000_000, len(forward))])

    def test_pcapng_section_can_change_byte_order(self):
        forward = ethernet(ipv4(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])))
        data = bytearray()
        for endian in (">", "<"):
            data += section(endian) + interface(endian=endian, tsresol=9)
            data += enhanced(0 if endian == ">" else 200_000_000, forward, endian=endian)
        sent, _, _ = self.read(bytes(data))
        self.assertEqual([timestamp for timestamp, _ in sent], [0, 200_000_000])

    def test_link_layer_offsets_including_vlan_are_understood(self):
        forward = ipv4(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
        reverse = ipv4(bytes([10, 0, 0, 2]), bytes([10, 0, 0, 1]))
        for linktype, frame in (
            (101, forward),
            (228, forward),
            (1, ethernet(forward, vlan_tags=(7, 42))),
            (113, cooked(reverse, 113)),
            (276, cooked(reverse, 276)),
        ):
            with self.subTest(linktype=linktype):
                sent, received, other = self.read(pcap([(EPOCH, 0, frame, len(frame))], linktype=linktype))
                self.assertEqual(len(sent) + len(received), 1)
                self.assertEqual(other, 0)

    def test_out_of_order_records_are_returned_in_time_order(self):
        frame = ethernet(ipv4(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])))
        packets = [(EPOCH + 1, 0, frame, len(frame)), (EPOCH, 0, frame, len(frame)), (EPOCH + 1, 0, frame, len(frame))]
        sent, _, _ = self.read(pcap(packets))
        self.assertEqual([timestamp for timestamp, _ in sent], [ns(EPOCH), ns(EPOCH + 1), ns(EPOCH + 1)])

    def test_truncated_frames_count_original_length(self):
        frame = ethernet(ipv4(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]), 100))
        sent, _, _ = self.read(pcap([(EPOCH, 0, frame[:40], len(frame))], snaplen=40))
        self.assertEqual(sent, [(ns(EPOCH), len(frame))])
        _, _, other = self.read(pcap([(EPOCH, 0, b"\x00" * 12, 12)]))
        self.assertEqual(other, 1)

    def test_unsupported_linktype_counts_everything_as_other(self):
        frame = b"\x00" * 48
        sent, received, other = self.read(pcap([(EPOCH, 0, frame, len(frame))], linktype=0))
        self.assertEqual((sent, received, other), ([], [], 1))

    def test_truncated_captures_are_rejected(self):
        forward = ethernet(ipv4(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])))
        cases = {
            "short file": b"\xd4\xc3\xb2\xa1\x02",
            "record header": pcap([(EPOCH, 0, forward, len(forward))])[:-20],
            "packet data": pcap([(EPOCH, 0, forward, len(forward))])[:-1],
            "pcapng block trailer": (section() + interface(tsresol=9) + enhanced(0, forward))[:-2],
            "pcapng packet data": (section() + interface(tsresol=9) + enhanced(0, forward))[:-30],
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                self.assertRejected(data)

    def test_untimestamped_and_unknown_packet_blocks_are_rejected(self):
        forward = ethernet(ipv4(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])))
        for block_type in (2, 3):
            with self.subTest(block_type=block_type):
                data = section() + interface(tsresol=9) + block(block_type, b"\x00\x00\x00\x00" + forward)
                self.assertRejected(data)

    def test_invalid_interface_and_record_lengths_are_rejected(self):
        frame = ethernet(ipv4(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])))
        cases = {
            "unknown interface": section() + interface(tsresol=9) + enhanced(0, frame, interface_id=1),
            "original shorter than captured": pcap([(EPOCH, 0, frame, len(frame) - 1)]),
            "bad fraction": pcap([(EPOCH, 1_000_000, frame, len(frame))]),
            "bad frame block": section() + interface(tsresol=9) + block(6, struct.pack("<IIIII", 0, 0, 0, 64, 64)),
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                self.assertRejected(data)

    def test_identical_invalid_or_unrelated_endpoints_are_handled_honestly(self):
        frame = ethernet(ipv4(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])))
        data = pcap([(EPOCH, 0, frame, len(frame))])
        with self.assertRaises(ValueError):
            self.read(data, sender_ip=SENDER, receiver_ip=SENDER)
        with self.assertRaises(ValueError):
            self.read(data, sender_ip="not an address")
        self.assertEqual(self.read(data, receiver_ip=OTHER), ([], [], 1))

    def test_captures_without_packet_records_are_not_invented(self):
        for name, data in (("pcap", pcap([])), ("pcapng", section() + interface(tsresol=9))):
            with self.subTest(format=name):
                self.assertEqual(self.read(data), ([], [], 0))

    def test_arrival_timeline_uses_both_captures_and_ignores_other_traffic(self):
        def frame(source, destination, marker, size=40):
            return ethernet(ipv4(bytes(source), bytes(destination), size=size)[:-1] + bytes([marker]))

        snd, rcv = [10, 0, 0, 1], [10, 0, 0, 2]
        data = [frame(snd, rcv, marker, size=986) for marker in range(10)]
        ack = frame(rcv, snd, 99)
        unrelated = ethernet(ipv4(bytes([192, 168, 0, 9]), bytes(rcv), size=986))
        # The sender sends ten data frames at t=1.0..1.9 s; each arrives 0.1 s later, except the
        # fourth, which is lost. The receiver acknowledges at 3.0 s; the ack reaches the sender at 3.1 s.
        def at(seconds, item):
            nanoseconds = round(seconds * 1_000_000_000)
            return (EPOCH + nanoseconds // 1_000_000_000, nanoseconds % 1_000_000_000, item, len(item))

        at_sender = [at(0, unrelated), *(at(1 + index / 10, item) for index, item in enumerate(data)),
                     at(3.1, ack)]
        at_receiver = [*(at(1.1 + index / 10, item) for index, item in enumerate(data) if index != 3),
                       at(3, ack), at(9, unrelated)]
        with tempfile.TemporaryDirectory() as directory:
            sender_path, receiver_path = Path(directory) / "s.pcap", Path(directory) / "r.pcap"
            sender_path.write_bytes(pcap(at_sender, scale=1))
            receiver_path.write_bytes(pcap(at_receiver, scale=1))
            ends = {"sender_ip": SENDER, "receiver_ip": RECEIVER}
            observed = observe_wire(sender_path, receiver_path, **ends, decoder=_no_payload, until_epoch_s=EPOCH + 5)
        document, lost = observed.timeline, observed.loss
        self.assertEqual(document["origin_epoch_s"], EPOCH + 1)
        # Arrivals, as offsets from the first sent frame: forward 0.1..1.0 s (nine frames), reverse 2.1 s.
        phases = document["phases"]
        self.assertAlmostEqual(phases["first_flow_s"], 0.1, places=3)
        self.assertAlmostEqual(phases["last_flow_s"], 2.101, places=3)
        self.assertAlmostEqual(phases["max_idle_gap_s"], 1.099, places=3)
        self.assertEqual(sum(document["forward_bytes"]), 9 * len(data[0]))
        self.assertEqual(sum(document["reverse_bytes"]), len(ack))
        self.assertEqual(sum(document["forward_lost_bytes"]), len(data[3]))
        self.assertEqual(lost["other_frames"], 2)

    def test_bin_phases_match_packet_definitions_to_one_bin(self):
        from ftlbench.reporting.timeline import coarsen, phases_from_bins

        forward = [0, 10, 0, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 0, 0, 0, 0, 5]
        reverse = [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        phases = phases_from_bins(0.1, forward, reverse)
        expected = {"first_flow_s": 0.1, "bulk_start_s": 0.3, "bulk_end_s": 1.2, "last_flow_s": 2.0,
                    "setup_s": 0.2, "bulk_s": 0.9, "tail_s": 0.8, "max_idle_gap_s": 0.4}
        for key, value in expected.items():
            self.assertAlmostEqual(phases[key], value, places=9, msg=key)
        self.assertIsNone(phases_from_bins(0.1, [0, 0], [1, 0]))
        interval, merged, _ = coarsen(0.1, forward, reverse, max_bins=5)
        self.assertAlmostEqual(interval, 0.4)
        self.assertEqual(sum(merged), sum(forward))
        self.assertEqual(len(merged), 5)

    def test_link_loss_matches_frames_sent_at_one_end_with_frames_received_at_the_other(self):
        def frame(source, destination, marker):
            return ethernet(ipv4(bytes(source), bytes(destination), size=40)[:-1] + bytes([marker]))

        snd, rcv = [10, 0, 0, 1], [10, 0, 0, 2]
        a, b, c = (frame(snd, rcv, marker) for marker in (1, 2, 3))
        x, y, late = (frame(rcv, snd, marker) for marker in (7, 8, 9))
        noise = ethernet(b"\x00" * 28, ethertype=0x0806)
        at_sender = pcap([(EPOCH, 0, a, len(a)), (EPOCH, 1000, b, len(b)), (EPOCH, 2000, c, len(c)),
                          (EPOCH, 5000, x, len(x)), (EPOCH + 2, 0, noise, len(noise))])
        at_receiver = pcap([(EPOCH, 3000, a, len(a)), (EPOCH, 4000, c, len(c)), (EPOCH, 4500, x, len(x)),
                            (EPOCH, 4600, y, len(y)), (EPOCH + 3, 0, late, len(late))])
        with tempfile.TemporaryDirectory() as directory:
            sender_path, receiver_path = Path(directory) / "s.pcap", Path(directory) / "r.pcap"
            sender_path.write_bytes(at_sender)
            receiver_path.write_bytes(at_receiver)
            result = observe_wire(sender_path, receiver_path, sender_ip=SENDER, receiver_ip=RECEIVER,
                                  decoder=_no_payload, until_epoch_s=EPOCH + 1).loss
        forward, reverse = result["forward"], result["reverse"]
        self.assertEqual((forward.attempted_frames, forward.lost_frames, forward.lost_bytes), (3, 1, len(b)))
        self.assertEqual(forward.lost_times_ns, ((EPOCH * 1_000_000_000 + 1_000_000, len(b)),))
        # y was sent before the link drained and never arrived; `late` was sent afterwards and is unresolved.
        self.assertEqual((reverse.attempted_frames, reverse.lost_frames, reverse.unresolved_frames), (3, 1, 1))
        self.assertEqual(reverse.attempted_bytes, len(x) + len(y) + len(late))
        self.assertEqual((forward.unmatched_arrivals, reverse.unmatched_arrivals), (0, 0))
        self.assertEqual(result["other_frames"], 1)


if __name__ == "__main__":
    unittest.main()
