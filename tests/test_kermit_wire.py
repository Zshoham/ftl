"""Native Kermit framing and payload accounting, independent of C-Kermit."""
import unittest

from ftlbench.api import Segment
from protocols.standard.kermit_wire import CapturedKermit, MAX_DATA, MAX_PACKET, SLOT_BYTES, extract_packets


def packet(kind, sequence, data=b"", *, long=False):
    check = b" " if kind == "S" else b"   "
    body = data + check
    if long:
        header = b"\x01 " + bytes((sequence % 64 + 32,)) + kind.encode()
        header += bytes((len(body) // 95 + 32, len(body) % 95 + 32))
        total = sum(header[1:])
        header += bytes(((total + ((total & 192) // 64)) % 64 + 32,))
    else:
        header = b"\x01" + bytes((len(body) + 34, sequence % 64 + 32)) + kind.encode()
    return header + body + b"\r"


def segment(payload, *, port=4000, transport=17):
    return Segment(transport, b"\x0a\0\0\1", b"\x0a\0\0\2", port, 9000, 0, False, payload)


def unique_bytes(ranges):
    # The decoder's packet slots are disjoint; retransmissions repeat a slot.
    return sum(end - start for _, start, end, _ in set(ranges) if end > start)


class StreamFramingTests(unittest.TestCase):
    def test_fragmentation_coalescing_and_raw_control_bytes_are_lossless(self):
        first = packet("D", 3, b"raw\x01and\rcontrols\x00\xff")
        second = packet("D", 4, b"\x01\r" * 100, long=True)
        third = packet("B", 5)
        stream = b"native auto-upload text\r\n" + first + b"\n" + second + b"\r\n" + third + b"\n"
        for split in range(len(stream) + 1):
            with self.subTest(split=split):
                buffer = bytearray(stream[:split])
                result = extract_packets(buffer)
                buffer.extend(stream[split:])
                result.extend(extract_packets(buffer))
                self.assertEqual(result, [first, second, third])
                self.assertEqual(buffer, b"")

    def test_bytewise_reads_retain_incomplete_last_packet(self):
        wire = packet("D", 17, b"abc\x01\r", long=True)
        buffer = bytearray()
        for index, value in enumerate(wire):
            buffer.append(value)
            self.assertEqual(extract_packets(buffer), [wire] if index == len(wire) - 1 else [])
            self.assertEqual(buffer, b"" if index == len(wire) - 1 else wire[:index + 1])

    def test_native_maximum_long_packet_is_accepted(self):
        wire = packet("D", 63, b"x" * (MAX_DATA - 3), long=True)
        self.assertEqual(len(wire), MAX_PACKET)
        buffer = bytearray(wire)
        self.assertEqual(extract_packets(buffer), [wire])
        self.assertFalse(buffer)

    def test_invalid_headers_and_terminal_raise(self):
        good = packet("D", 4, b"abc")
        invalid = [b"\x01!", b"\x01\x80", good[:2] + b"\x1f" + good[3:],
                   good[:2] + b"`" + good[3:], good[:3] + b"d" + good[4:],
                   good[:-1] + b"\n", b"\x01 !D\x1f  ", b"\x01 !D   ",
                   b"\x01 !D\x7f~ ", b"\x01 !D !\x00"]
        for wire in invalid:
            with self.subTest(wire=wire), self.assertRaises(ValueError):
                extract_packets(bytearray(wire))


class CaptureDecoderTests(unittest.TestCase):
    def test_goodput_excludes_framing_quoting_rle_and_retransmissions(self):
        decoder = CapturedKermit(["dir/a.bin"])
        self.assertIsNone(decoder(segment(packet("S", 0, b"negotiation"))))
        header = decoder(segment(packet("F", 1, b"./dir/a.bin")))
        self.assertEqual(header[1:], (0, 0, "dir/a.bin"))
        self.assertIsNone(decoder(segment(packet("A", 2, b"attributes"))))
        # #M -> CR, ## -> '#', #~ -> '~', #@ -> NUL,
        # high-bit #\xc1 -> 0x81; '&' is literal on the eight-bit channel.
        body = b"abc#M###~#@#\xc1&~%x~$#M"
        wire = packet("D", 3, body, long=True)
        first = decoder(segment(wire))
        repeated_header = decoder(segment(packet("F", 1, b"./dir/a.bin")))
        second = decoder(segment(packet("D", 4, b"tail")))
        repeat = decoder(segment(wire))
        self.assertEqual(first[2] - first[1], 3 + 6 + 5 + 4)
        self.assertGreater(len(wire), first[2] - first[1])
        self.assertEqual(first, repeat)
        self.assertEqual(header, repeated_header)
        self.assertEqual(second[1], 4 * SLOT_BYTES)
        self.assertEqual(unique_bytes([header, first, repeated_header, second, repeat]), 22)
        self.assertIsNone(decoder(segment(packet("Z", 5))))
        self.assertIsNone(decoder(segment(packet("B", 6))))

    def test_repeat_expansion_larger_than_wire_limit_has_disjoint_slots(self):
        decoder = CapturedKermit(["a"])
        decoder(segment(packet("S", 0)))
        decoder(segment(packet("F", 1, b"./a")))
        compressed = b"~~x" * 200
        first = decoder(segment(packet("D", 2, compressed, long=True)))
        second = decoder(segment(packet("D", 3, compressed, long=True)))
        self.assertEqual(first[2] - first[1], 94 * 200)
        self.assertGreater(first[2] - first[1], MAX_DATA)
        self.assertLessEqual(first[2], second[1])
        self.assertEqual(unique_bytes([first, second, first]), 94 * 400)

    def test_sequence_wrap_reordering_and_old_retransmission_use_same_slot(self):
        decoder = CapturedKermit(["a"])
        decoder(segment(packet("S", 0)))
        decoder(segment(packet("F", 1, b"./a")))
        ranges = [decoder(segment(packet("D", sequence, b"x"))) for sequence in range(2, 130)]
        self.assertEqual([item[1] for item in ranges], [n * SLOT_BYTES for n in range(2, 130)])
        self.assertEqual(decoder(segment(packet("D", 115, b"x"))), ranges[113])
        self.assertEqual(decoder(segment(packet("D", 128, b"x"))), ranges[126])
        # A late retransmitted file header must not rewind the sequence epoch.
        decoder(segment(packet("F", 1, b"./a")))
        # Out-of-order packets straddling the next wrap remain distinct.
        later = decoder(segment(packet("D", 132, b"xx")))
        earlier = decoder(segment(packet("D", 131, b"x")))
        self.assertEqual(later[1], 132 * SLOT_BYTES)
        self.assertEqual(earlier[1], 131 * SLOT_BYTES)
        self.assertEqual(unique_bytes([*ranges, later, earlier, ranges[-1]]), 131)

    def test_sender_then_receiver_restarts_at_s_and_reuses_file_streams(self):
        decoder = CapturedKermit(["one", "two", "empty"])
        sender = []
        transactions = []
        for relative in ("one", "two", "empty"):
            transaction = [packet("S", 0), packet("S", 0),
                           packet("F", 1, ("./" + relative).encode()),
                           packet("F", 1, ("./" + relative).encode())]
            if relative != "empty":
                transaction += [packet("D", n, b"xy") for n in range(2, 100)]
            transaction += [packet("Z", 100), packet("B", 101)]
            transactions.append(transaction)
            sender.extend(result for wire in transaction if (result := decoder(segment(wire))) is not None)
        receiver = []
        for transaction in transactions:
            # Receiver may reorder and miss data, but receives the init/header.
            for wire in transaction:
                if wire[3] == ord("D") and wire[2] == 40:
                    continue
                result = decoder(segment(wire))
                if result is not None:
                    receiver.append(result)
        self.assertEqual(len({result[0] for result in sender}), 3)
        self.assertEqual({item[3] for item in receiver}, {"one", "two", "empty"})
        self.assertTrue(set(receiver) <= set(sender))
        self.assertEqual(unique_bytes(sender), 392)
        self.assertEqual(unique_bytes(receiver), 384)

    def test_literal_utf8_names_and_quoted_prefixes(self):
        relative = "dir/éā{a},#~.bin"
        decoder = CapturedKermit([relative])
        decoder(segment(packet("S", 0)))
        encoded = ("./" + relative).encode().replace(b"#", b"##").replace(b"~", b"#~")
        encoded = encoded.replace(b"\x81", b"#\xc1")
        result = decoder(segment(packet("F", 1, encoded)))
        self.assertEqual(result[3], relative)
        self.assertEqual(result[1:3], (0, 0))

    def test_flows_are_independent(self):
        decoder = CapturedKermit(["a"])
        for port in (4000, 4001):
            decoder(segment(packet("S", 0), port=port))
            decoder(segment(packet("F", 1, b"./a"), port=port))
        first = decoder(segment(packet("D", 2, b"x"), port=4000))
        second = decoder(segment(packet("D", 2, b"x"), port=4001))
        self.assertNotEqual(first[0], second[0])
        self.assertEqual(unique_bytes([first, second]), 2)

    def test_unknown_or_invalid_segments_are_not_counted(self):
        decoder = CapturedKermit(["a"])
        self.assertIsNone(decoder(segment(packet("D", 2, b"x"))))
        decoder(segment(packet("S", 0)))
        self.assertIsNone(decoder(segment(packet("F", 1, b"./unknown"))))
        decoder(segment(packet("F", 1, b"./a")))
        invalid = [b"", b"not Kermit", packet("D", 2, b"x")[:-1],
                   packet("D", 2, b"x") + b"\n", packet("D", 2, b"#"),
                   packet("D", 2, b"~"), packet("D", 2, b"~ x"),
                   packet("D", 2, b"~%#"), packet("Y", 2),
                   b"\x01#!D \r"]  # block1 is too short for a block3 D
        for wire in invalid:
            with self.subTest(wire=wire):
                self.assertIsNone(decoder(segment(wire)))
        self.assertIsNone(decoder(segment(packet("D", 2, b"x"), transport=6)))


if __name__ == "__main__":
    unittest.main()
