"""Sprint over real UDP sockets: delivery under loss, streaming arrivals, authentication and replay."""
from pathlib import Path
import tempfile
import time
import unittest

from ftlbench.api import FileQueue
from protocols.sprint import wire
from protocols.sprint.repair import SPRINT, SprintOptions, SprintSender
from protocols.stream.transport import Outbound, SourceStream
from tests.stream_cases import KEY, StreamTransportCases


class SprintTransferTests(StreamTransportCases, unittest.TestCase):
    protocol = SPRINT
    small = {"payload_bytes": 700}


class SprintRepairTests(unittest.TestCase):
    def test_a_loss_report_resends_the_short_packet_without_a_later_arrival(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / "a", root / "b"]
            for path in paths:
                path.write_bytes(b"content")
            stream = SourceStream(())
            sender = SprintSender(SprintOptions(payload_bytes=700), Outbound(
                stream, FileQueue([], [], 30), time.monotonic() + 30,
                lambda kind, body: SPRINT.framing.seal(KEY, kind, 1, body)))

            def admit(path):
                start, first = stream.length, len(stream.records)
                stream.append([(path.name, path)])
                sender.arrived(start, first)

            def packet(datagram):
                kind, _, body = SPRINT.framing.open(KEY, datagram)
                tx, sequence = wire.DATA_HEADER.unpack_from(body)
                return kind, tx, sequence, body[wire.DATA_HEADER.size:].tobytes()

            try:
                admit(paths[0])
                first = packet(sender.next_datagram(0.0))
                self.assertEqual(first[:3], (wire.DATA, 1, 0))
                # Seen up to tx 1 and packet 0 still missing: that transmission may be in flight, so no repair.
                sender.report(wire.encode_report(1, 0, [(0, 1)]))
                self.assertIsNone(sender.next_datagram(0.0))
                admit(paths[1])
                second = packet(sender.next_datagram(0.0))
                self.assertEqual(second[:3], (wire.DATA, 2, 1))
                # Tx 2 arrived but packet 0, last sent as tx 1, did not: it was lost and goes out again, alone.
                sender.report(wire.encode_report(2, 0, [(0, 1)]))
                repair = packet(sender.next_datagram(0.0))
                self.assertEqual(repair[:3], (wire.DATA, 3, 0))
                self.assertEqual(repair[3], first[3])
                self.assertNotEqual(repair[3], second[3])
                self.assertIsNone(sender.next_datagram(0.0))
            finally:
                stream.close()


class SprintOptionTests(unittest.TestCase):
    def test_link_bytes_charge_every_fragment_its_headers(self):
        self.assertEqual(wire.link_bytes(1472), 1514)                       # one full frame
        self.assertEqual(wire.link_bytes(8 * 1480 - 8), 8 * 1514)          # the default: eight full fragments
        self.assertEqual(wire.link_bytes(1473), 1481 + 2 * 34)            # one byte spills into a second frame

    def test_settings_validator_rejects_unknown_keys_and_impossible_windows(self):
        for bad in ({"rate": 1}, {"payload_bytes": 2000, "window_bytes": 1000},
                    {"rate_Bps": 10 ** 400}, {"window_bytes": 10 ** 400}):
            with self.subTest(settings=bad), self.assertRaises(ValueError):
                SPRINT.settings.validate(bad, "settings")
        self.assertEqual(SPRINT.settings.resolve({"payload_bytes": 1437}), SprintOptions(payload_bytes=1437))


if __name__ == "__main__":
    unittest.main()
