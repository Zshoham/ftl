"""RaptorQ over real UDP sockets: delivery under loss, layout, repair planning, safety and goodput."""
from pathlib import Path
import os
import tempfile
import time
import unittest

from protocols.raptorq import wire
from protocols.stream.wire import RECORD_HEADER
from protocols.raptorq.repair import RAPTORQ, LinkEstimate, RaptorQOptions, RaptorQSender, required_symbols
from protocols.stream.transport import Outbound, SourceStream, send
from tests.stream_cases import KEY, Served, StreamTransportCases, entries, proxy, tree
from tests.test_goodput import EPOCH, delivery, udp


class RaptorQTransferTests(StreamTransportCases, unittest.TestCase):
    protocol = RAPTORQ
    small = {"symbol_bytes": 696, "max_block_symbols": 16}

    def check_lossy(self, result):
        # Small blocks make several decode independently.
        self.assertGreater(result["blocks"], 1)

    def check_released(self, sender):
        self.assertIsNotNone(sender.repair.encoder.process.returncode)

    def test_data_that_arrives_before_setup_is_kept(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "in").mkdir()
            (root / "in/f").write_bytes(os.urandom(20_000))
            with Served(RAPTORQ, root / "out") as address:
                # The first two datagrams are the SETUP copies: every symbol precedes the first probe SETUP.
                with proxy(address, "--drop-forward", "0", "--drop-forward", "1") as via:
                    send(RAPTORQ, via, KEY, entries(root / "in"), RaptorQOptions(rate_Bps=5_000_000), 5)
            self.assertEqual(tree(root / "out"), tree(root / "in"))


class RaptorQLayoutTests(unittest.TestCase):
    def test_blocks_split_the_stream_as_rfc_6330_partitions_it(self):
        blocks = wire.partition(10 * 100 + 7, 100, 4)  # 11 symbols, the last one short
        self.assertEqual([block.symbols for block in blocks], [4, 4, 3])
        self.assertEqual([block.start for block in blocks], [0, 400, 800])
        self.assertEqual([block.length for block in blocks], [400, 400, 207])
        self.assertEqual(wire.partition(0, 100, 4), [])

    def test_settings_validator_rejects_misaligned_symbols_and_oversized_blocks(self):
        for bad in (
            {"rate": 1},
            {"symbol_bytes": 1433},
            {"symbol_bytes": 11792, "max_block_symbols": 1024},  # sub-blocking would break the stream mapping
            {"max_block_symbols": 1024, "window_bytes": 1024},
        ):
            with self.subTest(settings=bad), self.assertRaises(ValueError):
                RAPTORQ.settings.validate(bad, "settings")
        # The default symbol is the largest aligned one that fits a 1500-byte frame.
        self.assertLessEqual(wire.link_bytes(wire.FRAME_SYMBOL + wire.DATA_OVERHEAD), 1514)
        self.assertGreater(wire.link_bytes(wire.FRAME_SYMBOL + wire.ALIGNMENT + wire.DATA_OVERHEAD), 1514)

    def test_expected_loss_rounds_to_the_nearest_symbol_and_a_margin_rounds_up(self):
        self.assertEqual(required_symbols(1000, 0.0), 1000)
        self.assertEqual(required_symbols(1000, 0.0001), 1000)  # 0.1 expected losses round away
        self.assertEqual(required_symbols(1000, 0.1), 1111)
        self.assertEqual(required_symbols(1000, 0.1, 20.0), 1134)  # 1020 arrivals at 90%, rounded up
        self.assertEqual(required_symbols(0, 0.5, 20.0), 0)

    def test_only_a_shortfall_that_would_idle_the_link_buys_a_margin(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "f"
            path.write_bytes(bytes(1000))
            stream = SourceStream([("f", path)])
            sender = RaptorQSender(RaptorQOptions(rate_Bps=1e6),
                                   Outbound(stream, None, time.monotonic() + 5, lambda kind, body: body))
            try:
                # About 1% loss over 10,000 datagrams, 200 ms round trip.
                sender.estimate.observe(10_000, 9_900, 0.2)
                expected = required_symbols(1000, sender.estimate.loss)
                # Ten seconds of source still to send: a shortfall is topped up in passing.
                self.assertEqual(sender.target(1000, 1.0, 10_000_000), expected)
                tail = sender.target(1000, 1.0, 0)
                self.assertGreater(tail, expected)
                # The same loss rate seen over only a few datagrams is less certain, so the margin grows.
                sender.estimate = LinkEstimate()
                sender.estimate.observe(1, 0, 0.2)
                uncertain = required_symbols(1000, sender.estimate.loss)
                self.assertGreater(sender.target(1000, 1.0, 0) - uncertain, tail - expected)
            finally:
                stream.close()


class RaptorQGoodputTests(unittest.TestCase):
    def test_incremental_block_metadata_maps_short_blocks_and_repairs(self):
        size, session, tx = 16, 9, 0
        sent, received = [], []
        offset = 0
        for index, (name, data) in enumerate([("first", b"x" * 30), ("later", b"y" * 17)]):
            stream = wire.record_header(name, len(data)) + data
            count = -(-len(stream) // size)
            tx += 1
            flags = wire.FLAG_STREAM | (wire.FLAG_FINAL if index else 0)
            setup = udp(wire.FRAMING.seal(KEY, wire.SETUP, session,
                                  wire.SETUP_BODY.pack(tx, index + 1, size, 8, 20, flags)))
            sent.append(setup)
            received.append(setup)
            for esi in range(count + 1):
                tx += 1
                symbol = stream[esi * size:(esi + 1) * size] if esi < count else bytes(size)
                packet = udp(wire.FRAMING.seal(KEY, wire.DATA, session,
                                       wire.STREAM_DATA_HEADER.pack(tx, index, offset, len(stream))
                                       + wire.PAYLOAD_ID.pack(esi) + symbol))
                sent.append(packet)
                if esi != 1:
                    received.append(packet)
            offset += len(stream)
        result = delivery(sent, received, wire.CapturedFiles())
        self.assertEqual(sum(count for _, count in result.goodput), 47)
        self.assertEqual(set(result.first_sent_ns), {"first", "later"})

    def test_any_k_distinct_symbols_complete_a_block_and_surplus_counts_as_duplicate(self):
        files = [("a/first.bin", bytes(range(90))), ("empty", b""), ("second.bin", b"z" * 25)]
        stream = b"".join(wire.record_header(name, len(data)) + data for name, data in files)
        size, session = 16, 7
        blocks = wire.partition(len(stream), size, 4)
        self.assertEqual([block.symbols for block in blocks], [4, 4, 3])
        tx = iter(range(1, 100))

        def symbol(index, esi):
            block = blocks[index]
            start = block.start + esi * size
            data = stream[start:min(start + size, block.start + block.length)] if esi < block.symbols else bytes(size)
            body = wire.DATA_HEADER.pack(next(tx), index) + wire.PAYLOAD_ID.pack(esi) + data
            return udp(wire.FRAMING.seal(bytes(32), wire.DATA, session, body))

        setup = udp(wire.FRAMING.seal(bytes(32), wire.SETUP, session,
                              wire.SETUP_BODY.pack(next(tx), len(stream), size, 4, 100, 0)))
        sources = [[symbol(index, esi) for esi in range(block.symbols)] for index, block in enumerate(blocks)]
        repairs = [symbol(1, 4), symbol(1, 5)]
        lost = sources[1][1]
        received = [setup, *sources[0], *(item for item in sources[1] if item is not lost), *sources[2], *repairs]
        result = delivery([setup, *(item for block in sources for item in block), *repairs], received,
                          wire.CapturedFiles())
        # The first repair stands in for the lost source symbol, so every content byte arrives.
        self.assertEqual(sum(count for _, count in result.goodput), 115)
        # The second is block 1's fifth symbol: it repeats its first, stream bytes [64, 80) of first.bin.
        self.assertEqual(result.duplicate_bytes, 16)
        self.assertEqual(set(result.first_sent_ns), {"a/first.bin", "empty", "second.bin"})
        # first.bin's 21-byte record header ends in the second source symbol, its first packet.
        self.assertEqual(result.first_sent_ns["a/first.bin"], (EPOCH + 2) * 10**9)

    def test_a_stream_that_stops_parsing_credits_only_the_files_before_the_bad_record(self):
        good = wire.record_header("a", 10) + b"x" * 10
        bad = RECORD_HEADER.pack(5, 0)  # a zero path length is not a record
        first = good + bad + bytes(32 - len(good) - len(bad))
        stream = first + wire.record_header("b", 5) + b"y" * 5
        size, session = 32, 5
        setup = udp(wire.FRAMING.seal(bytes(32), wire.SETUP, session,
                                      wire.SETUP_BODY.pack(1, len(stream), size, 4, 100, 0)))
        packets = [setup] + [
            udp(wire.FRAMING.seal(bytes(32), wire.DATA, session, wire.DATA_HEADER.pack(2 + esi, 0)
                                  + wire.PAYLOAD_ID.pack(esi) + stream[esi * size:(esi + 1) * size]))
            for esi in range(2)
        ]
        result = delivery(packets, packets, wire.CapturedFiles())
        self.assertEqual(sum(count for _, count in result.goodput), 10)
        self.assertEqual(set(result.first_sent_ns), {"a"})


if __name__ == "__main__":
    unittest.main()
