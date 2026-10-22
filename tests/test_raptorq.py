"""RaptorQ over real UDP sockets: delivery under loss, layout, repair planning, safety and goodput."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from ftlbench.api import FileEntry, FileQueue
from protocols.raptorq import wire
from protocols.raptorq.transfer import (
    SETUP_COPIES,
    RaptorQOptions,
    Receiver,
    Sender,
    TransferError,
    required_symbols,
    send,
)
from tests.test_goodput import EPOCH, delivery, udp

KEY = bytes(range(32))
REPO = Path(__file__).resolve().parents[1]


class _Served:
    """An in-process receiver on an ephemeral loopback port."""

    def __init__(self, output, key=KEY):
        self.receiver = Receiver(("127.0.0.1", 0), output, key)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.receiver.serve, kwargs={"until": self.stop.is_set}, daemon=True)

    def __enter__(self):
        self.thread.start()
        host, port = self.receiver.socket.getsockname()
        return f"{host}:{port}"

    def __exit__(self, *exc):
        self.stop.set()
        self.thread.join(5)
        self.receiver.close()


def _tree(root):
    return {path.relative_to(root).as_posix(): path.read_bytes()
            for path in sorted(root.rglob("*")) if path.is_file()}


def _entries(source):
    return [(path.relative_to(source).as_posix(), path) for path in sorted(source.rglob("*")) if path.is_file()]


class RaptorQTransferTests(unittest.TestCase):
    def test_lossy_link_delivers_every_file_exactly_and_leaves_no_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "in"
            (source / "deep/er").mkdir(parents=True)
            (source / "empty").write_bytes(b"")
            (source / "deep/one").write_bytes(b"x")
            (source / "deep/er/binary.bin").write_bytes(os.urandom(150_000))
            for index in range(30):
                (source / f"deep/f{index}").write_bytes(os.urandom(index * 97))
            (root / "key").write_text(KEY.hex() + "\n")
            output, staging = root / "out", root / "staging"
            env = {**os.environ, "PYTHONPATH": str(REPO)}
            receiver = subprocess.Popen(
                [sys.executable, "-m", "protocols.raptorq.transfer", "receive", "--bind", "127.0.0.1:0",
                 "--output", str(output), "--staging", str(staging), "--key-file", str(root / "key")],
                stdout=subprocess.PIPE, text=True, env=env)
            proxy = None
            try:
                assert receiver.stdout is not None
                target = receiver.stdout.readline().split()[-1]
                # 10% loss both ways, 20 ms each way: losses hit source and repair symbols,
                # probes and reports; small blocks make several decode independently.
                proxy = subprocess.Popen(
                    [sys.executable, str(REPO / "tests/udp_proxy.py"), "--target", target, "--latency", "0.02",
                     "--loss", "0.1", "--seed", "3", "--forward-rate", "2000000", "--reverse-rate", "20000"],
                    stdout=subprocess.PIPE, text=True)
                assert proxy.stdout is not None
                via = proxy.stdout.readline().split()[-1]
                options = RaptorQOptions(rate_Bps=1_500_000, symbol_bytes=696, max_block_symbols=40)
                result = send(via, KEY, _entries(source), options, 30)
            finally:
                for child in (proxy, receiver):
                    if child is not None:
                        child.terminate()
                        child.communicate(timeout=5)
            # The output holds exactly the delivered tree; staging stays outside it and ends empty.
            self.assertEqual(sorted(path.name for path in output.iterdir()), ["deep", "empty"])
            self.assertEqual(_tree(output), _tree(source))
            self.assertGreater(result["blocks"], 1)
            self.assertGreater(result["repair_payload_bytes"], 0)
            self.assertEqual(os.listdir(staging), [])

    def test_data_that_arrives_before_setup_is_kept(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "in").mkdir()
            (root / "in/f").write_bytes(os.urandom(20_000))
            with _Served(root / "out") as address:
                sender = Sender(address, KEY, _entries(root / "in"), RaptorQOptions(rate_Bps=5_000_000), 5)
                sender.setups_sent = SETUP_COPIES  # Every symbol precedes the first (probe) SETUP.
                sender.run()
            self.assertEqual(_tree(root / "out"), _tree(root / "in"))

    def test_receiver_refuses_names_outside_its_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "f").write_bytes(b"data")
            with _Served(root / "out") as address:
                with self.assertRaisesRegex(TransferError, "unsafe destination"):
                    send(address, KEY, [("../escape", root / "f")], RaptorQOptions(), 5)
            self.assertFalse((root / "escape").exists())

    def test_wrong_key_and_stale_sessions_are_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "f").write_bytes(b"data")
            with _Served(root / "out") as address:
                with self.assertRaises(TimeoutError):
                    send(address, bytes(32), [("f", root / "f")], RaptorQOptions(), 1)
                # A session started long ago is what a replayed capture looks like.
                sender = Sender(address, KEY, [("f", root / "f")], RaptorQOptions(), 1)
                sender.session = ((int(time.time()) - 3600) << 32) | 1
                with self.assertRaises(TimeoutError):
                    sender.run()
            self.assertFalse((root / "out/f").exists())

    def test_an_empty_file_set_completes(self):
        with tempfile.TemporaryDirectory() as directory, _Served(Path(directory) / "out") as address:
            self.assertEqual(send(address, KEY, [], RaptorQOptions(), 5)["completed_files"], 0)


class RaptorQStreamingTests(unittest.TestCase):
    def test_arrivals_overlap_loss_repair_and_idle_gaps_in_one_session(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents = [bytes(range(256)) * 160, b"second" * 80, b"last"]
            entries = []
            for index, data in enumerate(contents):
                path = root / f"f{index}"
                path.write_bytes(data)
                entries.append(FileEntry(path.name, path, len(data), ""))
            served = _Served(root / "out")
            original = served.receiver._datagram
            dropped = []

            def lossy(datagram, peer, now):
                kind, _, body = wire.open_datagram(KEY, datagram)
                if kind == wire.DATA:
                    _, block, _, _ = wire.STREAM_DATA_HEADER.unpack_from(body)
                    esi = wire.PAYLOAD_ID.unpack_from(body, wire.STREAM_DATA_HEADER.size)[0]
                    if block == 0 and esi == 1 and not dropped:
                        dropped.append(True)
                        return
                original(datagram, peer, now)

            served.receiver._datagram = lossy

            class ObservedSender(Sender):
                overlap = False
                published_while_open = False

                def _arrivals(self):
                    before = self.files
                    previous_blocks = len(self.blocks)
                    super()._arrivals()
                    if before and self.files > before and self.prefix < previous_blocks:
                        self.overlap |= self.data_payload > 0
                    if not self.queue.closed and (root / "out/f1").exists():
                        self.published_while_open = True

            with served as address:
                queue = FileQueue(entries, [0.05, 0.15, 1.5], 10)
                sender = ObservedSender(address, KEY, queue,
                                        RaptorQOptions(rate_Bps=100_000, symbol_bytes=696,
                                                       max_block_symbols=16, ack_interval_s=0.02), 10)
                result = sender.run()
                self.assertEqual(len(served.receiver.sessions), 1)
                self.assertTrue(next(iter(served.receiver.sessions.values())).done)
            self.assertTrue(dropped)
            self.assertTrue(sender.overlap)
            self.assertTrue(sender.published_while_open)
            self.assertGreater(result["repair_payload_bytes"], 0)
            self.assertEqual(result["completed_files"], 3)
            self.assertEqual(_tree(root / "out"), {entry.relative: data for entry, data in zip(entries, contents)})
            self.assertIsNotNone(sender.encoder.process.returncode)

    def test_deadline_during_idle_gap_closes_encoder_and_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "f"
            path.write_bytes(b"data")
            entries = [FileEntry("first", path, 4, ""), FileEntry("future", path, 4, "")]
            with _Served(root / "out") as address:
                queue = FileQueue(entries, [0, 5], 0.3)
                sender = Sender(address, KEY, queue, RaptorQOptions(ack_interval_s=0.02), 10)
                with self.assertRaises(TimeoutError):
                    sender.run()
                self.assertEqual(sender.files, 1)
                self.assertEqual(sender.socket.fileno(), -1)
                self.assertIsNotNone(sender.encoder.process.returncode)
                self.assertFalse((root / "out/future").exists())


class RaptorQLayoutTests(unittest.TestCase):
    def test_blocks_split_the_stream_as_rfc_6330_partitions_it(self):
        blocks = wire.partition(10 * 100 + 7, 100, 4)  # 11 symbols, the last one short
        self.assertEqual([block.symbols for block in blocks], [4, 4, 3])
        self.assertEqual([block.start for block in blocks], [0, 400, 800])
        self.assertEqual([block.length for block in blocks], [400, 400, 207])
        self.assertEqual(wire.partition(0, 100, 4), [])

    def test_options_reject_misaligned_symbols_and_oversized_blocks(self):
        with self.assertRaises(TransferError):
            RaptorQOptions.from_mapping({"rate": 1})
        with self.assertRaises(TransferError):
            RaptorQOptions.from_mapping({"symbol_bytes": 1433})
        with self.assertRaises(TransferError):  # sub-blocking would break the systematic stream mapping
            RaptorQOptions.from_mapping({"symbol_bytes": 11792, "max_block_symbols": 1024})
        with self.assertRaises(TransferError):
            RaptorQOptions.from_mapping({"max_block_symbols": 1024, "window_bytes": 1024})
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
            sender = Sender("127.0.0.1:9", KEY, [("f", path)], RaptorQOptions(rate_Bps=1e6), 5)
            try:
                sender.sent_at, sender.min_rtt = [0.0], 0.2
                sender.lost, sender.counted = 100.1, 10_100.0  # about 1% loss, measured over 10,000 datagrams
                expected = required_symbols(1000, sender.loss)
                # Ten seconds of source still to send: a shortfall is topped up in passing.
                self.assertEqual(sender._target(1000, 1.0, 10_000_000), expected)
                tail = sender._target(1000, 1.0, 0)
                self.assertGreater(tail, expected)
                # The same loss rate seen over only 100 datagrams is less certain, so the margin grows.
                sender.lost, sender.counted = 1.01, 101.0
                self.assertGreater(sender._target(1000, 1.0, 0), tail)
            finally:
                sender.socket.close()
                sender.stream.close()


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
            setup = udp(wire.seal(KEY, wire.SETUP, session,
                                  wire.SETUP_BODY.pack(tx, index + 1, size, 8, 20, flags)))
            sent.append(setup)
            received.append(setup)
            for esi in range(count + 1):
                tx += 1
                symbol = stream[esi * size:(esi + 1) * size] if esi < count else bytes(size)
                packet = udp(wire.seal(KEY, wire.DATA, session,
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
            return udp(wire.seal(bytes(32), wire.DATA, session, body))

        setup = udp(wire.seal(bytes(32), wire.SETUP, session,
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


if __name__ == "__main__":
    unittest.main()
