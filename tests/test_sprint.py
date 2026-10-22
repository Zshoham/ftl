"""Sprint over real UDP sockets: delivery under loss, unsafe names, authentication and replay."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from ftlbench.api import FileEntry, FileQueue
from protocols.sprint import wire
from protocols.sprint.transfer import Receiver, Sender, SprintOptions, TransferError, send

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


class SprintTransferTests(unittest.TestCase):
    def test_lossy_link_delivers_every_file_exactly_and_leaves_no_staging(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "in"
            (source / "deep/er").mkdir(parents=True)
            (source / "empty").write_bytes(b"")
            (source / "deep/one").write_bytes(b"x")
            (source / "deep/er/binary.bin").write_bytes(bytes(range(256)) * 700)
            for index in range(30):
                (source / f"deep/f{index}").write_bytes(os.urandom(index * 97))
            (root / "key").write_text(KEY.hex() + "\n")
            output, staging = root / "out", root / "staging"
            env = {**os.environ, "PYTHONPATH": str(REPO)}
            receiver = subprocess.Popen(
                [sys.executable, "-m", "protocols.sprint.transfer", "receive", "--bind", "127.0.0.1:0",
                 "--output", str(output), "--staging", str(staging), "--key-file", str(root / "key")],
                stdout=subprocess.PIPE, text=True, env=env)
            proxy = None
            try:
                assert receiver.stdout is not None
                target = receiver.stdout.readline().split()[-1]
                # 10% loss both ways, 20 ms each way: losses hit data, repairs, probes and reports.
                proxy = subprocess.Popen(
                    [sys.executable, str(REPO / "tests/udp_proxy.py"), "--target", target, "--latency", "0.02",
                     "--loss", "0.1", "--seed", "3", "--forward-rate", "2000000", "--reverse-rate", "20000"],
                    stdout=subprocess.PIPE, text=True)
                assert proxy.stdout is not None
                via = proxy.stdout.readline().split()[-1]
                entries = [(path.relative_to(source).as_posix(), path)
                           for path in sorted(source.rglob("*")) if path.is_file()]
                result = send(via, KEY, entries, SprintOptions(rate_Bps=1_500_000, payload_bytes=700), 30)
            finally:
                for child in (proxy, receiver):
                    if child is not None:
                        child.terminate()
                        child.communicate(timeout=5)
            # The output holds exactly the delivered tree; staging stays outside it and ends empty.
            self.assertEqual(sorted(path.name for path in output.iterdir()), ["deep", "empty"])
            self.assertEqual(_tree(output), _tree(source))
            self.assertGreater(result["repair_payload_bytes"], 0)
            self.assertEqual(os.listdir(staging), [])

    def test_receiver_refuses_names_outside_its_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "f").write_bytes(b"data")
            with _Served(root / "out") as address:
                with self.assertRaisesRegex(TransferError, "unsafe destination"):
                    send(address, KEY, [("../escape", root / "f")], SprintOptions(), 5)
            self.assertFalse((root / "escape").exists())

    def test_wrong_key_and_stale_sessions_are_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "f").write_bytes(b"data")
            with _Served(root / "out") as address:
                with self.assertRaises(TimeoutError):
                    send(address, bytes(32), [("f", root / "f")], SprintOptions(), 1)
                # A session started long ago is what a replayed capture looks like.
                sender = Sender(address, KEY, [("f", root / "f")], SprintOptions(), 1)
                sender.session = ((int(time.time()) - 3600) << 32) | 1
                with self.assertRaises(TimeoutError):
                    sender.run()
            self.assertFalse((root / "out/f").exists())

    def test_an_empty_file_set_completes(self):
        with tempfile.TemporaryDirectory() as directory, _Served(Path(directory) / "out") as address:
            self.assertEqual(send(address, KEY, [], SprintOptions(), 5)["completed_files"], 0)


class SprintStreamingTests(unittest.TestCase):
    def test_live_files_publish_across_idle_gap_and_overlap_with_loss(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents = [b"early", bytes(range(256)) * 1200, b"overlap", b"late"]
            entries = []
            for index, data in enumerate(contents):
                path = root / f"source{index}"
                path.write_bytes(data)
                entries.append(FileEntry(f"f{index}", path, len(data), ""))
            served = _Served(root / "out")
            original = served.receiver._datagram
            dropped = set()

            def lossy(datagram, peer, now):
                kind, _, body = wire.open_datagram(KEY, datagram)
                if kind == wire.DATA:
                    sequence = wire.DATA_HEADER.unpack_from(body)[1]
                    if sequence in (0, 20, 90) and sequence not in dropped:
                        dropped.add(sequence)
                        return
                original(datagram, peer, now)

            served.receiver._datagram = lossy
            with served as address:
                queue = FileQueue(entries, [0, 0.25, 0.3, 1.5], 8)
                sender = Sender(address, KEY, queue,
                                SprintOptions(rate_Bps=500_000, payload_bytes=700, ack_interval_s=0.02), 8)
                overlap = []
                arrivals = sender._arrivals

                def observe():
                    previous, cumulative = sender.count, sender.cumulative
                    arrivals()
                    if sender.files == 3 and not overlap:
                        overlap.append(cumulative < previous)

                sender._arrivals = observe
                result, errors = [], []

                def run():
                    try:
                        result.append(sender.run())
                    except BaseException as exc:
                        errors.append(exc)

                thread = threading.Thread(target=run, daemon=True)
                thread.start()
                try:
                    until = time.monotonic() + 1
                    while not (root / "out/f0").exists() and time.monotonic() < until:
                        time.sleep(0.005)
                    self.assertEqual((root / "out/f0").read_bytes(), contents[0])
                    self.assertFalse(queue.closed)
                    self.assertTrue(thread.is_alive())
                    self.assertFalse((root / "out/f3").exists())
                finally:
                    thread.join(10)
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(overlap, [True])
                self.assertEqual(result[0]["completed_files"], 4)
                self.assertGreater(result[0]["repair_payload_bytes"], 0)
                self.assertEqual(_tree(root / "out"), {f"f{i}": data for i, data in enumerate(contents)})
                self.assertEqual(len(served.receiver.sessions), 1)

    def test_short_packet_repair_does_not_include_later_arrival(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / "a", root / "b"]
            for path in paths:
                path.write_bytes(b"content")
            entries = [FileEntry(path.name, path, 7, "") for path in paths]
            queue = FileQueue(entries, [0, 10], 30)
            sender = Sender("127.0.0.1:9", KEY, queue, SprintOptions(payload_bytes=700), 30)
            try:
                sender._arrivals()
                before = wire.open_datagram(KEY, sender._data(0)[0])[2][wire.DATA_HEADER.size:].tobytes()
                queue.started -= 11
                sender._arrivals()
                after = wire.open_datagram(KEY, sender._data(0)[0])[2][wire.DATA_HEADER.size:].tobytes()
                self.assertEqual(before, after)
                self.assertEqual(sender.count, 2)
            finally:
                sender.stream.close()
                sender.socket.close()

    def test_deadline_closes_sender_without_publishing_partial_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "large"
            path.write_bytes(b"x" * 100_000)
            with _Served(root / "out") as address:
                queue = FileQueue([FileEntry("large", path, 100_000, "")], [0], 0.2)
                sender = Sender(address, KEY, queue, SprintOptions(rate_Bps=10_000, payload_bytes=700), 5)
                with self.assertRaises(TimeoutError):
                    sender.run()
                self.assertEqual(sender.socket.fileno(), -1)
                self.assertEqual(sender.stream.descriptors, {})
                self.assertFalse((root / "out/large").exists())


class SprintOptionTests(unittest.TestCase):
    def test_link_bytes_charge_every_fragment_its_headers(self):
        self.assertEqual(wire.link_bytes(1472), 1514)                       # one full frame
        self.assertEqual(wire.link_bytes(8 * 1480 - 8), 8 * 1514)          # the default: eight full fragments
        self.assertEqual(wire.link_bytes(1473), 1481 + 2 * 34)            # one byte spills into a second frame

    def test_options_reject_unknown_keys_and_impossible_windows(self):
        with self.assertRaises(TransferError):
            SprintOptions.from_mapping({"rate": 1})
        with self.assertRaises(TransferError):
            SprintOptions.from_mapping({"payload_bytes": 2000, "window_bytes": 1000})


if __name__ == "__main__":
    unittest.main()
