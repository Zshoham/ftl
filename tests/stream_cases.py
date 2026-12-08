"""Behaviour every paced-stream protocol must show, run against a real transport over loopback UDP.

``StreamTransportCases`` is a mixin: a protocol's test class names its ``protocol`` and the options that make
datagrams small (``small``), and inherits loss, streaming-arrival, deadline, authentication and replay checks
that cross the transport's own interface. Loss is injected by ``tests/udp_proxy.py``.
"""
from contextlib import contextmanager
from pathlib import Path
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

from ftlbench.api import FileEntry, FileQueue
from protocols.stream.transport import Outbound, Receiver, Sender, SourceStream, TransferError, send

KEY = bytes(range(32))
REPO = Path(__file__).resolve().parents[1]


class Served:
    """An in-process receiver on an ephemeral loopback port."""

    def __init__(self, protocol, output, key=KEY):
        self.receiver = Receiver(protocol, ("127.0.0.1", 0), output, key)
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


@contextmanager
def proxy(target, *arguments):
    """The address of a lossy UDP proxy in front of ``target``."""
    child = subprocess.Popen([sys.executable, str(REPO / "tests/udp_proxy.py"), "--target", target, *arguments],
                             stdout=subprocess.PIPE, text=True)
    try:
        assert child.stdout is not None
        yield child.stdout.readline().split()[-1]
    finally:
        child.terminate()
        child.communicate(timeout=5)


def tree(root):
    return {path.relative_to(root).as_posix(): path.read_bytes()
            for path in sorted(root.rglob("*")) if path.is_file()}


def entries(source):
    return [(path.relative_to(source).as_posix(), path) for path in sorted(source.rglob("*")) if path.is_file()]


class StreamTransportCases:
    protocol = None
    small = {}  # options that cut the stream into small datagrams, so a few files span many

    def options(self, **fields):
        return self.protocol.options(**{**self.small, **fields})

    def check_lossy(self, result):
        """Protocol-specific assertions on the sender's result of the lossy transfer."""

    def check_released(self, sender):
        """Protocol-specific assertions that a failed sender let go of what it acquired."""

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
                [sys.executable, "-m", self.protocol.module, "receive", "--bind", "127.0.0.1:0",
                 "--output", str(output), "--staging", str(staging), "--key-file", str(root / "key")],
                stdout=subprocess.PIPE, text=True, env=env)
            try:
                assert receiver.stdout is not None
                target = receiver.stdout.readline().split()[-1]
                # 10% loss both ways, 20 ms each way: losses hit data, repairs, probes and reports.
                with proxy(target, "--latency", "0.02", "--loss", "0.1", "--seed", "3",
                           "--forward-rate", "2000000", "--reverse-rate", "20000") as via:
                    result = send(self.protocol, via, KEY, entries(source), self.options(rate_Bps=1_500_000), 30)
            finally:
                receiver.terminate()
                receiver.communicate(timeout=5)
            # The output holds exactly the delivered tree; staging stays outside it and ends empty.
            self.assertEqual(sorted(path.name for path in output.iterdir()), ["deep", "empty"])
            self.assertEqual(tree(output), tree(source))
            self.assertGreater(result["repair_payload_bytes"], 0)
            self.assertEqual(os.listdir(staging), [])
            self.check_lossy(result)

    def test_receiver_refuses_names_outside_its_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "f").write_bytes(b"data")
            with Served(self.protocol, root / "out") as address:
                with self.assertRaisesRegex(TransferError, "unsafe destination"):
                    send(self.protocol, address, KEY, [("../escape", root / "f")], self.protocol.options(), 5)
            self.assertFalse((root / "escape").exists())

    def test_wrong_key_is_ignored(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "f").write_bytes(b"data")
            with Served(self.protocol, root / "out") as address:
                with self.assertRaises(TimeoutError):
                    send(self.protocol, address, bytes(32), [("f", root / "f")], self.protocol.options(), 1)
            self.assertFalse((root / "out/f").exists())

    def test_a_replayed_session_is_ignored_and_a_fresh_one_is_published(self):
        """Authentic datagrams of a session that started an hour ago are what a replayed capture looks like."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "f").write_bytes(b"data")

            def datagrams(session):
                sender = self.protocol.sender(self.options(), Outbound(
                    SourceStream([("f", root / "f")]), None, time.monotonic() + 5,
                    lambda kind, body: self.protocol.framing.seal(KEY, kind, session, body)))
                try:
                    sender.start()
                    return [sender.setup(), sender.next_datagram(0.0)]
                finally:
                    sender.stream.close()
                    sender.close()

            with Served(self.protocol, root / "out") as address:
                host, port = address.split(":")
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as replay:
                    replay.settimeout(0.5)
                    for datagram in datagrams(((int(time.time()) - 3600) << 32) | 1):
                        replay.sendto(datagram, (host, int(port)))
                    with self.assertRaises(TimeoutError):
                        replay.recv(65535)  # not even an ERROR: the session is dropped unseen
                    self.assertFalse((root / "out/f").exists())
                    for datagram in datagrams((int(time.time()) << 32) | 1):
                        replay.sendto(datagram, (host, int(port)))
                    until = time.monotonic() + 5
                    while not (root / "out/f").exists() and time.monotonic() < until:
                        time.sleep(0.01)
                    self.assertEqual((root / "out/f").read_bytes(), b"data")

    def test_an_empty_file_set_completes(self):
        with tempfile.TemporaryDirectory() as directory, Served(self.protocol, Path(directory) / "out") as address:
            self.assertEqual(send(self.protocol, address, KEY, [], self.protocol.options(), 5)["completed_files"], 0)

    def test_live_files_publish_across_idle_gap_and_overlap_with_loss(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contents = [b"early", bytes(range(256)) * 1200, b"overlap", b"late"]
            files = []
            for index, data in enumerate(contents):
                path = root / f"source{index}"
                path.write_bytes(data)
                files.append(FileEntry(f"f{index}", path, len(data), ""))
            served = Served(self.protocol, root / "out")
            with served as address:
                # Datagram 2 is the first data after the two SETUPs; later ones hit data mid-session.
                with proxy(address, "--latency", "0.01", "--drop-forward", "2", "--drop-forward", "22",
                           "--drop-forward", "92") as via:
                    queue = FileQueue(files, [0, 0.25, 0.3, 1.5], 8)
                    sender = Sender(self.protocol, via, KEY, queue,
                                    self.options(rate_Bps=500_000, ack_interval_s=0.02), 8)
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
                        # The first file is whole at its path while the producer is still open.
                        self.assertEqual((root / "out/f0").read_bytes(), contents[0])
                        self.assertFalse(queue.closed)
                        self.assertTrue(thread.is_alive())
                        self.assertFalse((root / "out/f3").exists())
                    finally:
                        thread.join(10)
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(result[0]["completed_files"], 4)
                self.assertGreater(result[0]["repair_payload_bytes"], 0)
                self.assertEqual(tree(root / "out"), {f"f{i}": data for i, data in enumerate(contents)})
                self.assertEqual(len(served.receiver.sessions), 1)
                self.assertTrue(next(iter(served.receiver.sessions.values())).done)

    def test_deadline_closes_sender_without_publishing_partial_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "large"
            path.write_bytes(b"x" * 100_000)
            with Served(self.protocol, root / "out") as address:
                queue = FileQueue([FileEntry("large", path, 100_000, ""), FileEntry("future", path, 100_000, "")],
                                  [0, 5], 0.3)
                sender = Sender(self.protocol, address, KEY, queue, self.options(rate_Bps=10_000), 5)
                with self.assertRaises(TimeoutError):
                    sender.run()
                self.assertEqual(sender.files, 1)
                self.assertEqual(sender.socket.fileno(), -1)
                self.assertEqual(sender.stream.descriptors, {})
                self.check_released(sender)
                self.assertFalse((root / "out/large").exists())
                self.assertFalse((root / "out/future").exists())

    def test_deadline_during_an_idle_gap_closes_the_sender(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "f"
            path.write_bytes(b"data")
            with Served(self.protocol, root / "out") as address:
                queue = FileQueue([FileEntry("first", path, 4, ""), FileEntry("future", path, 4, "")], [0, 5], 0.3)
                sender = Sender(self.protocol, address, KEY, queue, self.protocol.options(ack_interval_s=0.02), 10)
                with self.assertRaises(TimeoutError):
                    sender.run()
                self.assertEqual(sender.files, 1)
                self.assertEqual(sender.socket.fileno(), -1)
                self.check_released(sender)
                self.assertFalse((root / "out/future").exists())
