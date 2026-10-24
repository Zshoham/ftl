"""Native Kermit integrity, streaming admission, and deadline boundaries."""
from contextlib import contextmanager
from pathlib import Path
import shutil
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock

from ftlbench.api import FileQueue, Segment
from ftlbench.experiments.runner import inventory, verify
from protocols.standard.kermit import KermitReceiver, upload_kermit
from protocols.standard.kermit_wire import CapturedKermit


@contextmanager
def receiver(root):
    server = KermitReceiver(root, 0, Mock(), host="127.0.0.1")
    server.start(time.monotonic() + 5)
    try:
        yield server
    finally:
        server.stop()


@contextmanager
def recording_relay(target, lose=True):
    """Record sender packets; with ``lose``, drop one DATA packet and its first ACK, never repairing either."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(.05)
        stopped = threading.Event()
        record = {"data": None, "attempts": 0, "ack_dropped": False, "sent": []}

        def relay():
            client = None
            while not stopped.is_set():
                try:
                    packet, peer = udp.recvfrom(65535)
                except socket.timeout:
                    continue
                if peer == target:
                    if (lose and record["data"] is not None and packet[3] == ord("Y")
                            and packet[2] == record["data"][2] and not record["ack_dropped"]):
                        record["ack_dropped"] = True
                        continue
                    udp.sendto(packet, client)
                else:
                    client = peer
                    record["sent"].append(packet)
                    if packet[3] == ord("D") and record["data"] is None:
                        record["data"] = packet
                    if packet == record["data"]:
                        record["attempts"] += 1
                        if lose and record["attempts"] == 1:
                            continue
                    udp.sendto(packet, target)

        thread = threading.Thread(target=relay)
        thread.start()
        try:
            yield udp.getsockname()[1], record
        finally:
            stopped.set()
            thread.join(2)


@unittest.skipUnless(shutil.which("kermit"), "requires C-Kermit")
class KermitTests(unittest.TestCase):
    def test_binary_empty_and_literal_nested_names_only_offered_files(self):
        with tempfile.TemporaryDirectory() as directory:
            source, sink = Path(directory) / "source", Path(directory) / "sink"
            source.mkdir()
            sink.mkdir()
            expected = {
                "binary": bytes(range(256)) * 32,
                "empty": b"",
                "nested/{space}, ü 'quote' [*]?;name": b"unchanged\r\n\x00\xff",
                "-leading-option": b"data",
            }
            for name, body in expected.items():
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)
            offered = list(inventory(source).values())
            (source / "private-sibling").write_bytes(b"not offered")
            with receiver(sink) as server:
                upload_kermit(source, offered, {"host": "127.0.0.1", "port": server.port}, 10)
                verify(sink, offered)
            self.assertEqual({str(p.relative_to(sink)): p.read_bytes()
                              for p in sink.rglob("*") if p.is_file()}, expected)
            self.assertFalse(any(p.name.startswith(".ftl-kermit-") for p in source.iterdir()))

    def test_arrivals_deliver_before_queue_closes_over_one_udp_endpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            source, sink = Path(directory) / "source", Path(directory) / "sink"
            source.mkdir()
            sink.mkdir()
            (source / "first").write_bytes(b"first")
            (source / "second").write_bytes(b"second")
            offered = sorted(inventory(source).values(), key=lambda entry: entry.relative)
            queue = FileQueue(offered, [0, .8], 5)
            with receiver(sink) as server:
                observed = []

                def observe():
                    while not (sink / "first").exists() and time.monotonic() < queue.started + .7:
                        time.sleep(.005)
                    observed.append((time.monotonic(), (sink / "second").exists(), server.carrier.peer))

                watcher = threading.Thread(target=observe)
                watcher.start()
                try:
                    upload_kermit(source, queue, {"host": "127.0.0.1", "port": server.port}, 5)
                finally:
                    watcher.join(2)
                verify(sink, offered)
                self.assertLess(observed[0][0] - queue.started, .7)
                self.assertFalse(observed[0][1])
                self.assertEqual(observed[0][2], server.carrier.peer)
                self.assertGreaterEqual((sink / "second").stat().st_ctime -
                                        (sink / "first").stat().st_ctime, .5)

    def test_native_kermit_recovers_dropped_data_and_ack_packets(self):
        with tempfile.TemporaryDirectory() as directory:
            source, sink = Path(directory) / "source", Path(directory) / "sink"
            source.mkdir()
            sink.mkdir()
            (source / "data").write_bytes(bytes(range(256)) * 256)
            offered = list(inventory(source).values())
            with receiver(sink) as server, recording_relay(("127.0.0.1", server.port)) as (port, record):
                upload_kermit(source, offered, {"host": "127.0.0.1", "port": port}, 15)
                verify(sink, offered)
            self.assertTrue(record["ack_dropped"])
            self.assertGreaterEqual(record["attempts"], 3)

    def test_sender_capture_decodes_to_the_adapters_file_names_and_sizes(self):
        with tempfile.TemporaryDirectory() as directory:
            source, sink = Path(directory) / "source", Path(directory) / "sink"
            source.mkdir()
            sink.mkdir()
            expected = {"nested/{space}, ü [*]": bytes(range(256)) * 8, "plain": b"x" * 5000, "empty": b""}
            for name, body in expected.items():
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)
            offered = list(inventory(source).values())
            with receiver(sink) as server, recording_relay(("127.0.0.1", server.port), lose=False) as (port, record):
                upload_kermit(source, offered, {"host": "127.0.0.1", "port": port}, 10)
                verify(sink, offered)
            decoder = CapturedKermit(expected)
            ranges = {item for packet in record["sent"]
                      if (item := decoder(Segment(17, b"\x0a\0\0\1", b"\x0a\0\0\2", 4000, port, 0, False, packet)))}
            delivered = {}
            for _, start, end, relative in ranges:
                delivered[relative] = delivered.get(relative, 0) + end - start
            self.assertEqual({r for _, _, _, r in ranges}, set(expected))
            self.assertEqual({r: n for r, n in delivered.items() if n}, {r: len(b) for r, b in expected.items() if b})

    def test_stalled_peer_obeys_whole_upload_deadline(self):
        with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
            source = Path(directory)
            (source / "data").write_bytes(b"payload")
            offered = list(inventory(source).values())
            listener.bind(("127.0.0.1", 0))
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                upload_kermit(source, offered, {"host": "127.0.0.1", "port": listener.getsockname()[1]}, .2)
            self.assertLess(time.monotonic() - started, 2)
            self.assertEqual({p.name for p in source.iterdir()}, {"data"})


if __name__ == "__main__":
    unittest.main()
