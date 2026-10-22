"""Real HTTP and BSR adapters against their lab receivers: integrity and failure boundaries."""
import http.client
import http.server
from pathlib import Path
import shutil
import socket
import socketserver
import tempfile
import threading
import time
import unittest

from unittest.mock import Mock, patch

from ftlbench.api import FileQueue
from protocols.standard.ssh import upload_rsync, upload_scp
from ftlbench.experiments.runner import inventory, invoke, verify
from protocols.bsr.benchmark import upload_bsr
from protocols.standard.net import upload_http
from tests.test_real_transfer import process


def entries(source: Path):
    return sorted(inventory(source).values(), key=lambda entry: entry.relative)


class BaselineTests(unittest.TestCase):
    def test_http_stream_waits_for_arrivals_on_one_connection(self):
        received = []

        class Sink(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_PUT(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                received.append((self.path, body, time.monotonic(), self.client_address))
                self.send_response(201)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as directory, http.server.HTTPServer(("127.0.0.1", 0), Sink) as server:
            source = Path(directory)
            (source / "first").write_bytes(b"one")
            (source / "nested").mkdir()
            (source / "nested/empty").write_bytes(b"")
            offered = entries(source)
            (source / "private").write_bytes(b"never offered")
            queue = FileQueue(offered, [0, .15], 3)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                upload_http(source, queue, {"url": f"http://127.0.0.1:{server.server_port}"}, 3)
            finally:
                server.shutdown()
                thread.join(3)
            self.assertEqual([(name, body) for name, body, _, _ in received],
                             [("/first", b"one"), ("/nested/empty", b"")])
            self.assertGreaterEqual(received[1][2] - queue.started, .15)
            self.assertEqual(received[0][3], received[1][3])

    def test_candidate_adapter_transfers_only_the_offered_files_not_source_siblings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "source").mkdir()
            (root / "source/data").write_bytes(b"selected")
            (root / "source/private-sibling").write_bytes(b"must not be transferred")
            (root / "key").write_text("19" * 32)
            offered = [entry for entry in entries(root / "source") if entry.relative == "data"]
            with process(["-m", "protocols.bsr.transfer", "receive", "--bind", "127.0.0.1:0",
                          "--output", str(root / "sink"), "--state-dir", str(root / "scratch"),
                          "--key-file", str(root / "key")], "Listening on ") as (_, ready):
                metrics = upload_bsr(root / "source", offered, {
                    "to": ready.split()[-1], "key_file": str(root / "key"),
                }, 5)
                self.assertEqual(metrics["completed_files"], 1)
                verify(root / "sink", offered)
                self.assertFalse((root / "sink/private-sibling").exists())

    def test_http_upload_verifies_binary_empty_and_unusual_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            (source / "nested").mkdir(parents=True)
            expected = {"binary": bytes(range(256)) * 32, "empty": b"", "nested/space \u00fc 'quote'": b"bytes"}
            for name, body in expected.items():
                (source / name).write_bytes(body)
            with process(["-m", "protocols.standard.http_sink", "--bind", "127.0.0.1:0",
                          "--output", str(root / "sink"), "--staging", str(root / "scratch")],
                         "Listening on ") as (_, ready):
                offered = entries(source)
                upload_http(source, offered, {"url": "http://" + ready.split()[-1]}, 5)
                verify(root / "sink", offered)
                self.assertEqual(list((root / "scratch").iterdir()), [])

    def test_verification_requires_exactly_the_offered_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, sink = root / "source", root / "sink"
            for path in (source / "nested", sink / "nested"):
                path.mkdir(parents=True)
            (source / "nested/data").write_bytes(b"expected")
            offered = entries(source)
            (sink / "nested/data").write_bytes(b"expected")
            verify(sink, offered)
            for name, damage, error in (
                ("same-size corruption", lambda: (sink / "nested/data").write_bytes(b"corrupt!"), ValueError),
                ("leftover file", lambda: (sink / ".staging-1").write_bytes(b""), ValueError),
                ("leftover empty directory", lambda: (sink / ".state").mkdir(), ValueError),
                ("symlinked file", lambda: (sink / "nested/data").symlink_to(source / "nested/data"), OSError),
            ):
                with self.subTest(case=name):
                    shutil.rmtree(sink)
                    shutil.copytree(source, sink)
                    if name == "symlinked file":
                        (sink / "nested/data").unlink()
                    damage()
                    with self.assertRaises(error):
                        verify(sink, offered)

    def test_http_sink_refuses_escape_and_cleans_disconnected_upload(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sink").mkdir()
            (root / "outside").mkdir()
            (root / "sink/link").symlink_to(root / "outside", target_is_directory=True)
            with process(["-m", "protocols.standard.http_sink", "--bind", "127.0.0.1:0", "--output", str(root / "sink")], "Listening on ") as (_, ready):
                host, port = ready.split()[-1].split(":")
                for path in ("/%2e%2e/escaped", "/link/escaped"):
                    client = http.client.HTTPConnection(host, int(port), timeout=3)
                    client.request("PUT", path, body=b"escape")
                    response = client.getresponse()
                    self.assertGreaterEqual(response.status, 400)
                    response.read()
                    client.close()
                with socket.create_connection((host, int(port)), timeout=3) as connection:
                    connection.sendall(b"PUT /partial HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nshort")
                client = http.client.HTTPConnection(host, int(port), timeout=3)
                client.request("PUT", "/complete", body=b"complete")
                response = client.getresponse()
                self.assertEqual(response.status, 201)
                response.read()
                client.close()
                self.assertFalse((root / "escaped").exists())
                self.assertFalse((root / "outside/escaped").exists())
                self.assertFalse((root / "sink/partial").exists())
                self.assertEqual(list((root / "sink").glob(".http-upload-*")), [])


    def test_trial_deadline_stops_trickling_response_headers(self):
        class Trickler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.recv(65536)
                try:
                    for byte in b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n":
                        self.request.sendall(bytes([byte]))
                        time.sleep(.1)
                except OSError:
                    pass

        with tempfile.TemporaryDirectory() as directory, socketserver.TCPServer(("127.0.0.1", 0), Trickler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                root = Path(directory)
                (root / "source").mkdir()
                (root / "source/data").write_bytes(b"bounded")
                options = {"protocol": "http", "url": f"http://127.0.0.1:{server.server_address[1]}"}
                started = time.monotonic()
                with self.assertRaises(TimeoutError):
                    invoke(root / "source", entries(root / "source"), options, .2)
                self.assertLess(time.monotonic() - started, 2)
            finally:
                server.shutdown()
                thread.join(timeout=3)


class NativeStreamingTests(unittest.TestCase):
    def test_native_batches_use_one_master_and_only_ready_files(self):
        for upload, native in ((upload_rsync, "rsync"), (upload_scp, "scp")):
            with self.subTest(protocol=native), tempfile.TemporaryDirectory() as directory:
                source = Path(directory) / "source"
                source.mkdir()
                for name, body in (("a", b"a"), ("b", b""), ("c", b"c"), ("d", b"d")):
                    path = source / "nested" / name
                    path.parent.mkdir(exist_ok=True)
                    path.write_bytes(body)
                offered = entries(source)
                (source / "private").write_bytes(b"never offered")
                clock = [0.0]
                batches = []
                deadlines = []
                masters = []
                master = Mock()
                master.poll.return_value = None

                def start(arguments, **kwargs):
                    masters.append(arguments)
                    Path(arguments[arguments.index("-S") + 1]).touch()
                    return master

                def command(arguments, deadline, stage, sensitive):
                    deadlines.append(deadline)
                    if arguments[0] == "ssh":
                        self.assertIn("ControlMaster=no", arguments)
                        self.assertIn("ProxyCommand=false", arguments)
                        return
                    self.assertEqual(arguments[0], native)
                    staged = Path(arguments[-2])
                    batches.append(sorted(path.relative_to(staged).as_posix()
                                          for path in staged.rglob("*") if path.is_file()))
                    self.assertIn("ControlMaster=no", " ".join(arguments))
                    if len(batches) == 1:
                        clock[0] = 3.0  # two arrivals accumulate during this native command

                with patch("protocols.standard.ssh.time.monotonic", side_effect=lambda: clock[0]), \
                     patch("protocols.standard.ssh.time.sleep", side_effect=lambda delay: clock.__setitem__(0, clock[0] + delay)), \
                     patch("protocols.standard.ssh.subprocess.Popen", side_effect=start), \
                     patch("protocols.standard.ssh._run", side_effect=command), \
                     patch("protocols.standard.ssh.stop_process") as stop:
                    queue = FileQueue(offered, [0, 1, 2, 4], 10, started=0)
                    upload(source, queue, {"host": "host", "path": "/sink", "known_hosts": "/hosts"}, 20)
                self.assertEqual(batches, [["nested/a"], ["nested/b", "nested/c"], ["nested/d"]])
                self.assertEqual(len(masters), 1)
                self.assertEqual(deadlines, [10, 10, 10, 10])
                stop.assert_called_once_with(master, term_timeout=.25, group=True)

    def test_native_idle_wait_obeys_shorter_adapter_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            (source / "data").write_bytes(b"data")
            clock = [0.0]
            master = Mock()
            master.poll.return_value = None

            def start(arguments, **kwargs):
                Path(arguments[arguments.index("-S") + 1]).touch()
                return master

            with patch("protocols.standard.ssh.time.monotonic", side_effect=lambda: clock[0]), \
                 patch("protocols.standard.ssh.time.sleep", side_effect=lambda delay: clock.__setitem__(0, clock[0] + delay)), \
                 patch("protocols.standard.ssh.subprocess.Popen", side_effect=start), \
                 patch("protocols.standard.ssh._run") as command, \
                 patch("protocols.standard.ssh.stop_process") as stop:
                with self.assertRaises(TimeoutError):
                    upload_rsync(source, FileQueue(entries(source), [5], 10, started=0),
                                 {"host": "host", "path": "/sink", "known_hosts": "/hosts"}, 1)
            self.assertEqual(clock[0], 1)
            self.assertEqual(command.call_count, 1)  # setup, never a future-file transfer
            stop.assert_called_once_with(master, term_timeout=.25, group=True)


if __name__ == "__main__":
    unittest.main()
