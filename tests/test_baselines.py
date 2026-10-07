"""Real HTTP and BSR adapters against their lab receivers: integrity and failure boundaries."""
import http.client
from pathlib import Path
import shutil
import socket
import socketserver
import tempfile
import threading
import time
import unittest

from ftlbench.experiments.runner import inventory, invoke, verify
from protocols.bsr.benchmark import upload_bsr
from protocols.standard.net import upload_http
from tests.test_real_transfer import process


def entries(source: Path):
    return sorted(inventory(source).values(), key=lambda entry: entry.relative)


class BaselineTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
