"""The FTP adapter delivers nested trees with as few command round trips as FTP allows."""
import importlib.util
import logging
import os
import tempfile
import threading
import unittest
import time
from pathlib import Path

from ftlbench.experiments.types import FileEntry, FileQueue
from protocols.standard.net import upload_ftp


@unittest.skipIf(importlib.util.find_spec("pyftpdlib") is None, "needs pyftpdlib")
class FtpAdapterTests(unittest.TestCase):
    def setUp(self):
        from pyftpdlib.authorizers import DummyAuthorizer
        from pyftpdlib.handlers import FTPHandler
        from pyftpdlib.servers import FTPServer

        logging.getLogger("pyftpdlib").setLevel(logging.WARNING)
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name) / "received"
        self.root.mkdir()
        self.commands = []
        self.command_times = []
        command_times = self.command_times
        commands = self.commands

        class Recording(FTPHandler):
            def pre_process_command(self, line, cmd, arg):
                commands.append((cmd, arg))
                command_times.append((cmd, time.monotonic()))
                return super().pre_process_command(line, cmd, arg)

        authorizer = DummyAuthorizer()
        authorizer.add_user("bench", "secret", str(self.root), perm="elradfmwMT")
        Recording.authorizer = authorizer
        self.server = FTPServer(("127.0.0.1", 0), Recording)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"timeout": 0.05}, daemon=True)
        self.thread.start()
        os.environ["FTLBENCH_TEST_FTP_PASSWORD"] = "secret"

    def tearDown(self):
        self.server.close_all()
        self.thread.join(5)
        os.environ.pop("FTLBENCH_TEST_FTP_PASSWORD", None)
        self.directory.cleanup()

    def upload(self, contents, arrival_s=None):
        source = Path(self.directory.name) / "source"
        entries = []
        for relative, data in contents.items():
            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            entries.append(FileEntry(relative, path, len(data), ""))
        self.commands.clear()
        if arrival_s is not None:
            entries = FileQueue(entries, arrival_s, 30)
            self.queue = entries
        self.command_times.clear()
        upload_ftp(source, entries, {"host": "127.0.0.1", "port": self.server.address[1], "user": "bench",
                                     "password_env": "FTLBENCH_TEST_FTP_PASSWORD", "path": "/"}, 30)

    def test_nested_tree_needs_one_mkd_per_directory_and_binary_mode_once(self):
        tree = {"a/b/one.bin": b"\x00\r\n" * 700, "a/b/two.bin": b"2", "a/three.bin": b"3" * 5000,
                "top.bin": b"top", "empty": b""}
        self.upload(tree)
        for relative, data in tree.items():
            self.assertEqual((self.root / relative).read_bytes(), data, relative)
        names = [cmd for cmd, _ in self.commands]
        self.assertEqual(names.count("TYPE"), 1)
        self.assertEqual([arg for cmd, arg in self.commands if cmd == "MKD"], ["a", "a/b"])
        self.assertEqual([arg for cmd, arg in self.commands if cmd == "CWD"], ["/"])
        self.assertEqual(names.count("STOR"), len(tree))

    def test_existing_directories_are_reused_and_files_replaced(self):
        self.upload({"a/b/one.bin": b"old"})
        self.upload({"a/b/one.bin": b"new", "a/b/other.bin": b"x"})
        self.assertEqual((self.root / "a/b/one.bin").read_bytes(), b"new")
        self.assertEqual((self.root / "a/b/other.bin").read_bytes(), b"x")

    def test_stream_waits_for_arrivals_without_reauthenticating(self):
        tree = {"first": b"first", "nested/empty": b"", "nested/last": b"last"}
        self.upload(tree, [0, .1, .2])
        for relative, data in tree.items():
            self.assertEqual((self.root / relative).read_bytes(), data)
        stores = [stamp for cmd, stamp in self.command_times if cmd == "STOR"]
        self.assertEqual(len(stores), 3)
        for stamp, arrival in zip(stores, [0, .1, .2]):
            self.assertGreaterEqual(stamp - self.queue.started, arrival)
        names = [cmd for cmd, _ in self.commands]
        self.assertEqual(names.count("USER"), 1)
        self.assertEqual(names.count("PASS"), 1)
        self.assertEqual(names.count("TYPE"), 1)



if __name__ == "__main__":
    unittest.main()
