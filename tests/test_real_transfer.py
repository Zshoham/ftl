"""Bounded process-level tests of actual UDP bytes, not simulated delivery."""
from contextlib import contextmanager
import json
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import unittest


@contextmanager
def process(arguments, ready=None):
    child = subprocess.Popen([sys.executable, *arguments], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert child.stdout is not None and child.stderr is not None
    try:
        line = ''
        if ready:
            if not select.select([child.stdout], [], [], 5)[0]:
                raise AssertionError('process did not become ready')
            line = child.stdout.readline().strip()
            if not line.startswith(ready):
                raise AssertionError(f'bad readiness: {line}')
        yield child, line
    finally:
        if child.poll() is None:
            child.send_signal(signal.SIGINT)
        try:
            child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate(timeout=5)


class RealTransferTests(unittest.TestCase):
    def setup_files(self, root):
        (root / 'input').mkdir()
        (root / 'key').write_text('31' * 32 + '\n')
        config = {"$schema": "../schemas/protocols/reliable-options.schema.json",
                  "send_rate_Bps": 300000, "feedback_rate_Bps": 10000, "payload_bytes": 512,
                  "window_packets": 512, "retry_timeout_s": .4, "ack_interval_s": .03, "ack_max_ranges": 64}
        (root / 'options.json').write_text(json.dumps(config))

    def receiver_args(self, root, *extra):
        return ['-m', 'protocols.bsr.transfer', 'receive', '--bind', '127.0.0.1:0',
                '--output', str(root / 'out'), '--state-dir', str(root / 'receiver-state'),
                '--key-file', str(root / 'key'), *extra]

    def sender_args(self, root, target, *extra):
        return ['-m', 'protocols.bsr.transfer', 'send', '--to', target, '--key-file', str(root / 'key'),
                '--state-dir', str(root / 'sender-state'), '--config', str(root / 'options.json'),
                *extra, str(root / 'input')]

    def test_every_reliability_strategy_transfers_real_payloads(self):
        for mode in ("stop-and-wait", "selective-repeat", "bsr"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.setup_files(root)
                contents = bytes(range(256)) * 16
                (root / "input/data").write_bytes(contents)
                (root / "input/empty").write_bytes(b"")
                with process(self.receiver_args(root), "Listening on ") as (_, ready):
                    result = subprocess.run(
                        [sys.executable, *self.sender_args(
                            root, ready.split()[-1], "--mode", mode, "--timeout", "5"
                        )],
                        capture_output=True, text=True, timeout=10,
                    )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["completed_files"], 2)
                self.assertEqual((root / "out/data").read_bytes(), contents)
                self.assertEqual((root / "out/empty").read_bytes(), b"")

    def test_loss_of_data_and_durable_completion_controls_recovers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.setup_files(root)
            expected = bytes(range(256)) * 400
            (root / 'input/data').write_bytes(expected)
            (root / 'input/empty').write_bytes(b'')
            with process(self.receiver_args(root), 'Listening on ') as (_, readiness):
                target = readiness.split()[-1]
                proxy_args = ['-m', 'tests.udp_proxy', '--target', target, '--latency', '.02',
                              '--loss', '.02', '--outage', '.1:.35', '--drop-kind-once', '5',
                              '--drop-kind-once', '6', '--drop-kind-once', '8']
                with process(proxy_args, 'Proxy on ') as (_, proxy_ready):
                    result = subprocess.run([sys.executable, *self.sender_args(root, proxy_ready.split()[-1], '--timeout', '12')],
                                            capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    metrics = json.loads(result.stdout)
                    self.assertEqual(metrics['completed_files'], 2)
                    self.assertEqual(metrics['committed_bytes'], len(expected))
                    self.assertEqual((root / 'out/data').read_bytes(), expected)
                    self.assertEqual((root / 'out/empty').read_bytes(), b'')
                    self.assertGreater(metrics['forward_wire_bytes'], len(expected))
                    self.assertEqual((root / 'input/data').read_bytes(), expected)

    def test_slow_source_reads_do_not_create_negative_pacing_timers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.setup_files(root)
            contents = bytes(range(256)) * 256
            (root / "input/slow-disk").write_bytes(contents)
            options = json.loads((root / "options.json").read_text())
            options["send_rate_Bps"] = 3800000
            (root / "options.json").write_text(json.dumps(options))
            runner = (
                "import time\n"
                "from protocols.bsr.storage import SourceStore\n"
                "from protocols.bsr.transfer import main\n"
                "original_read = SourceStore.read\n"
                "def slow_read(self, *args):\n"
                "    time.sleep(.003)\n"
                "    return original_read(self, *args)\n"
                "SourceStore.read = slow_read\n"
                "raise SystemExit(main())\n"
            )
            with process(self.receiver_args(root), "Listening on ") as (_, ready):
                arguments = self.sender_args(root, ready.split()[-1], "--timeout", "10")
                result = subprocess.run([sys.executable, "-c", runner, *arguments[2:]],
                                        capture_output=True, text=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((root / "out/slow-disk").read_bytes(), contents)

    def test_source_state_inside_input_is_not_transmitted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.setup_files(root)
            (root / "input/document").write_bytes(b"only this file")
            with process(self.receiver_args(root), "Listening on ") as (_, ready):
                arguments = self.sender_args(root, ready.split()[-1], "--timeout", "5")
                arguments[arguments.index("--state-dir") + 1] = str(root / "input/cache/../cache")
                result = subprocess.run([sys.executable, *arguments], capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["completed_files"], 1)
                self.assertEqual((root / "out/document").read_bytes(), b"only this file")
                self.assertFalse((root / "out/cache").exists())

    def test_receiver_refuses_excessive_feedback_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.setup_files(root)
            (root / "input/document").write_bytes(b"requires admission")
            with process(self.receiver_args(root, "--feedback-rate-limit", "1000"), "Listening on ") as (_, ready):
                result = subprocess.run(
                    [sys.executable, *self.sender_args(root, ready.split()[-1], "--timeout", "3")],
                    capture_output=True, text=True, timeout=5,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((root / "out/document").exists())
                (root / "limited.json").write_text(json.dumps({"feedback_rate_Bps": 1000}))
                accepted = subprocess.run(
                    [sys.executable, *self.sender_args(
                        root, ready.split()[-1], "--config", str(root / "limited.json"), "--timeout", "5",
                    )],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(accepted.returncode, 0, accepted.stderr)
                self.assertEqual((root / "out/document").read_bytes(), b"requires admission")

    def test_stop_and_wait_sender_rejects_an_oversized_window_before_forcing_one_packet(self):
        # Stop-and-wait always runs a one-packet window, but a configured window above the UDP limit is still an
        # invalid setting, as it is in an experiment, so the sender refuses it before contacting anyone.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.setup_files(root)
            (root / "input/document").write_bytes(b"never sent")
            (root / "oversized.json").write_text(json.dumps({"window_packets": 65537}))
            args = self.sender_args(root, "127.0.0.1:9", "--config", str(root / "oversized.json"),
                                    "--mode", "stop-and-wait", "--timeout", "2")
            result = subprocess.run([sys.executable, *args], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertIn("protocol_options.window_packets must be <= 65536", result.stderr)

    def test_wrong_shared_key_cannot_publish_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.setup_files(root)
            (root / 'input/private').write_bytes(b'not authorized')
            with process(self.receiver_args(root), 'Listening on ') as (_, ready):
                (root / 'wrong-key').write_text('42' * 32)
                args = self.sender_args(root, ready.split()[-1], '--timeout', '.4')
                args[args.index('--key-file') + 1] = str(root / 'wrong-key')
                result = subprocess.run([sys.executable, *args], capture_output=True, text=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((root / 'out/private').exists())

    # Streaming admission uses the same real authenticated UDP receiver as batch.
    def test_streaming_reliability_modes_survive_idle_and_overlapping_arrivals(self):
        import hashlib
        import time
        from unittest.mock import patch

        from ftlbench.api import FileEntry, FileQueue
        from protocols.bsr.benchmark import upload_bsr
        from protocols.bsr.transfer import _Sender

        for mode in ("stop-and-wait", "selective-repeat", "bsr"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                self.setup_files(root)
                payloads = (b"first commit before idle", bytes(range(256)) * 256, b"overlap")
                names = ("nested/first", "nested/second", "third")
                entries = []
                for index, (name, content) in enumerate(zip(names, payloads)):
                    path = root / "input" / str(index)
                    path.write_bytes(content)
                    entries.append(FileEntry(name, path, len(content), hashlib.sha256(content).hexdigest()))
                (root / "input/not-offered").write_bytes(b"must not be sent")
                protocol_options = json.loads((root / "options.json").read_text())
                protocol_options.pop("$schema")
                protocol_options["send_rate_Bps"] = 80000
                admissions = []
                original_admit = _Sender.admit
                original_emit = _Sender.emit
                finishes = []

                def record_admission(sender):
                    active_before = tuple(sender.active)
                    admitted = original_admit(sender)
                    if admitted:
                        admissions.append((sender.session, sender.next_id - 1,
                                           sender.completed_files, active_before,
                                           time.monotonic() - queue.started))
                    return admitted

                def record_emit(sender, kind, payload, body=b""):
                    from protocols.bsr import wire
                    if kind == wire.FIN:
                        self.assertTrue(queue.closed)
                        self.assertFalse(sender.active)
                        self.assertEqual(sender.completed_files, 3)
                        finishes.append((sender.session, payload["file_count"]))
                    return original_emit(sender, kind, payload, body)

                with process(self.receiver_args(root, "--idle-timeout", ".4"), "Listening on ") as (_, ready):
                    queue = FileQueue(entries, (.1, .9, .95), 12)
                    with patch.object(_Sender, "admit", record_admission), \
                            patch.object(_Sender, "emit", record_emit):
                        metrics = upload_bsr(
                            root / "input", queue,
                            {"to": ready.split()[-1], "key_file": root / "key",
                             "protocol_options": protocol_options},
                            12, mode=mode,
                        )
                self.assertTrue(queue.closed)
                self.assertEqual(metrics["completed_files"], 3)
                self.assertEqual(metrics["committed_bytes"], sum(map(len, payloads)))
                self.assertEqual(len({record[0] for record in admissions}), 1)
                self.assertEqual([record[1] for record in admissions], [0, 1, 2])
                self.assertTrue(finishes)
                self.assertTrue(all(session == admissions[0][0] and count == 3
                                    for session, count in finishes))
                self.assertEqual(admissions[1][2], 1, "initial file must commit before the idle gap ends")
                self.assertIn(1, admissions[2][3], "new arrivals must not wait for the active file to commit")
                for record, arrival in zip(admissions, (.1, .9, .95)):
                    self.assertGreaterEqual(record[4], arrival)
                for name, content in zip(names, payloads):
                    self.assertEqual((root / "out" / name).read_bytes(), content)
                self.assertEqual(
                    sorted(path.relative_to(root / "out").as_posix()
                           for path in (root / "out").rglob("*") if path.is_file()),
                    sorted(names),
                )

    def test_streaming_sender_enforces_total_deadline_during_idle_gap(self):
        import hashlib
        from ftlbench.api import FileEntry, FileQueue
        from protocols.bsr.benchmark import upload_bsr

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.setup_files(root)
            path = root / "input/future"
            path.write_bytes(b"not yet offered")
            entry = FileEntry("future", path, path.stat().st_size,
                              hashlib.sha256(path.read_bytes()).hexdigest())
            with process(self.receiver_args(root), "Listening on ") as (_, ready):
                queue = FileQueue([entry], [5], .3)
                with self.assertRaises(TimeoutError):
                    upload_bsr(root / "input", queue,
                               {"to": ready.split()[-1], "key_file": root / "key"}, 10)
            self.assertFalse((root / "out/future").exists())


if __name__ == '__main__':
    unittest.main()
