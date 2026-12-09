"""The Trial lifecycle against the local host: real receiver and adapter processes on loopback, no root.

Every test crosses the seam callers use, ``Trial(config, host, log).run()``,
and observes only what a caller can: the result row, the delivery directory and
the receiver's port.
"""
from __future__ import annotations

import dataclasses
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from ftlbench import processes
from ftlbench.experiments import roles, trial as trial_module
from ftlbench.experiments.lab_contract import LAB_ADDRESS, RECEIVER_ADDRESS_ENV, LabError, WorkerConfig
from ftlbench.experiments.local_host import LocalHost, prepare
from ftlbench.experiments.trial import LINK_FIELDS, DeadlineExceeded, Log, Trial
from ftlbench.reporting.timeline import PHASE_FIELDS
from tests.trial_protocol import PORT_ENV

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKLOAD = {"data.bin": bytes(range(256)) * 16, "nested/note.txt": b"hello", "empty": b""}


class _FailingTeardown(LocalHost):
    def teardown_steps(self):
        def fail():
            raise OSError("device busy")

        return (("test cleanup", fail), *super().teardown_steps())


class _StalledTransfer(LocalHost):
    def transfer(self, *, started):
        time.sleep(60)


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class TrialTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = _free_port()
        os.environ[PORT_ENV] = str(cls.port)
        cls.addClassCleanup(os.environ.pop, PORT_ENV, None)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.trial_dir = self.root / "trial"
        self.trial_dir.mkdir()
        (self.root / "secrets").mkdir(mode=0o700)

    def config(self, *, protocol="trial-test", modules=("tests.trial_protocol",), mode="ok", timeout_s=20,
               settings=None, redact=(), options=None):
        source = self.root / "source"
        files = []
        for relative, content in WORKLOAD.items():
            path = source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            files.append({"relative": relative, "path": str(path), "size": len(content),
                          "sha256": hashlib.sha256(content).hexdigest()})
        return WorkerConfig(
            config_path=str(self.root / "secrets" / "lab-config.json"),
            protocol=protocol,
            protocol_modules=modules,
            seed=1,
            repo_root=str(REPO_ROOT),
            trial_dir=str(self.trial_dir),
            source=str(source),
            receiver_root=str(self.trial_dir / "receiver"),
            receiver_scratch=str(self.trial_dir / "receiver-scratch"),
            timeout_s=timeout_s,
            network={"forward": {}, "reverse": {}},
            tools={"python": sys.executable, "sh": "/bin/sh"},
            settings=settings or {},
            environment={},
            redact=tuple(redact),
            protocol_options={"mode": mode} if options is None else options,
            files=tuple(files),
        )

    def run_trial(self, config, host_type=LocalHost):
        log = Log(self.trial_dir / "lab.log", "lab")
        return Trial(config, host_type(config, log), log).run()

    def delivered(self):
        receiver = self.trial_dir / "receiver"
        return {path.relative_to(receiver).as_posix(): path.read_bytes()
                for path in receiver.rglob("*") if path.is_file()}

    def assert_receiver_stopped(self, port=None):
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", port or self.port))
            except OSError as error:
                self.fail(f"the receiver still holds its port after the trial: {error}")

    def test_successful_trial_verifies_and_records_the_result_fields(self):
        result = self.run_trial(self.config())

        self.assertEqual((result["status"], result["verified"], result["error"], result["failure_phase"]),
                         ("ok", True, None, None))
        self.assertEqual(result["cleanup_errors"], [])
        self.assertEqual(self.delivered(), WORKLOAD)
        self.assertEqual(result["delivered_bytes"], sum(map(len, WORKLOAD.values())))
        self.assertGreater(result["elapsed_s"], 0)
        self.assertAlmostEqual(result["goodput_Bps"], result["delivered_bytes"] / result["elapsed_s"],
                               delta=result["goodput_Bps"] * 1e-3)
        self.assertEqual(result["proto.files_sent"], len(WORKLOAD))
        # Completion times come from the delivered files, so they exist without a capture.
        self.assertGreater(result["completion_mean_s"], 0)
        # The local host captures nothing and says so, rather than reporting zeros.
        self.assertIsNone(result["capture"])
        self.assertIsNone(result["receiver_capture"])
        self.assertIsNone(result["timeline"])
        for key in (*LINK_FIELDS, *PHASE_FIELDS):
            self.assertIsNone(result[key], key)
        self.assertFalse((self.trial_dir / "timeline.json").exists())
        self.assertTrue(any("nothing was captured" in note for note in result["notes"]), result["notes"])
        self.assertIn("local host", result["implementation"])
        # The scratch directory never survives the trial, and the receiver has stopped.
        self.assertFalse((self.trial_dir / "receiver-scratch").exists())
        self.assert_receiver_stopped()

    def test_default_protocol_reaches_the_local_receiver_unchanged(self):
        try:
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 8080))
        except OSError:
            self.skipTest("the HTTP lab port 8080 is in use")
        result = self.run_trial(self.config(protocol="http", modules=("protocols",), options={}))

        self.assertEqual((result["status"], result["verified"], result["error"]), ("ok", True, None))
        self.assertEqual(self.delivered(), WORKLOAD)
        self.assert_receiver_stopped(8080)

    def test_a_receiver_directory_that_is_not_empty_is_rejected_before_any_transfer(self):
        stale = self.trial_dir / "receiver" / "stale.txt"
        stale.parent.mkdir()
        stale.write_bytes(b"left over")

        with self.assertRaisesRegex(LabError, "not empty"):
            self.run_trial(self.config())

        self.assertEqual(stale.read_bytes(), b"left over")
        self.assert_receiver_stopped()

    def test_adapter_failure_is_a_transfer_failure_and_still_tears_down(self):
        result = self.run_trial(self.config(mode="fail"))

        self.assertEqual((result["status"], result["verified"], result["failure_phase"]),
                         ("error", False, "transfer"))
        self.assertEqual(result["error"], "RuntimeError: the test adapter was told to fail")
        self.assertIsNone(result["goodput_Bps"])
        self.assertIsNone(result["delivered_bytes"])
        # Nothing was delivered, which verification reports as a note, not as the failure's cause.
        self.assertTrue(any("verification also failed" in note for note in result["notes"]), result["notes"])
        self.assertEqual(result["cleanup_errors"], [])
        self.assert_receiver_stopped()
        self.assertFalse((self.trial_dir / "receiver-scratch").exists())

    def test_an_adapter_failure_after_full_delivery_reports_no_throughput(self):
        result = self.run_trial(self.config(mode="fail-late"))

        self.assertEqual((result["status"], result["verified"], result["failure_phase"]),
                         ("error", True, "transfer"))
        self.assertIsNone(result["delivered_bytes"])
        self.assertIsNone(result["goodput_Bps"])

    def test_adapter_timeout_is_a_transfer_failure_at_the_deadline(self):
        started = time.monotonic()
        result = self.run_trial(self.config(mode="hang", timeout_s=1))

        self.assertLess(time.monotonic() - started, 15)
        self.assertEqual((result["status"], result["failure_phase"]), ("error", "transfer"))
        self.assertIn("TimeoutError", result["error"])
        self.assertGreaterEqual(result["elapsed_s"], 1)
        self.assertEqual(result["cleanup_errors"], [])
        self.assert_receiver_stopped()

    def test_an_extra_delivered_file_fails_verification(self):
        result = self.run_trial(self.config(mode="extra"))

        self.assertEqual((result["status"], result["verified"], result["failure_phase"]),
                         ("error", False, "verify"))
        self.assertIn("extra.bin", result["error"])
        self.assertIsNone(result["delivered_bytes"])
        self.assertIsNone(result["goodput_Bps"])
        self.assertIsNone(result["completion_mean_s"])
        self.assertEqual(self.delivered()["extra.bin"], b"not offered")

    def test_a_missing_delivered_file_fails_verification(self):
        result = self.run_trial(self.config(mode="skip"))

        self.assertEqual((result["status"], result["verified"], result["failure_phase"]),
                         ("error", False, "verify"))
        self.assertRegex(result["error"], "missing from the destination: empty")
        self.assertNotIn("empty", self.delivered())

    def test_secrets_stay_out_of_the_error_and_notes(self):
        result = self.run_trial(self.config(mode="leak", settings={"token": "s3cr3t-token"},
                                            redact=("s3cr3t-token",)))

        self.assertEqual(result["failure_phase"], "transfer")
        self.assertIn("<redacted>", result["error"])
        self.assertNotIn("s3cr3t-token", repr(result))

    def test_a_failing_receiver_shutdown_is_a_cleanup_error(self):
        result = self.run_trial(self.config(settings={"receiver": "stop-fails"}))

        self.assertEqual((result["status"], result["verified"]), ("ok", True))
        self.assertEqual(len(result["cleanup_errors"]), 1, result["cleanup_errors"])
        self.assertIn("receiver process", result["cleanup_errors"][0])
        self.assertIn("receiver shutdown boom", result["cleanup_errors"][0])
        self.assert_receiver_stopped()

    def test_a_failure_building_the_endpoint_options_is_a_lab_failure_not_a_transfer_failure(self):
        secret = "s3cr3t-token"
        with self.assertRaises(LabError) as raised:
            self.run_trial(self.config(mode="bad-options", settings={"token": secret}, redact=(secret,)))

        self.assertIn("rejected token <redacted>", str(raised.exception))
        log = (self.trial_dir / "lab.log").read_text()
        self.assertNotIn(secret, log + str(raised.exception))
        self.assertNotIn("transfer finished", log)
        self.assert_receiver_stopped()

    def test_a_trial_refuses_to_replace_an_armed_interval_timer(self):
        # In a subprocess: the timer is process-wide and the runner may own this process's.
        config = self.config()
        path = self.root / "config.json"
        path.write_text(config.to_json())
        script = (
            "import signal, sys\n"
            "from ftlbench.experiments.lab_contract import LabError, WorkerConfig\n"
            "from ftlbench.experiments.local_host import LocalHost\n"
            "from ftlbench.experiments.trial import Log, Trial\n"
            "config = WorkerConfig.load(sys.argv[1])\n"
            "log = Log(sys.argv[1] + '.log', 'lab')\n"
            "handler = signal.getsignal(signal.SIGALRM)\n"
            "signal.setitimer(signal.ITIMER_REAL, 100)\n"
            "try:\n"
            "    Trial(config, LocalHost(config, log), log).run()\n"
            "except LabError as error:\n"
            "    print('refused:', error)\n"
            "print('timer kept:', signal.getitimer(signal.ITIMER_REAL)[0] > 50)\n"
            "print('handler kept:', signal.getsignal(signal.SIGALRM) == handler)\n"
        )
        completed = subprocess.run([sys.executable, "-c", script, str(path)], cwd=REPO_ROOT,
                                   capture_output=True, text=True, timeout=60)

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("already armed", completed.stdout)
        self.assertIn("timer kept: True", completed.stdout)
        self.assertIn("handler kept: True", completed.stdout)
        self.assertFalse((self.trial_dir / "receiver").exists())

    def test_a_receiver_that_hangs_on_shutdown_is_a_cleanup_error(self):
        with mock.patch.object(roles, "SHUTDOWN_GRACE", 0.5):
            result = self.run_trial(self.config(settings={"receiver": "stop-hangs"}))

        self.assertEqual((result["status"], result["verified"]), ("ok", True))
        self.assertEqual(len(result["cleanup_errors"]), 1, result["cleanup_errors"])
        self.assertIn("receiver process", result["cleanup_errors"][0])
        self.assertIn("terminated", result["cleanup_errors"][0])
        self.assert_receiver_stopped()

    def test_a_receiver_that_died_during_the_trial_is_a_cleanup_error(self):
        config = self.config()
        for name in ("receiver", "receiver-scratch"):
            (self.trial_dir / name).mkdir()
        host = LocalHost(config, Log(self.trial_dir / "lab.log", "lab"))
        errors = []
        try:
            host.provision()
            os.kill(host.receiver.process.pid, signal.SIGKILL)
            host.receiver.process.wait(10)
        finally:
            for name, step in host.teardown_steps():
                try:
                    step()
                except LabError as error:
                    errors.append((name, str(error)))

        self.assertEqual([name for name, _ in errors], ["receiver process"])
        self.assertIn(f"exited with status {-signal.SIGKILL}", errors[0][1])

    def test_a_namespaces_trial_refuses_an_ambient_receiver_address_before_preparing_secrets(self):
        (self.root / "source").mkdir()
        output = self.root / "out"
        output.mkdir()
        record = self.root / "prepared.txt"
        script = (
            "import sys, types\n"
            "from pathlib import Path\n"
            "from ftlbench import registry\n"
            "from ftlbench.experiments import network\n"
            "registry.load('tests.trial_protocol')\n"
            "experiment = types.SimpleNamespace(network={}, timeout_s=1, protocol_modules=(), "
            "arrival_times=(), arrivals=None)\n"
            "planned = types.SimpleNamespace(seed=1, candidate=types.SimpleNamespace(protocol='trial-test', "
            "settings={}))\n"
            "try:\n"
            "    network.run_trial(experiment, planned, Path(sys.argv[1]), [], Path(sys.argv[2]))\n"
            "except RuntimeError as error:\n"
            "    print('refused:', error)\n"
        )
        completed = subprocess.run(
            [sys.executable, "-c", script, str(self.root / "source"), str(output)], cwd=REPO_ROOT,
            env={**os.environ, RECEIVER_ADDRESS_ENV: "127.0.0.1", "FTLBENCH_TEST_PREPARE_LOG": str(record)},
            capture_output=True, text=True, timeout=60)

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn(f"refused: {RECEIVER_ADDRESS_ENV} is set", completed.stdout)
        self.assertFalse(record.exists(), "preparation ran with the ambient address")

    def test_the_namespaces_environment_pins_the_receiver_address(self):
        probe = [sys.executable, "-c", "from ftlbench.api import RECEIVER_ADDRESS; print(RECEIVER_ADDRESS)"]
        with mock.patch.dict(os.environ, {RECEIVER_ADDRESS_ENV: "127.0.0.1"}):
            pinned = roles.python_environment(REPO_ROOT)
        completed = subprocess.run(probe, cwd=REPO_ROOT, env=pinned, capture_output=True, text=True, timeout=60)

        self.assertNotIn(RECEIVER_ADDRESS_ENV, pinned)
        self.assertEqual(completed.stdout.strip(), LAB_ADDRESS)

    def test_a_cancelled_sender_exits_instead_of_reporting_a_failed_transfer(self):
        config = self.config(mode="hang", timeout_s=30)
        for name in ("receiver", "receiver-scratch"):
            (self.trial_dir / name).mkdir()
        host = LocalHost(config, Log(self.trial_dir / "lab.log", "lab"))
        self.addCleanup(lambda: [step() for _, step in host.teardown_steps()])
        host.provision()
        host.prepare_transfer()
        failures = []

        def transfer():
            try:
                failures.append(host.transfer(started=time.monotonic()))
            except LabError as error:
                failures.append(error)

        worker = threading.Thread(target=transfer)
        worker.start()
        time.sleep(1.0)
        host.sender.process.send_signal(signal.SIGTERM)
        worker.join(15)

        self.assertFalse(worker.is_alive())
        self.assertEqual(len(failures), 1)
        self.assertIsInstance(failures[0], LabError)
        self.assertIn("exited before", str(failures[0]))
        self.assertEqual(host.sender.process.wait(10), 0)

    def test_ssh_clients_keep_strict_host_key_checking_against_the_loopback_receiver(self):
        tools = {name: shutil.which(name) for name in ("ssh", "scp", "rsync", "ssh-keygen")}
        if not all(tools.values()) or importlib.util.find_spec("paramiko") is None:
            self.skipTest("needs ssh, scp, rsync, ssh-keygen and paramiko")
        try:
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 8022))
        except OSError:
            self.skipTest("the SSH lab port 8022 is in use")

        def run(arguments, description, *, cwd=None, env=None):
            processes.run(arguments, stage=description, timeout=60, cwd=cwd, env=env)

        for protocol in ("rsync", "scp"):
            with self.subTest(protocol=protocol):
                self.trial_dir = self.root / protocol
                self.trial_dir.mkdir()
                keys = self.root / "keys" / protocol
                keys.mkdir(parents=True, mode=0o700)
                config = self.config(protocol=protocol, modules=("protocols",), options={})
                config = dataclasses.replace(config, tools={**config.tools, **tools})
                secrets = prepare(protocol, keys, config.tools, run, REPO_ROOT)
                self.assertIn(f"[127.0.0.1]:{8022} ", Path(secrets.settings["ssh_known_hosts"]).read_text())
                config = dataclasses.replace(config, settings=dict(secrets.settings),
                                             environment=dict(secrets.environment), redact=secrets.redact)

                result = self.run_trial(config)

                self.assertEqual((result["status"], result["verified"], result["error"]), ("ok", True, None))
                self.assertEqual(self.delivered(), WORKLOAD)
                self.assert_receiver_stopped(8022)

    def test_a_failing_teardown_step_is_recorded_and_does_not_stop_the_others_or_mask_the_result(self):
        result = self.run_trial(self.config(), _FailingTeardown)

        self.assertEqual((result["status"], result["verified"]), ("ok", True))
        self.assertEqual(result["cleanup_errors"], ["test cleanup: OSError: device busy"])
        self.assert_receiver_stopped()

    def test_the_activity_deadline_aborts_a_stalled_transfer_after_tearing_down(self):
        previous = signal.getsignal(signal.SIGALRM)
        started = time.monotonic()
        with mock.patch.object(trial_module, "DEADLINE_GRACE_S", 0.0):
            with self.assertRaises(DeadlineExceeded):
                self.run_trial(self.config(timeout_s=2), _StalledTransfer)

        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(signal.getsignal(signal.SIGALRM), previous)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL)[0], 0)
        self.assert_receiver_stopped()
        self.assertFalse((self.trial_dir / "receiver-scratch").exists())


if __name__ == "__main__":
    unittest.main()
