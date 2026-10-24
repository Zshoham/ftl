"""Opt-in real Linux lab checks: FTLBENCH_TEST_LAB=1 with the lab dependencies.

These exercise real sockets, clients, tc netem and packet capture. They are not
mocked fallback tests and never change the host network configuration.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from ftlbench.reporting.capture import flow_frames
from ftlbench.results import COMMON_FIELDS


@unittest.skipUnless(os.environ.get("FTLBENCH_TEST_LAB") == "1", "set FTLBENCH_TEST_LAB=1 for real network tests")
class ComparisonLabTests(unittest.TestCase):
    def run_experiment(self, root, spec, timeout=120):
        config = root / "input.json"
        config.write_text(json.dumps(spec))
        output = root / "run"
        result = subprocess.run([sys.executable, "-m", "ftlbench", "run",
                                 "--experiment", str(config), "--output", str(output)],
                                text=True, capture_output=True, timeout=timeout)
        return result, output

    def spec(self):
        return {"schema_version": 3, "seed": 17, "repetitions": 1, "timeout_s": 10,
                "candidates": [
                    {"name": protocol, "protocol": protocol, "settings": {}}
                    for protocol in ("http", "rsync", "scp", "ftp", "kermit", "stop-and-wait",
                                     "selective-repeat", "bsr", "sprint", "raptorq")
                ],
                "workload": {"files": [
                    {"path": "data.bin", "size_bytes": 8192},
                    {"path": "empty", "size_bytes": 0},
                    {"path": "document.key", "size_bytes": 7},
                ]},
                "network": {"forward": {"latency_ms": 2},
                            "reverse": {"latency_ms": 2}}}

    def test_every_real_candidate_delivers_same_files_and_records_packets(self):
        with tempfile.TemporaryDirectory() as directory:
            result, output = self.run_experiment(Path(directory), self.spec())
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            rows = json.loads((output / "results.json").read_text())
            self.assertEqual(
                {row["candidate"] for row in rows},
                {candidate["name"] for candidate in self.spec()["candidates"]},
            )
            resolved = json.loads((output / "experiment.json").read_text())
            for row in rows:
                self.assertTrue(row["verified"], row)
                receiver = output / row["trial_dir"] / "receiver"
                self.assertEqual((receiver / "data.bin").stat().st_size, 8192)
                for direction in ("forward", "reverse"):
                    qdiscs = json.loads((output / row["trial_dir"] / f"{direction}-qdisc.json").read_text())
                    effective = next(item["options"] for item in qdiscs if item["kind"] == "netem")
                    expected = resolved["network"][direction]
                    self.assertEqual(effective["rate"]["rate"], expected["rate_Bps"])
                    self.assertAlmostEqual(effective["delay"]["delay"], expected["latency_ms"] / 1000)
                self.assertEqual((receiver / "empty").read_bytes(), b"")
                self.assertEqual((receiver / "document.key").stat().st_size, 7)
                frames, other = flow_frames(output / row["capture"], sender_ip="10.0.0.1", receiver_ip="10.0.0.2")
                self.assertGreater(len(frames["forward"]), 0)
                self.assertTrue((output / row["receiver_capture"]).is_file())
                # The lab link carries the trial's traffic and nothing else.
                self.assertEqual(row["other_frames"], 0, row["candidate"])
                self.assertEqual(other, 0)
                for direction in ("forward", "reverse"):
                    self.assertGreater(row[f"{direction}_frames"], 0)
                    self.assertEqual(row[f"{direction}_lost_frames"], 0, row["candidate"])
                    self.assertEqual(row[f"{direction}_netem_drops"], 0)
                self.assertTrue(set(COMMON_FIELDS) <= row.keys())
            self.assertTrue((output / "report.html").is_file())
            self.assertTrue((output / "results.jsonl").is_file())
            self.assertTrue((output / "results.csv").is_file())
            self.assertTrue((output / "statistics.json").is_file())

    def test_streaming_arrivals_deliver_before_production_ends_without_early_files(self):
        with tempfile.TemporaryDirectory() as directory:
            spec = self.spec()
            spec["workload"].update(passes=2, arrivals={"interval_s": .3})
            result, output = self.run_experiment(Path(directory), spec)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            manifest = json.loads((output / "workload.json").read_text())
            scheduled = {entry["path"]: entry["arrival_s"] for entry in manifest}
            for row in json.loads((output / "results.json").read_text()):
                self.assertTrue(row["verified"], row)
                record = json.loads((output / row["timeline"]).read_text())["deliveries"]
                observed = {entry["path"]: entry for entry in record["files"]}
                self.assertEqual(observed.keys(), scheduled.keys())
                for path, arrival in scheduled.items():
                    entry = observed[path]
                    self.assertAlmostEqual(entry["offered_s"] - record["offered_s"], arrival)
                    self.assertGreaterEqual(entry["delivered_s"], entry["offered_s"], row["candidate"])
                self.assertLess(observed["pass-1/data.bin"]["delivered_s"],
                                observed["pass-2/document.key"]["offered_s"], row["candidate"])

    def test_total_forward_loss_is_a_failed_transfer_not_a_goodput_sample(self):
        with tempfile.TemporaryDirectory() as directory:
            spec = self.spec()
            spec["candidates"] = [{"name": "http", "protocol": "http", "settings": {}}]
            spec["timeout_s"] = 0.5
            spec["network"]["forward"]["loss_percent"] = 100
            result, output = self.run_experiment(Path(directory), spec)
            self.assertEqual(result.returncode, 1, result.stderr + result.stdout)
            row, = json.loads((output / "results.json").read_text())
            self.assertEqual(row["status"], "error")
            self.assertFalse(row["verified"])
            self.assertIsNone(row["goodput_Bps"])
            self.assertFalse(row.get("infrastructure_error", False), row)
            # The sender's attempts are captured before the link drops every one of them.
            self.assertGreater(row["forward_frames"], 0)
            self.assertEqual(row["forward_lost_frames"], row["forward_frames"])
            self.assertEqual(row["forward_netem_drops"], row["forward_frames"])
            self.assertEqual(row["reverse_frames"], 0)
            self.assertEqual(row["other_frames"], 0)

    def test_partial_loss_is_counted_at_both_ends_and_agrees_with_netem(self):
        with tempfile.TemporaryDirectory() as directory:
            spec = self.spec()
            spec["candidates"] = [{"name": "http", "protocol": "http", "settings": {}}]
            spec["timeout_s"] = 60
            spec["workload"]["files"] = [{"path": "data.bin", "size_bytes": 200_000}]
            spec["network"]["forward"]["loss_percent"] = 10
            spec["network"]["reverse"]["loss_percent"] = 10
            result, output = self.run_experiment(Path(directory), spec)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            row, = json.loads((output / "results.json").read_text())
            for direction in ("forward", "reverse"):
                lost, frames = row[f"{direction}_lost_frames"], row[f"{direction}_frames"]
                self.assertLess(0, lost, direction)
                self.assertLess(lost, frames, direction)
                self.assertEqual(lost, row[f"{direction}_netem_drops"], direction)
            timeline = json.loads((output / row["timeline"]).read_text())
            self.assertGreater(sum(timeline["forward_lost_bytes"]), 0)
            # HTTP headers ride in the TCP payload, so goodput covers the file bytes and stays under the wire.
            self.assertLessEqual(row["delivered_bytes"], sum(timeline["goodput_bytes"]))
            self.assertLess(sum(timeline["goodput_bytes"]), row["forward_wire_bytes"])
            self.assertEqual([item["path"] for item in timeline["deliveries"]["files"]], ["data.bin"])
            self.assertGreater(row["completion_mean_s"], 0)
            self.assertEqual(row["other_frames"], 0)
