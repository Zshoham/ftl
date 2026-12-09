"""`ftlbench run` input refusals and the run directory the recorder writes."""
import csv
import json
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import unittest

from ftlbench.experiments.document import resolve_experiment
from ftlbench.experiments.recorder import RunRecorder


def experiment():
    return {
        "schema_version": 3,
        "name": "statistics",
        "seed": 11,
        "repetitions": 4,
        "candidates": [
            {"name": "http", "protocol": "http", "settings": {}},
            {"name": "bsr", "protocol": "bsr", "settings": {"payload_bytes": 1000}},
        ],
        "workload": {"files": [{"path": "payload", "size_bytes": 8000}]},
        "analysis": {"confidence": .95, "resamples": 200, "seed": 7},
    }


class RunCliTests(unittest.TestCase):
    def invoke(self, root, document):
        path = root / "experiment.json"
        path.write_text(json.dumps(document))
        return subprocess.run(
            [sys.executable, "-m", "ftlbench", "run", "--experiment", str(path), "--output", str(root / "results")],
            capture_output=True, text=True, timeout=30,
        )

    def test_invalid_documents_are_rejected_before_output(self):
        cases = {
            "unknown setting": lambda doc: doc["candidates"][1]["settings"].update(typo=1),
            "invalid analysis": lambda doc: doc["analysis"].update(confidence=1),
            "previous schema version": lambda doc: doc.update(schema_version=2),
        }
        for name, change in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                document = experiment()
                change(document)
                process = self.invoke(root, document)
                self.assertEqual(process.returncode, 1, process.stdout)
                self.assertIn("ftlbench run:", process.stderr)
                self.assertFalse((root / "results").exists())

    def test_existing_output_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "results").mkdir()
            existing = root / "results/statistics.json"
            existing.write_text("previous study")
            process = self.invoke(root, experiment())
            self.assertNotEqual(process.returncode, 0)
            self.assertEqual(existing.read_text(), "previous study")


class RecorderTests(unittest.TestCase):
    def test_artifacts_agree_and_failed_trials_are_counted_not_averaged(self):
        resolved = resolve_experiment(experiment())
        goodput = {"http": [100.0, 110.0, 90.0, 120.0], "bsr": [200.0, 190.0, None, 210.0]}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "run"
            recorder = RunRecorder(output, resolved, {"created_utc": "2026-01-01T00:00:00Z"})
            for planned in resolved.trials():
                recorder.begin(planned)
                value = goodput[planned.candidate.name][planned.repetition - 1]
                ok = value is not None
                recorder.record(planned, {
                    "status": "ok" if ok else "error", "verified": ok,
                    "elapsed_s": 8000 / value if ok else None, "delivered_bytes": 8000 if ok else None,
                    "goodput_Bps": value, "error": None if ok else "TimeoutError: trial deadline exceeded",
                })
            recorder.finalize()

            rows = json.loads((output / "results.json").read_text())
            appended = [json.loads(line) for line in (output / "results.jsonl").read_text().splitlines()]
            self.assertEqual(rows, appended)
            report = json.loads((output / "statistics.json").read_text())
            for candidate, values in goodput.items():
                observed = [value for value in values if value is not None]
                summary = next(item for item in report["summaries"]
                               if item["candidate"] == candidate and item["metric"] == "goodput_Bps")
                self.assertEqual((summary["trials_total"], summary["n"]), (4, len(observed)))
                self.assertEqual(summary["mean"], statistics.mean(observed))
                self.assertIsNotNone(summary["ci_low"])
            comparison = next(item for item in report["comparisons"] if item["metric"] == "goodput_Bps")
            self.assertEqual(comparison["n"], 3)
            for filename, key in (("summaries.csv", "summaries"), ("comparisons.csv", "comparisons")):
                with (output / filename).open() as stream:
                    self.assertEqual(len(list(csv.DictReader(stream))), len(report[key]))
            with (output / "results.csv").open() as stream:
                self.assertEqual(len(list(csv.DictReader(stream))), 8)
            self.assertEqual(json.loads((output / "experiment.json").read_text()), resolved.document)
            self.assertIn("1 failed trial", (output / "report.html").read_text())

    def test_rows_carry_trial_identity_run_relative_artifacts_and_infrastructure_failures(self):
        resolved = resolve_experiment(experiment())
        first, second = list(resolved.trials())[:2]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "run"
            recorder = RunRecorder(output, resolved, {"created_utc": "2026-01-01T00:00:00Z"})
            trial_dir = recorder.begin(first)
            (trial_dir / "traffic.pcap").write_bytes(b"pcap")
            (output / "outside.json").write_text("{}")
            row = recorder.record(first, {
                "status": "ok", "verified": True, "elapsed_s": 1.0, "delivered_bytes": 8000,
                "goodput_Bps": 8000.0, "error": None, "capture": "traffic.pcap",
                "receiver_capture": "receiver.pcap", "timeline": "../../outside.json",
            })
            self.assertEqual((row["candidate"], row["trial"], row["seed"], row["order"]),
                             (first.candidate.name, first.repetition, first.seed, first.order))
            self.assertEqual(row["capture"], f"trials/{first.directory}/traffic.pcap")
            self.assertIsNone(row["receiver_capture"])  # named but never written
            self.assertIsNone(row["timeline"])  # outside the trial directory

            recorder.begin(second)
            with self.assertRaisesRegex(ValueError, "must be verified"):
                recorder.record(second, {"status": "ok", "verified": False, "elapsed_s": 1.0, "error": None})
            # The rejected result wrote no row, so the Trial can still be recorded.
            failed = recorder.record_failure(second, RuntimeError("namespace setup failed"))
            self.assertEqual((failed["status"], failed["failure_phase"], failed["error"]),
                             ("error", "infrastructure", "RuntimeError: namespace setup failed"))
            self.assertTrue(failed["infrastructure_error"])
            self.assertIsNone(failed["forward_wire_bytes"])
            self.assertEqual(len((output / "results.jsonl").read_text().splitlines()), 2)


if __name__ == "__main__":
    unittest.main()
