"""Inputs must recreate identical bytes and reject ambiguous experiment settings."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from ftlbench.experiments.document import load_experiment, resolve_experiment
from ftlbench.experiments.spec import generate_workload


class ExperimentSpecTests(unittest.TestCase):
    def spec(self):
        return {
            "schema_version": 3,
            "name": "test",
            "seed": 42,
            "candidates": [{"name": "http", "protocol": "http", "settings": {}}],
            "workload": {"files": [
                {"path": "nested/data", "size_bytes": 65537},
                {"path": "empty", "size_bytes": 0},
            ]},
        }

    def test_saved_inputs_recreate_bytes_and_metadata_independent_of_file_order(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = generate_workload(resolve_experiment(self.spec()), root / "first")
            saved = root / "experiment.json"
            document = resolve_experiment(self.spec()).document
            document["workload"]["files"].reverse()
            saved.write_text(json.dumps(document))
            second = generate_workload(load_experiment(saved), root / "second")
            actual = {entry.relative: entry for entry in second}
            for entry in first:
                recreated = actual[entry.relative]
                self.assertEqual(entry.path.read_bytes(), recreated.path.read_bytes())
                self.assertEqual(entry.sha256, hashlib.sha256(recreated.path.read_bytes()).hexdigest())
                self.assertEqual(entry.path.stat().st_mtime_ns, recreated.path.stat().st_mtime_ns)
                self.assertEqual(entry.path.stat().st_mode & 0o777, recreated.path.stat().st_mode & 0o777)
            self.assertEqual((root / "second/empty").read_bytes(), b"")
            different = copy.deepcopy(self.spec())
            different["seed"] += 1
            third = generate_workload(resolve_experiment(different), root / "third")
            self.assertNotEqual(first[0].sha256, third[0].sha256)

    def test_passes_repeat_the_file_set_under_distinct_paths_with_distinct_content(self):
        spec = self.spec()
        spec["workload"]["passes"] = 10
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            saved = root / "experiment.json"
            saved.write_text(json.dumps(resolve_experiment(spec).document))
            experiment = load_experiment(saved)
            files = generate_workload(experiment, root / "workload")
            relative = [entry.relative for entry in files]
            self.assertEqual(len(relative), 20)
            self.assertEqual(relative[:2], ["pass-01/nested/data", "pass-01/empty"])
            self.assertEqual(relative[-1], "pass-10/empty")
            data = [entry.sha256 for entry in files if entry.relative.endswith("nested/data")]
            self.assertEqual(len(set(data)), 10)
            single = generate_workload(resolve_experiment(self.spec()), root / "single")
            self.assertEqual([entry.relative for entry in single], ["nested/data", "empty"])
        for passes in (0, 1.5, True):
            invalid = self.spec()
            invalid["workload"]["passes"] = passes
            with self.subTest(passes=passes), self.assertRaises(ValueError):
                resolve_experiment(invalid)

    def test_ambiguous_paths_cannot_escape_or_overwrite_generated_files(self):
        for paths in (("../outside",), ("/absolute",), ("a/./b",), ("a//b",),
                      ("a", "a"), ("a", "a/b")):
            with self.subTest(paths=paths):
                spec = self.spec()
                spec["workload"]["files"] = [{"path": path, "size_bytes": 1} for path in paths]
                with self.assertRaises(ValueError):
                    resolve_experiment(spec)

    def test_network_typos_and_duplicate_json_keys_do_not_silently_change_conditions(self):
        spec = self.spec()
        spec["network"] = {"forward": {"latency": 100}}
        with self.assertRaises(ValueError):
            resolve_experiment(spec)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "experiment.json"
            path.write_text('{"schema_version": 2, "seed": 1, "seed": 2}')
            with self.assertRaises(ValueError):
                load_experiment(path)

    def test_invalid_numeric_conditions_are_rejected_before_generating_files(self):
        for field, value in (("rate_Bps", 0), ("latency_ms", -1),
                             ("loss_percent", 101), ("queue_packets", True)):
            with self.subTest(field=field):
                spec = self.spec()
                spec["network"] = {"reverse": {field: value}}
                with self.assertRaises(ValueError):
                    resolve_experiment(spec)

    def test_existing_workload_directory_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "preserved").write_bytes(b"user data")
            with self.assertRaises(FileExistsError):
                generate_workload(resolve_experiment(self.spec()), root)
            self.assertEqual((root / "preserved").read_bytes(), b"user data")

    def test_saved_document_is_complete_and_reproduces_itself(self):
        resolved = resolve_experiment(self.spec())
        document = resolved.document
        self.assertEqual(document["network"]["forward"]["rate_Bps"], 1_000_000)
        self.assertEqual(resolve_experiment(copy.deepcopy(document)).document, document)
        for key, value in (("receiver", {"lifecycle": "fresh"}), ("environment", {"kind": "managed"})):
            invalid = self.spec()
            invalid[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "unknown experiment settings"):
                resolve_experiment(invalid)


if __name__ == "__main__":
    unittest.main()
