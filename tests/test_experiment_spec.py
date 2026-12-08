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

    def test_the_trial_plan_runs_every_candidate_once_per_repetition_reproducibly(self):
        spec = {**self.spec(), "repetitions": 3,
                "candidates": [{"name": name, "protocol": name} for name in ("http", "ftp", "rsync")]}
        plan = list(resolve_experiment(spec).trials())
        # The shuffled order and trial seeds are a reproducibility contract: same experiment seed, same plan.
        self.assertEqual(
            [(trial.index, trial.repetition, trial.order, trial.seed, trial.candidate.name) for trial in plan],
            [(1, 1, 0, 44, "ftp"), (2, 1, 1, 44, "http"), (3, 1, 2, 44, "rsync"),
             (4, 2, 0, 45, "rsync"), (5, 2, 1, 45, "ftp"), (6, 2, 2, 45, "http"),
             (7, 3, 0, 46, "ftp"), (8, 3, 1, 46, "rsync"), (9, 3, 2, 46, "http")],
        )
        self.assertEqual([trial.directory for trial in plan[:2]], ["0001-ftp", "0002-http"])

    def test_trial_directories_stay_one_component_while_candidates_keep_their_labels(self):
        labels = ("http", "../../escape", "a/b\\c", "tab\there")
        spec = {**self.spec(), "candidates": [{"name": label, "protocol": "http"} for label in labels]}
        experiment = resolve_experiment(spec)
        directories = {trial.candidate.name: trial.directory for trial in experiment.trials()}
        self.assertEqual({label: directory[5:] for label, directory in directories.items()},
                         {"http": "http", "../../escape": ".._.._escape", "a/b\\c": "a_b_c", "tab\there": "tab_here"})
        for directory in directories.values():
            self.assertEqual(Path("trials", directory).parent, Path("trials"))
        self.assertEqual([candidate["name"] for candidate in experiment.document["candidates"]], list(labels))

    def test_trial_directory_falls_back_to_index_past_the_byte_limit(self):
        boundary = "é" * 125  # plus "0001-" is exactly 255 UTF-8 bytes
        for label, expected in ((boundary, "0001-" + boundary), (boundary + "a", "0001")):
            spec = {**self.spec(), "candidates": [{"name": label, "protocol": "http"}]}
            trial = next(resolve_experiment(spec).trials())
            with self.subTest(label=label), tempfile.TemporaryDirectory() as root:
                self.assertEqual(trial.candidate.name, label)
                self.assertEqual(trial.directory, expected)
                (Path(root) / trial.directory).mkdir()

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

    def test_streaming_schedule_spans_passes_and_survives_saved_document(self):
        spec = self.spec()
        spec["workload"].update(passes=3, arrivals={"interval_s": 2})
        fixed = resolve_experiment(spec)
        self.assertEqual(fixed.arrival_times, (0, 2, 4, 6, 8, 10))
        spec["workload"]["arrivals"]["stddev_s"] = .5
        jittered = resolve_experiment(spec)
        restored = resolve_experiment(jittered.document)
        self.assertEqual(restored.arrival_times, jittered.arrival_times)
        self.assertNotEqual(jittered.arrival_times, fixed.arrival_times)
        spec["seed"] += 1
        self.assertNotEqual(resolve_experiment(spec).arrival_times, jittered.arrival_times)

    def test_size_scaled_arrivals_follow_previous_file_across_pass_boundaries(self):
        spec = self.spec()
        spec["workload"].update(passes=3, arrivals={"interval_s": 2, "size_scaled": True})
        experiment = resolve_experiment(spec)
        # The nonempty file is twice the mean size; the empty file adds no gap.
        self.assertEqual(experiment.arrival_times, (0, 4, 4, 8, 8, 12))
        spec["workload"]["files"] = [{"path": "empty", "size_bytes": 0}]
        with self.assertRaisesRegex(ValueError, "at least one nonempty"):
            resolve_experiment(spec)

    def test_arrival_seed_is_independent_of_content_seed(self):
        spec = self.spec()
        spec["workload"]["arrivals"] = {"interval_s": 2, "stddev_s": 1, "seed": 4}
        first = resolve_experiment(spec)
        spec["seed"] += 1
        self.assertEqual(resolve_experiment(spec).arrival_times, first.arrival_times)
        spec["workload"]["arrivals"]["seed"] = 5
        self.assertNotEqual(resolve_experiment(spec).arrival_times, first.arrival_times)
        self.assertEqual(resolve_experiment(first.document).arrival_times, first.arrival_times)

    def test_invalid_arrivals_and_unreachable_final_arrival_are_rejected(self):
        for arrivals in ({}, {"interval_s": 0}, {"interval_s": True},
                         {"interval_s": float("inf")}, {"interval_s": 1, "stddev_s": -1},
                         {"interval_s": 1, "stddev_s": float("nan")},
                         {"interval_s": 1, "distribution": "normal"},
                         {"interval_s": 1, "size_scaled": 1},
                         {"interval_s": 1, "size_scaled": "true"},
                         {"interval_s": 1, "seed": -1}, {"interval_s": 1, "seed": True},
                         {"interval_s": 60}):
            spec = self.spec()
            spec["workload"]["arrivals"] = arrivals
            with self.subTest(arrivals=arrivals), self.assertRaises(ValueError):
                resolve_experiment(spec)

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

    def test_impossible_candidate_settings_are_refused_when_the_experiment_loads(self):
        for protocol, settings in (
            ("sprint", {"payload_bytes": 2000, "window_bytes": 1000}),
            ("raptorq", {"max_block_symbols": 1024, "window_bytes": 1024}),
            ("stop-and-wait", {"window_packets": 65537}),  # rejected although stop-and-wait runs a window of 1
        ):
            spec = {**self.spec(), "candidates": [{"name": "c", "protocol": protocol, "settings": settings}]}
            with self.subTest(protocol=protocol), self.assertRaisesRegex(ValueError, "candidate c settings"):
                resolve_experiment(spec)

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
        spec = self.spec()
        spec["candidates"] = [{"name": "bsr", "protocol": "bsr", "settings": {"send_rate_Bps": 2_000_000}}]
        resolved = resolve_experiment(spec)
        document = resolved.document
        # Defaults are filled in and numbers keep their JSON form; candidates record only what was supplied.
        self.assertEqual(document["network"]["forward"],
                         {"rate_Bps": 1_000_000, "latency_ms": 20, "loss_percent": 0, "queue_packets": 1000})
        self.assertIs(type(document["network"]["forward"]["rate_Bps"]), int)
        self.assertEqual(document["analysis"], {"confidence": 0.95, "resamples": 2000, "seed": 0})
        self.assertEqual(document["candidates"][0]["settings"], {"send_rate_Bps": 2_000_000})
        self.assertIs(type(document["candidates"][0]["settings"]["send_rate_Bps"]), int)
        self.assertEqual(resolve_experiment(copy.deepcopy(document)).document, document)
        for key, value in (("receiver", {"lifecycle": "fresh"}), ("environment", {"kind": "managed"})):
            invalid = self.spec()
            invalid[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "unknown experiment settings"):
                resolve_experiment(invalid)


if __name__ == "__main__":
    unittest.main()
