from fractions import Fraction
import json
import unittest

from ftlbench.experiments.trial import LINK_FIELDS
from ftlbench.metrics import METRICS as METRIC_CATALOG, SOURCES, fields
from ftlbench.reporting.statistics import analyze, delivery_summaries


class StatisticsTests(unittest.TestCase):
    def row(self, scenario="s", protocol="a", seed=1, status="ok", **metrics):
        row = {
            "scenario": scenario,
            "candidate": protocol,
            "trial": seed,
            "status": status,
            "verified": status == "ok",
        }
        row.update(metrics)
        return row

    def summary(self, result, scenario="s", protocol="a", metric="goodput_Bps"):
        return next(
            item for item in result["summaries"]
            if (item["scenario"], item["candidate"], item["metric"])
            == (scenario, protocol, metric)
        )

    def comparison(self, result, scenario="s", a="a", b="b", metric="goodput_Bps"):
        return next(
            item for item in result["comparisons"]
            if (item["scenario"], item["candidate_a"], item["candidate_b"], item["metric"])
            == (scenario, a, b, metric)
        )

    def test_real_number_measurements_produce_serializable_reports(self):
        report = analyze([self.row(goodput_Bps=Fraction(3, 2))], resamples=100)
        decoded = json.loads(json.dumps(report))
        self.assertEqual(self.summary(decoded)["mean"], 1.5)

    def test_every_catalog_metric_states_its_unit_meaning_and_source(self):
        for item in METRIC_CATALOG:
            with self.subTest(metric=item.key):
                self.assertTrue(item.label and item.meaning)
                self.assertIn(item.unit, ("B/s", "s", "B", "ratio", "frames"))
                self.assertIn(item.source, SOURCES)
                self.assertEqual(item.derive is not None, item.source == "derived")

    def test_netem_counters_are_link_fields_but_not_capture_measurements(self):
        netem = ("forward_netem_drops", "reverse_netem_drops")
        self.assertEqual(fields("netem"), netem)
        self.assertFalse(set(netem) & set(fields("capture")))  # tc's counters check the captures independently
        self.assertEqual(set(LINK_FIELDS), {*fields("capture"), *netem})
        with self.assertRaises(ValueError):
            fields("pcap")

    def test_summaries_and_comparisons_carry_the_catalog_unit(self):
        rows = [self.row(protocol=protocol, seed=seed, goodput_Bps=10 * seed, elapsed_s=seed, **{"proto.files": 2})
                for protocol in ("a", "b") for seed in (1, 2)]
        result = analyze(rows, resamples=100)
        self.assertEqual(self.summary(result)["unit"], "B/s")
        self.assertEqual(self.summary(result, metric="elapsed_s")["unit"], "s")
        self.assertIsNone(self.summary(result, metric="proto.files")["unit"])  # telemetry declares no unit
        self.assertEqual(self.comparison(result, metric="elapsed_s")["unit"], "s")

    def test_known_descriptive_statistics_use_sample_standard_deviation(self):
        rows = [self.row(seed=seed, goodput_Bps=value) for seed, value in enumerate((1, 2, 3), 1)]
        summary = self.summary(analyze(rows, resamples=200, seed=17))

        self.assertEqual(summary["trials_total"], 3)
        self.assertEqual(summary["trials_ok"], 3)
        self.assertEqual(summary["n"], 3)
        self.assertEqual(summary["missing"], 0)
        self.assertEqual(summary["mean"], 2)
        self.assertEqual(summary["sd"], 1)
        self.assertEqual(summary["median"], 2)
        self.assertEqual(summary["min"], 1)
        self.assertEqual(summary["max"], 3)
        self.assertLessEqual(1, summary["ci_low"])
        self.assertLessEqual(summary["ci_low"], summary["ci_high"])
        self.assertLessEqual(summary["ci_high"], 3)

    def test_singleton_empty_and_missing_measurements(self):
        result = analyze([
            self.row(seed=1, goodput_Bps=8),
            self.row(seed=2, status="event_limit", goodput_Bps=100),
            self.row(seed=3, goodput_Bps=None),
            self.row(seed=4, goodput_Bps=float("nan")),
            self.row(seed=5, goodput_Bps=True),
        ], resamples=100)
        singleton = self.summary(result)
        empty = self.summary(result, metric="completion_p95_s")

        self.assertEqual(singleton["trials_total"], 5)
        self.assertEqual(singleton["trials_ok"], 4)
        self.assertEqual(singleton["n"], 1)
        self.assertEqual(singleton["missing"], 4)
        self.assertEqual(singleton["mean"], 8)
        self.assertIsNone(singleton["sd"])
        self.assertIsNone(singleton["ci_low"])
        self.assertIsNone(singleton["ci_high"])
        for field in ("mean", "sd", "median", "min", "max", "ci_low", "ci_high"):
            self.assertIsNone(empty[field])
        self.assertEqual(empty["missing"], 5)
        self.assertEqual(analyze([], resamples=100)["summaries"], [])
        self.assertEqual(analyze([], resamples=100)["comparisons"], [])

    def test_constant_matched_improvement_has_exact_delta_interval(self):
        rows = []
        for trial_seed, baseline in ((1, 3), (2, 20), (3, -4), (4, 11)):
            rows.append(self.row(protocol="a", seed=trial_seed, goodput_Bps=baseline))
            rows.append(self.row(protocol="b", seed=trial_seed, goodput_Bps=baseline + 7))
        comparison = self.comparison(analyze(rows, resamples=300, seed=9))

        self.assertEqual(comparison["total_pairs"], 4)
        self.assertEqual(comparison["n"], 4)
        self.assertEqual(comparison["missing_pairs"], 0)
        self.assertEqual(comparison["mean_delta"], 7)
        self.assertEqual(comparison["sd_delta"], 0)
        self.assertEqual(comparison["ci_low"], 7)
        self.assertEqual(comparison["ci_high"], 7)

    def test_comparisons_exclude_absent_incomplete_and_missing_seed_pairs(self):
        result = analyze([
            self.row(protocol="a", seed=1, goodput_Bps=10),
            self.row(protocol="b", seed=1, goodput_Bps=13),
            self.row(protocol="a", seed=2, goodput_Bps=20),
            self.row(protocol="b", seed=2, status="event_limit", goodput_Bps=24),
            self.row(protocol="a", seed=3, goodput_Bps=None),
            self.row(protocol="b", seed=3, goodput_Bps=30),
            self.row(protocol="b", seed=4, goodput_Bps=40),
        ], resamples=100)
        comparison = self.comparison(result)

        self.assertEqual(comparison["total_pairs"], 4)
        self.assertEqual(comparison["n"], 1)
        self.assertEqual(comparison["missing_pairs"], 3)
        self.assertEqual(comparison["mean_delta"], 3)
        self.assertIsNone(comparison["sd_delta"])
        self.assertIsNone(comparison["ci_low"])
        self.assertIsNone(comparison["ci_high"])

    def test_scenarios_are_summarized_and_compared_independently(self):
        rows = [
            self.row(scenario="one", protocol="a", seed=1, goodput_Bps=1),
            self.row(scenario="one", protocol="b", seed=1, goodput_Bps=3),
            self.row(scenario="two", protocol="a", seed=1, goodput_Bps=100),
            self.row(scenario="two", protocol="b", seed=1, goodput_Bps=90),
        ]
        result = analyze(rows, resamples=100)

        self.assertEqual(self.summary(result, scenario="one")["mean"], 1)
        self.assertEqual(self.summary(result, scenario="two")["mean"], 100)
        self.assertEqual(self.comparison(result, scenario="one")["mean_delta"], 2)
        self.assertEqual(self.comparison(result, scenario="two")["mean_delta"], -10)

    def test_output_is_invariant_to_input_row_order(self):
        rows = [
            self.row(scenario=scenario, protocol=protocol, seed=trial_seed, goodput_Bps=value)
            for scenario, protocol, trial_seed, value in (
                ("z", "b", 3, 8), ("a", "b", 2, 9), ("z", "a", 1, 1),
                ("a", "a", 2, 4), ("z", "b", 1, 6), ("z", "a", 3, 5),
            )
        ]
        self.assertEqual(
            analyze(rows, confidence=.9, resamples=250, seed=71),
            analyze(list(reversed(rows)), confidence=.9, resamples=250, seed=71),
        )

    def test_duplicate_trials_are_rejected(self):
        duplicate = self.row(goodput_Bps=1)
        with self.assertRaises(ValueError):
            analyze([duplicate, dict(duplicate)], resamples=100)

    def test_invalid_grouping_keys_are_rejected(self):
        invalid_rows = [
            self.row(scenario=""),
            self.row(scenario=None),
            self.row(protocol=""),
            self.row(protocol=3),
            self.row(seed=True),
            self.row(seed=1.5),
            {"candidate": "a", "trial": 1, "status": "ok"},
        ]
        for row in invalid_rows:
            with self.subTest(row=row), self.assertRaises(ValueError):
                analyze([row], resamples=100)
        with self.assertRaises(ValueError):
            analyze([object()], resamples=100)

    def test_zero_measurements_are_retained(self):
        result = analyze([
            self.row(protocol="a", seed=1, forward_lost_frames=0),
            self.row(protocol="a", seed=2, forward_lost_frames=0),
            self.row(protocol="b", seed=1, forward_lost_frames=1),
            self.row(protocol="b", seed=2, forward_lost_frames=1),
        ], resamples=100)
        summary = self.summary(result, metric="forward_lost_frames")
        comparison = self.comparison(result, metric="forward_lost_frames")

        self.assertEqual(summary["n"], 2)
        self.assertEqual(summary["mean"], 0)
        self.assertEqual(summary["min"], 0)
        self.assertEqual(comparison["mean_delta"], 1)

    def test_analysis_options_are_validated(self):
        for confidence in (0, 1, -0.1, 1.1, float("nan"), float("inf"), True, "0.95"):
            with self.subTest(confidence=confidence), self.assertRaises(ValueError):
                analyze([], confidence=confidence, resamples=100)
        for resamples in (99, 1.5, True, "100"):
            with self.subTest(resamples=resamples), self.assertRaises(ValueError):
                analyze([], resamples=resamples)
        for seed in (1.5, True, "1"):
            with self.subTest(seed=seed), self.assertRaises(ValueError):
                analyze([], resamples=100, seed=seed)

    def test_higher_confidence_widens_interval_on_variable_trials(self):
        rows = [self.row(seed=seed, goodput_Bps=seed * seed) for seed in range(1, 11)]
        narrow = self.summary(analyze(rows, confidence=.5, resamples=500, seed=23))
        wide = self.summary(analyze(rows, confidence=.99, resamples=500, seed=23))
        self.assertLess(wide["ci_low"], narrow["ci_low"])
        self.assertGreater(wide["ci_high"], narrow["ci_high"])

    def test_trials_count_only_when_verified(self):
        result = analyze([
            self.row(seed=1, goodput_Bps=10, verified=True),
            self.row(seed=2, goodput_Bps=900, verified=False),
            self.row(seed=3, goodput_Bps=900, verified=None),
            self.row(seed=4, goodput_Bps=900, verified="true"),
            self.row(seed=5, goodput_Bps=20, verified=True),
        ], resamples=100)
        summary = self.summary(result)
        self.assertEqual(summary["trials_ok"], 2)
        self.assertEqual(summary["mean"], 15)
        self.assertEqual(result["candidates"][0]["failed_trials"], [2, 3, 4])

    def test_pairs_with_different_recorded_seeds_are_excluded(self):
        rows = []
        for trial, seed_b in ((1, 11), (2, 99), (3, None)):
            row_a = self.row(protocol="a", seed=trial, goodput_Bps=10)
            row_a["seed"] = trial + 10
            row_b = self.row(protocol="b", seed=trial, goodput_Bps=10 + trial)
            if seed_b is not None:
                row_b["seed"] = seed_b
            rows += [row_a, row_b]
        comparison = self.comparison(analyze(rows, resamples=100))
        self.assertEqual(comparison["n"], 2)
        self.assertEqual(comparison["mean_delta"], 2)
        self.assertEqual(comparison["excluded_seed_mismatch"], 1)
        self.assertEqual(comparison["excluded_trials"], [2])
        self.assertEqual(comparison["seeds"], [11, 13])

    def test_outliers_use_tukey_fences_and_need_four_trials(self):
        values = (82, 83, 83, 84, 255)
        five = analyze([self.row(seed=trial, goodput_Bps=value)
                        for trial, value in enumerate(values, 1)], resamples=100)
        three = analyze([self.row(seed=trial, goodput_Bps=value)
                         for trial, value in enumerate((82, 83, 255), 1)], resamples=100)
        summary = self.summary(five)
        self.assertEqual(summary["outlier_trials"], [5])
        self.assertEqual((summary["q1"], summary["median"], summary["q3"]), (83, 83, 84))
        self.assertEqual(self.summary(three)["outlier_trials"], [])
        tight = analyze([self.row(seed=trial, goodput_Bps=value) for trial, value in
                         enumerate((446781, 447449, 446814, 447143, 446990), 1)], resamples=100)
        self.assertEqual(self.summary(tight)["outlier_trials"], [])

    def test_derived_wire_metrics_need_every_input(self):
        result = analyze([
            self.row(seed=1, delivered_bytes=100, forward_wire_bytes=150, reverse_wire_bytes=50,
                     elapsed_s=2),
            self.row(seed=2, delivered_bytes=100, forward_wire_bytes=150, reverse_wire_bytes=None,
                     elapsed_s=2),
        ], resamples=100)
        self.assertEqual(self.summary(result, metric="total_wire_bytes")["n"], 1)
        self.assertEqual(self.summary(result, metric="forward_overhead_bytes")["mean"], 50)
        self.assertEqual(self.summary(result, metric="overhead_ratio")["mean"], 1)
        self.assertEqual(self.summary(result, metric="reverse_overhead_share")["mean"], 0.5)
        self.assertEqual(self.summary(result, metric="reverse_rate_Bps")["mean"], 25)

    def test_delivery_times_average_each_trials_pass_copies_then_across_trials(self):
        offered = [{"path": f"pass-{index}/{name}", "size_bytes": size, "workload_path": name}
                   for index in (1, 2) for name, size in (("big", 100), ("small", 1))]

        def timeline(offset, first_sent):
            return {"deliveries": {"offered_s": -1.0, "files": [
                {"path": "pass-1/big", "delivered_s": 2.0 + offset, "first_sent_s": first_sent},
                {"path": "pass-1/small", "delivered_s": 3.0 + offset, "first_sent_s": first_sent},
                {"path": "pass-2/big", "delivered_s": 6.0 + offset, "first_sent_s": first_sent},
                {"path": "pass-2/small", "delivered_s": 7.0 + offset, "first_sent_s": first_sent},
            ]}}

        rows = [self.row(seed=1, timeline="t1"), self.row(seed=2, timeline="t2"),
                self.row(seed=3, timeline="t3", status="error")]
        timelines = {"t1": timeline(0, 1.0), "t2": timeline(2, None), "t3": timeline(100, 1.0)}
        summaries = delivery_summaries(rows, timelines, offered, resamples=100)
        big = next(item for item in summaries if item["workload_path"] == "big")
        self.assertEqual((big["passes"], big["trials"], big["size_bytes"]), (2, 2, 100))
        # Trial 1: copies at 2 and 6 s -> 4 s from the first packet, 5 s from the adapter start.
        # Trial 2 is 2 s later throughout; the failed trial is ignored.
        self.assertEqual(big["from_first_packet"]["mean"], 5.0)
        self.assertEqual(big["from_start"]["mean"], 6.0)
        # Only trial 1 attributed packets to files: (1 + 5) / 2 s.
        self.assertEqual((big["transfer"]["n"], big["transfer"]["mean"]), (1, 3.0))


if __name__ == "__main__":
    unittest.main()
