"""The managed report must render the shared statistics and never trust recorded text."""

import json
import re
import unittest

from ftlbench.reporting.comparison import _tick_text, render_report
from ftlbench.reporting.statistics import analyze


class ComparisonReportTests(unittest.TestCase):
    def row(self, protocol, trial, goodput, **overrides):
        return {"scenario": "s", "candidate": protocol, "trial": trial,
                "seed": trial + 10, "status": "ok", "verified": True,
                "elapsed_s": 1, "goodput_Bps": goodput,
                "delivered_bytes": 900, "forward_wire_bytes": 1000, "reverse_wire_bytes": 100,
                **overrides}

    def render(self, rows, spec=None, **analysis):
        spec = {"name": "s", "candidates": [{"name": "http"}], "repetitions": 2, **(spec or {})}
        return render_report(spec, rows, analyze(rows, resamples=100, **analysis), {})

    def test_report_escapes_recorded_text_and_only_links_local_captures(self):
        attack = '</pre><script>alert("untrusted")</script>'
        rows = [self.row("http", 1, 10, error=attack, capture="javascript:alert(1)"),
                self.row("http", 2, 20, capture="trials/0002-http/traffic.pcap")]
        report = render_report({"name": attack, "candidates": [{"name": "http"}], "repetitions": 2},
                               rows, analyze(rows, resamples=100), {"reproduction_command": attack})
        self.assertNotIn("<script>alert", report)
        self.assertNotIn('href="javascript:', report)
        self.assertIn('href="trials/0002-http/traffic.pcap"', report)
        self.assertIn("&lt;script&gt;", report)

    def test_interval_label_follows_the_analysis_confidence(self):
        rows = [self.row("http", 1, 10), self.row("http", 2, 20)]
        self.assertIn("90% CI", self.render(rows, confidence=0.9))
        self.assertNotIn("95% CI", self.render(rows, confidence=0.9))

    def test_outlier_trial_is_named_in_the_notice(self):
        rows = [self.row("http", trial, goodput)
                for trial, goodput in enumerate((82, 83, 83, 84, 255), 1)]
        report = self.render(rows, spec={"repetitions": 5})
        self.assertIn("Outlier goodput outside the Tukey fences", report)
        self.assertIn("http trial 5", report)

    def test_explorer_data_carries_each_timeline_and_cannot_be_closed_by_recorded_text(self):
        hostile = "</script><script>alert(1)</script>"
        timeline = {"interval_s": 0.5, "forward_bytes": [0, 400, 600], "forward_lost_bytes": [0, 40, 0],
                    "phases": {"first_flow_s": 0.2, "bulk_start_s": 0.5, "bulk_end_s": 1.4,
                               "last_flow_s": 1.5, "setup_s": 0.3, "bulk_s": 0.9, "tail_s": 0.1}}
        rows = [self.row(hostile, 1, 10, timeline="trials/0001/timeline.json"),
                self.row(hostile, 2, 20)]
        report = render_report({"name": "s", "candidates": [{"name": hostile}], "repetitions": 2},
                               rows, analyze(rows, resamples=100), {},
                               timelines={"trials/0001/timeline.json": timeline})
        self.assertNotIn("<script>alert", report)
        block = re.search(r'<script id="timeline-data" type="application/json">(.*?)</script>', report, re.S)
        [trial] = json.loads(block.group(1))["trials"]
        self.assertEqual((trial["candidate"], trial["trial"]), (hostile, 1))
        self.assertEqual(trial["forward"], [0, 400, 600])
        self.assertEqual(trial["forward_lost"], [0, 40, 0])
        self.assertIsNone(trial["reverse"], "an unrecorded direction must not be drawn as zero traffic")

    def test_goodput_series_and_file_deliveries_reach_the_explorer_and_delivery_figure(self):
        hostile = "</script><script>alert(1)</script>.bin"
        timeline = {"interval_s": 0.5, "forward_bytes": [0, 400, 600], "goodput_bytes": [0, 300, 500],
                    "deliveries": {"offered_s": -0.8, "files": [
                        {"path": f"pass-1/{hostile}", "size_bytes": 800, "delivered_s": 1.3,
                         "first_sent_s": None}]}}
        rows = [self.row("http", 1, 10, timeline="trials/0001/timeline.json"), self.row("http", 2, 20)]
        statistics = analyze(rows, resamples=100)
        times = {"n": 2, "mean": 2.1, "ci_low": 1.9, "ci_high": 2.3}
        statistics["deliveries"] = [{
            "scenario": "s", "candidate": "http", "workload_path": hostile, "size_bytes": 800,
            "passes": 2, "trials": 2, "from_start": times, "from_first_packet": times,
            "transfer": {"n": 0, "mean": None},
        }]
        spec = {"name": "s", "candidates": [{"name": "http"}], "repetitions": 2,
                "workload": {"files": [{"path": hostile, "size_bytes": 800}], "passes": 2}}
        report = render_report(spec, rows, statistics, {},
                               timelines={"trials/0001/timeline.json": timeline})
        self.assertNotIn("<script>alert", report)
        block = re.search(r'<script id="timeline-data" type="application/json">(.*?)</script>', report, re.S)
        [trial] = json.loads(block.group(1))["trials"]
        self.assertEqual(trial["goodput"], [0, 300, 500])
        self.assertEqual(trial["goodput_Bps"], 10)
        self.assertEqual(trial["deliveries"], {"offered_s": -0.8, "files": [[1.3, 800, f"pass-1/{hostile}"]]})
        figure = re.search(r'<figure><figcaption><span class="label">Figure 1b\..*?</figure>', report, re.S).group(0)
        self.assertIn("&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;.bin", figure)
        self.assertIn("2.1 s", figure)
        self.assertIn("http carries every file in one stream", figure)
        values = re.search(r'id="delivery-values-caption".*?</table>', report, re.S).group(0)
        self.assertIn("2.10", values)

    def test_tick_labels_keep_the_digits_of_quarter_steps(self):
        self.assertEqual(_tick_text(0.25, 0.25), "0.25")
        self.assertEqual(_tick_text(7.5, 2.5), "7.5")
        self.assertEqual(_tick_text(20, 5), "20")


if __name__ == "__main__":
    unittest.main()
