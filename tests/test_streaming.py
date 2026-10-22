"""Streaming availability is independent of transfer completion and delivery timing."""
from pathlib import Path
import unittest
from unittest.mock import patch

from ftlbench.api import FileEntry, FileQueue
from ftlbench.reporting.timeline import completion_metrics, deliveries


class StreamingTests(unittest.TestCase):
    def test_idle_is_not_end_of_input_and_slow_consumers_get_ready_backlog(self):
        entries = [FileEntry(name, Path(name), 0, "") for name in ("first", "second", "third")]
        queue = FileQueue(entries, (0, 2, 4), 10, started=100)
        with patch("ftlbench.experiments.types.time.monotonic", return_value=100):
            self.assertEqual(queue.poll(), (entries[0],))
            self.assertEqual(queue.poll(), ())
            self.assertFalse(queue.closed)
        # A slow upload does not postpone arrivals or require another completion signal.
        with patch("ftlbench.experiments.types.time.monotonic", return_value=105):
            self.assertEqual(queue.poll(), tuple(entries[1:]))
            self.assertTrue(queue.closed)
            self.assertEqual(queue.poll(), ())

    def test_total_deadline_applies_while_waiting_for_a_future_file(self):
        entry = FileEntry("future", Path("future"), 0, "")
        queue = FileQueue([entry], [5], 1, started=100)
        with patch("ftlbench.experiments.types.time.monotonic", return_value=101):
            with self.assertRaises(TimeoutError):
                queue.poll()
        self.assertFalse(queue.closed)

    def test_delivery_latency_excludes_production_gaps_but_includes_queueing(self):
        files = [("first", 10, 1, .2), ("late", 10, 12, 11)]
        record = deliveries(0, files, offered_by_file={"first": 0, "late": 10})
        metrics = completion_metrics(record)
        self.assertEqual(metrics["completion_mean_s"], 1.5)
        self.assertEqual(metrics["completion_p50_s"], 1.5)
        batch = completion_metrics(deliveries(0, files))
        self.assertEqual(batch["completion_mean_s"], 6.5)

    def test_invalid_queue_schedule_is_rejected(self):
        entries = [FileEntry("file", Path("file"), 0, "")] * 2
        for times in ((0,), (0, -1), (2, 1), (0, float("nan")), (0, True)):
            with self.subTest(times=times), self.assertRaises(ValueError):
                FileQueue(entries, times, 10)


if __name__ == "__main__":
    unittest.main()
