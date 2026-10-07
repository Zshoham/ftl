"""One new run directory.

``RunRecorder`` creates the output directory, records the normalized
experiment and manifest before any trial runs, appends each validated result
row to ``results.jsonl`` as soon as it exists, and finally writes the canonical
result files, ``statistics.json`` and ``report.html``.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

from ftlbench.experiments.document import Experiment
from ftlbench.reporting.comparison import render_report
from ftlbench.reporting.statistics import analyze, delivery_summaries
from ftlbench.reporting.timeline import load_documents
from ftlbench.results import (
    RESULT_SCHEMA_VERSION,
    append_result,
    atomic_write,
    result_row,
    write_results,
    write_statistics,
)


class RunRecorder:
    def __init__(self, output: Path, experiment: Experiment, manifest: Mapping[str, Any]) -> None:
        self.output = Path(output)
        self.experiment = experiment
        self.rows: list[dict[str, Any]] = []
        self.output.mkdir(parents=True, exist_ok=False)
        self.manifest = {**manifest, "result_schema_version": RESULT_SCHEMA_VERSION}
        self.write_json("experiment.json", experiment.document)
        self.write_json("manifest.json", self.manifest)
        (self.output / "results.jsonl").touch()

    def write_json(self, relative: str, value: Any) -> None:
        atomic_write(self.output / relative, json.dumps(value, indent=2, sort_keys=True) + "\n")

    def record(self, values: Mapping[str, Any], *, candidate: str, trial: int) -> dict[str, Any]:
        """Validate one row against the common contract and append it to ``results.jsonl``."""
        configured = next(item for item in self.experiment.candidates if item.name == candidate)
        row = result_row(values, candidate=candidate, protocol=configured.protocol,
                         settings=configured.settings, scenario=self.experiment.name, trial=trial)
        append_result(self.output, row)
        self.rows.append(row)
        return row

    def finalize(self) -> dict[str, Any]:
        """Write results, statistics and the report."""
        write_results(self.output, self.rows)
        settings = self.experiment.analysis
        options = {"confidence": settings["confidence"], "resamples": settings["resamples"],
                   "seed": settings["seed"]}
        statistics = analyze(self.rows, **options)
        timelines = load_documents(self.output, self.rows)
        statistics["deliveries"] = delivery_summaries(self.rows, timelines, self.experiment.offered_files,
                                                      **options)
        statistics = write_statistics(self.output, statistics)
        atomic_write(self.output / "report.html", render_report(
            self.experiment.document, self.rows, statistics, self.manifest, timelines=timelines,
        ))
        return statistics


__all__ = ["RunRecorder"]
