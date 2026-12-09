"""One new run directory.

``RunRecorder`` creates the output directory, records the normalized
experiment and manifest before any trial runs, gives each planned Trial its
directory, turns each Trial's result (or the infrastructure error that stopped
it) into one validated Result row appended to ``results.jsonl`` as soon as it
exists, and finally writes the canonical result files, ``statistics.json`` and
``report.html``.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Mapping

from ftlbench.experiments.document import Experiment, PlannedTrial
from ftlbench.experiments.trial import LINK_FIELDS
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

# Trial artifacts a row names, relative to the run root.
_ARTIFACTS = ("capture", "receiver_capture", "timeline")


class RunRecorder:
    def __init__(self, output: Path, experiment: Experiment, manifest: Mapping[str, Any]) -> None:
        self.output = Path(output)
        self.experiment = experiment
        self.rows: list[dict[str, Any]] = []
        self._started: dict[int, str] = {}
        self.output.mkdir(parents=True, exist_ok=False)
        self.manifest = {**manifest, "result_schema_version": RESULT_SCHEMA_VERSION}
        self.write_json("experiment.json", experiment.document)
        self.write_json("manifest.json", self.manifest)
        (self.output / "results.jsonl").touch()

    def write_json(self, relative: str, value: Any) -> None:
        atomic_write(self.output / relative, json.dumps(value, indent=2, sort_keys=True) + "\n")

    def begin(self, planned: PlannedTrial) -> Path:
        """Create the planned Trial's empty directory and note when it started; returns the directory."""
        directory = self._directory(planned)
        directory.mkdir(parents=True)
        self._started[planned.index] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return directory

    def record(self, planned: PlannedTrial, result: Mapping[str, Any]) -> dict[str, Any]:
        """Append the Result row of a begun Trial that ran, from the Trial lifecycle's result.

        Artifacts the result names inside the trial directory become paths
        relative to the run root; one that does not exist there is ``None``.
        """
        directory = self._directory(planned)
        inside = directory.resolve()
        artifacts = {}
        for key in _ARTIFACTS:
            name = result.get(key)
            path = (directory / name).resolve() if isinstance(name, str) and name else None
            artifacts[key] = (path.relative_to(self.output.resolve()).as_posix()
                              if path and path.is_relative_to(inside) and path.is_file() else None)
        return self._append(planned, {**result, **artifacts})

    def record_failure(self, planned: PlannedTrial, error: Exception) -> dict[str, Any]:
        """Append the Result row of a begun Trial the harness itself failed to run."""
        return self._append(planned, {
            "status": "error", "verified": False, "infrastructure_error": True,
            "failure_phase": "infrastructure", "error": f"{type(error).__name__}: {error}"[:4096],
            "delivered_bytes": None, "goodput_Bps": None, **dict.fromkeys(LINK_FIELDS),
            **dict.fromkeys(_ARTIFACTS), "implementation": planned.candidate.name,
        })

    def _directory(self, planned: PlannedTrial) -> Path:
        return self.output / "trials" / planned.directory

    def _append(self, planned: PlannedTrial, values: Mapping[str, Any]) -> dict[str, Any]:
        candidate = planned.candidate
        row = result_row({
            **values,
            "seed": planned.seed,
            "order": planned.order,
            "trial_dir": self._directory(planned).relative_to(self.output).as_posix(),
            "started_utc": self._started[planned.index],
        }, candidate=candidate.name, protocol=candidate.protocol, settings=candidate.settings,
            scenario=self.experiment.name, trial=planned.repetition)
        append_result(self.output, row)
        del self._started[planned.index]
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
