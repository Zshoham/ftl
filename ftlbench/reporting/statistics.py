"""Repeated-trial summaries and matched-trial protocol comparisons.

This module is the single analysis engine: every report renders its numbers
from :func:`analyze` rather than recomputing them.
"""
from __future__ import annotations

import hashlib
import math
import random
from collections.abc import Iterable, Mapping
from numbers import Real
from statistics import mean, median, stdev
from typing import Any

from ftlbench.metrics import METRICS as METRIC_DEFINITIONS, TELEMETRY_PREFIX, metric as metric_definition

# Shared metrics summarized for every candidate; protocol telemetry fields
# (``proto.*``) present in the rows are summarized after them.
METRICS = tuple(item.key for item in METRIC_DEFINITIONS if item.summarize)
DERIVED_METRICS = {item.key: item.derive for item in METRIC_DEFINITIONS if item.derive is not None}


def _unit(metric: str) -> str | None:
    """The catalog unit of ``metric``; ``None`` for protocol telemetry, which declares none."""
    definition = metric_definition(metric)
    return definition.unit if definition is not None else None


def metrics_for(rows: Iterable[Mapping[str, Any]]) -> tuple[str, ...]:
    """The shared metrics plus every protocol telemetry field any row records."""
    telemetry = sorted({key for row in rows for key in row if key.startswith(TELEMETRY_PREFIX)})
    return METRICS + tuple(telemetry)


_NOTES = [
    "Intervals are exploratory, unadjusted percentile bootstrap intervals; multiple comparisons increase the chance of misleading intervals.",
    "A singleton provides a descriptive mean only; its sample standard deviation and confidence interval are undefined, so no inference should be made from it.",
    "Identical or deterministic repeated trial observations produce degenerate bootstrap intervals; this is not proof of certainty or a guarantee beyond the observed runs.",
    "Completion latency is conditional on completed files, and completion_p95_s summarizes the distribution of per-run p95 values rather than pooled file latencies.",
    "Matching trial labels pair observations across candidates; pairs whose recorded trial seeds differ are excluded. A shared label does not guarantee identical measured conditions.",
    "Outlier trials lie outside Tukey fences (1.5 interquartile ranges beyond the quartiles, widened to at least 10% of the median so near-identical trials are not flagged) and are flagged only for n >= 4; they remain in every mean and interval.",
]


def succeeded(row: Mapping[str, Any]) -> bool:
    """Whether a trial counts as an observation: status ``ok`` and ``verified is True``.

    Any other ``verified`` value, including a truthy string, is not a verification.
    """
    return row.get("status") == "ok" and row.get("verified") is True


def _validate_options(confidence: float, resamples: int, seed: int) -> None:
    if isinstance(confidence, bool) or not isinstance(confidence, Real):
        raise ValueError("confidence must be a finite number strictly between 0 and 1")
    if not math.isfinite(confidence) or not 0 < confidence < 1:
        raise ValueError("confidence must be a finite number strictly between 0 and 1")
    if isinstance(resamples, bool) or not isinstance(resamples, int) or resamples < 100:
        raise ValueError("resamples must be an integer >= 100")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("seed must be an integer")


def _group_key(row: Mapping[str, Any], index: int) -> tuple[str, str, int]:
    scenario = row.get("scenario")
    candidate = row.get("candidate")
    trial = row.get("trial")
    if not isinstance(scenario, str) or not scenario:
        raise ValueError(f"row {index} scenario must be a non-empty string")
    if not isinstance(candidate, str) or not candidate:
        raise ValueError(f"row {index} candidate must be a non-empty string")
    if isinstance(trial, bool) or not isinstance(trial, int):
        raise ValueError(f"row {index} trial must be an integer")
    return scenario, candidate, trial


def _measurement(row: Mapping[str, Any], metric: str) -> float | int | None:
    if not succeeded(row):
        return None
    derived = DERIVED_METRICS.get(metric)
    if derived is not None:
        return derived(row)
    value = row.get(metric)
    if isinstance(value, bool) or not isinstance(value, Real):
        return None
    try:
        if not isinstance(value, (int, float)):
            value = float(value)
        return value if math.isfinite(value) else None
    except OverflowError:
        return None


def _seed(row: Mapping[str, Any]) -> int | None:
    seed = row.get("seed")
    return None if isinstance(seed, bool) or not isinstance(seed, int) else seed


def _stable_rng(seed: int, *group: str) -> random.Random:
    digest = hashlib.sha256()
    digest.update(str(seed).encode("ascii"))
    for part in group:
        encoded = part.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return random.Random(int.from_bytes(digest.digest(), "big"))


def _quantile(values: list[float], probability: float) -> float:
    """Return the linearly interpolated quantile of a non-empty sorted sample."""
    position = (len(values) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return values[lower]
    fraction = position - lower
    return values[lower] + (values[upper] - values[lower]) * fraction


def _interval(
    observations: list[float | int],
    confidence: float,
    resamples: int,
    rng: random.Random,
) -> tuple[float | None, float | None]:
    if len(observations) < 2:
        return None, None
    if all(value == observations[0] for value in observations[1:]):
        return observations[0], observations[0]
    count = len(observations)
    bootstrap_means = [
        math.fsum(observations[rng.randrange(count)] for _ in range(count)) / count
        for _ in range(resamples)
    ]
    bootstrap_means.sort()
    tail = (1 - confidence) / 2
    return _quantile(bootstrap_means, tail), _quantile(bootstrap_means, 1 - tail)


def _aggregates(
    observations: list[float | int],
    confidence: float,
    resamples: int,
    rng: random.Random,
) -> dict[str, float | int | None]:
    if not observations:
        return {
            "mean": None,
            "sd": None,
            "median": None,
            "q1": None,
            "q3": None,
            "min": None,
            "max": None,
            "ci_low": None,
            "ci_high": None,
        }
    ci_low, ci_high = _interval(observations, confidence, resamples, rng)
    ordered = sorted(observations)
    return {
        "mean": mean(observations),
        "sd": stdev(observations) if len(observations) > 1 else None,
        "median": median(observations),
        "q1": _quantile(ordered, 0.25),
        "q3": _quantile(ordered, 0.75),
        "min": ordered[0],
        "max": ordered[-1],
        "ci_low": ci_low,
        "ci_high": ci_high,
    }


OUTLIER_IQR_FACTOR = 1.5
OUTLIER_MIN_RELATIVE = 0.10


def _outliers(labelled: list[tuple[int, float | int]]) -> list[int]:
    """Trial labels outside the Tukey fences; empty below four observations.

    The fence distance is at least 10% of the median's magnitude, so a sample
    with an almost zero interquartile range does not flag trials that differ by
    a fraction of a percent.
    """
    if len(labelled) < 4:
        return []
    ordered = sorted(value for _, value in labelled)
    q1, q3 = _quantile(ordered, 0.25), _quantile(ordered, 0.75)
    spread = max(OUTLIER_IQR_FACTOR * (q3 - q1), OUTLIER_MIN_RELATIVE * abs(median(ordered)))
    return sorted(trial for trial, value in labelled if value < q1 - spread or value > q3 + spread)


def analyze(
    rows: Iterable[Mapping[str, Any]],
    *,
    confidence: float = 0.95,
    resamples: int = 2000,
    seed: int = 0,
) -> dict[str, Any]:
    """Summarize every candidate's trials and compare candidates over matching trial labels."""
    _validate_options(confidence, resamples, seed)
    trials: dict[tuple[str, str, int], Mapping[str, Any]] = {}
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            raise ValueError(f"row {index} must be a mapping")
        key = _group_key(row, index)
        if key in trials:
            scenario, candidate, trial = key
            raise ValueError(
                f"duplicate trial for scenario={scenario!r}, candidate={candidate!r}, trial={trial}"
            )
        trials[key] = row

    metrics = metrics_for(trials.values())
    candidate_groups: dict[tuple[str, str], list[tuple[int, Mapping[str, Any]]]] = {}
    scenarios: dict[str, set[str]] = {}
    for (scenario, candidate, trial), row in trials.items():
        candidate_groups.setdefault((scenario, candidate), []).append((trial, row))
        scenarios.setdefault(scenario, set()).add(candidate)

    summaries = []
    candidate_records = []
    for (scenario, candidate), group_rows in sorted(candidate_groups.items()):
        group_rows.sort(key=lambda item: item[0])
        failed = [trial for trial, row in group_rows if not succeeded(row)]
        trials_ok = len(group_rows) - len(failed)
        candidate_records.append({
            "scenario": scenario,
            "candidate": candidate,
            "trials_total": len(group_rows),
            "trials_ok": trials_ok,
            "failed_trials": failed,
        })
        for metric in metrics:
            labelled = [
                (trial, value)
                for trial, row in group_rows
                if (value := _measurement(row, metric)) is not None
            ]
            observations = [value for _, value in labelled]
            summary = {
                "scenario": scenario,
                "candidate": candidate,
                "metric": metric,
                "unit": _unit(metric),
                "trials_total": len(group_rows),
                "trials_ok": trials_ok,
                "n": len(observations),
                "missing": len(group_rows) - len(observations),
            }
            summary.update(
                _aggregates(
                    observations,
                    confidence,
                    resamples,
                    _stable_rng(seed, "summary", scenario, candidate, metric),
                )
            )
            summary["outlier_trials"] = _outliers(labelled)
            summary["observations"] = [{"trial": trial, "value": value} for trial, value in labelled]
            summaries.append(summary)

    comparisons = []
    for scenario, candidate_set in sorted(scenarios.items()):
        candidates = sorted(candidate_set)
        by_candidate = {
            candidate: {trial: row for trial, row in candidate_groups[(scenario, candidate)]}
            for candidate in candidates
        }
        for a_index, candidate_a in enumerate(candidates):
            for candidate_b in candidates[a_index + 1:]:
                rows_a = by_candidate[candidate_a]
                rows_b = by_candidate[candidate_b]
                shared = sorted(rows_a.keys() & rows_b.keys())
                union = sorted(rows_a.keys() | rows_b.keys())
                mismatched = [
                    trial for trial in shared
                    if (seed_a := _seed(rows_a[trial])) is not None
                    and (seed_b := _seed(rows_b[trial])) is not None
                    and seed_a != seed_b
                ]
                matched = [trial for trial in shared if trial not in mismatched]
                for metric in metrics:
                    differences = []
                    unmeasured = []
                    used_seeds = set()
                    for trial in matched:
                        value_a = _measurement(rows_a[trial], metric)
                        value_b = _measurement(rows_b[trial], metric)
                        if value_a is None or value_b is None:
                            unmeasured.append(trial)
                            continue
                        differences.append(value_b - value_a)
                        if (trial_seed := _seed(rows_a[trial])) is not None:
                            used_seeds.add(trial_seed)
                    aggregates = _aggregates(
                        differences,
                        confidence,
                        resamples,
                        _stable_rng(seed, "comparison", scenario, candidate_a, candidate_b, metric),
                    )
                    comparisons.append({
                        "scenario": scenario,
                        "candidate_a": candidate_a,
                        "candidate_b": candidate_b,
                        "metric": metric,
                        "unit": _unit(metric),
                        "total_pairs": len(union),
                        "n": len(differences),
                        "missing_pairs": len(union) - len(differences),
                        "excluded_trials": sorted(unmeasured + mismatched),
                        "excluded_unmeasured": len(unmeasured),
                        "excluded_seed_mismatch": len(mismatched),
                        "only_a": len(rows_a.keys() - rows_b.keys()),
                        "only_b": len(rows_b.keys() - rows_a.keys()),
                        "seeds": sorted(used_seeds),
                        "mean_delta": aggregates["mean"],
                        "sd_delta": aggregates["sd"],
                        "ci_low": aggregates["ci_low"],
                        "ci_high": aggregates["ci_high"],
                    })

    return {
        "candidates": candidate_records,
        "summaries": summaries,
        "comparisons": comparisons,
        "method": "trial-level percentile bootstrap of means and matched-pair mean differences",
        "confidence": confidence,
        "resamples": resamples,
        "seed": seed,
        "notes": list(_NOTES),
    }


_DELIVERY_MEASURES = {
    # measure -> per-file seconds from a timeline ``deliveries`` record, or None when unknown
    "from_start": lambda record, item: item["delivered_s"] - record["offered_s"],
    "from_arrival": lambda record, item: item["delivered_s"] - item.get("offered_s", record["offered_s"]),
    "from_first_packet": lambda record, item: item["delivered_s"],
    "transfer": lambda record, item: (
        None if item.get("first_sent_s") is None else item["delivered_s"] - item["first_sent_s"]),
}


def delivery_summaries(
    rows: Iterable[Mapping[str, Any]],
    timelines: Mapping[str, Any],
    offered_files: Iterable[Mapping[str, Any]],
    *,
    confidence: float = 0.95,
    resamples: int = 2000,
    seed: int = 0,
) -> list[dict[str, Any]]:
    """Time to delivery per declared workload file, from each successful trial's timeline ``deliveries``.

    Each trial contributes, per measure, the mean over the file's copies (one
    per pass); the summary is taken across trials like every other metric.
    ``from_start`` runs from the adapter start, ``from_arrival`` from the file's
    scheduled availability, ``from_first_packet`` from the trial's first flow frame,
    and ``transfer`` from the file's own first packet.
    """
    _validate_options(confidence, resamples, seed)
    declared: dict[str, str] = {}
    sizes: dict[str, int] = {}
    copies: dict[str, int] = {}
    for entry in offered_files:
        declared[entry["path"]] = entry["workload_path"]
        sizes.setdefault(entry["workload_path"], entry["size_bytes"])
        copies[entry["workload_path"]] = copies.get(entry["workload_path"], 0) + 1
    groups: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for index, row in enumerate(rows):
        record = timelines.get(row.get("timeline")) if isinstance(row.get("timeline"), str) else None
        record = record.get("deliveries") if isinstance(record, Mapping) else None
        if succeeded(row) and isinstance(record, Mapping):
            scenario, candidate, _trial = _group_key(row, index)
            groups.setdefault((scenario, candidate), []).append(record)
    summaries = []
    for (scenario, candidate), records in sorted(groups.items()):
        for workload_path in sizes:
            summary: dict[str, Any] = {
                "scenario": scenario, "candidate": candidate, "workload_path": workload_path,
                "size_bytes": sizes[workload_path], "passes": copies[workload_path], "trials": len(records),
            }
            for measure, seconds in _DELIVERY_MEASURES.items():
                observations = []
                for record in records:
                    values = [value for item in record["files"]
                              if declared.get(item["path"]) == workload_path
                              and (value := seconds(record, item)) is not None]
                    if values:
                        observations.append(mean(values))
                summary[measure] = {"n": len(observations), **_aggregates(
                    observations, confidence, resamples,
                    _stable_rng(seed, "delivery", scenario, candidate, workload_path, measure),
                )}
            summaries.append(summary)
    return summaries


__all__ = ["DERIVED_METRICS", "METRICS", "analyze", "delivery_summaries", "metrics_for", "succeeded"]
