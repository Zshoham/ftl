"""Canonical result rows and artifacts of a run."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import os
from pathlib import Path
import tempfile
from typing import Any, Iterable, Mapping


# Wire-byte fields count what the sending side transmitted, before emulated loss.
RESULT_SCHEMA_VERSION = 4
COMMON_FIELDS = (
    "result_schema_version",
    "candidate",
    "protocol",
    "settings_sha256",
    "scenario",
    "trial",
    "status",
    "verified",
    "elapsed_s",
    "delivered_bytes",
    "goodput_Bps",
    "forward_wire_bytes",
    "reverse_wire_bytes",
    "error",
)


def settings_digest(settings: Mapping[str, Any]) -> str:
    """SHA-256 of a candidate's settings in canonical JSON; equal digests mean equal settings."""
    canonical = json.dumps(settings, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def result_row(
    values: Mapping[str, Any],
    *,
    candidate: str,
    protocol: str,
    settings: Mapping[str, Any],
    scenario: str,
    trial: int,
) -> dict[str, Any]:
    """Add the common comparison fields while preserving trial-specific metrics."""
    if not isinstance(candidate, str) or not candidate:
        raise ValueError("result candidate must be a nonempty string")
    if not isinstance(protocol, str) or not protocol:
        raise ValueError("result protocol must be a nonempty string")
    if not isinstance(scenario, str) or not scenario:
        raise ValueError("result scenario must be a nonempty string")
    if isinstance(trial, bool) or not isinstance(trial, int) or trial < 0:
        raise ValueError("result trial must be a nonnegative integer")

    row = dict(values)
    row.update(
        result_schema_version=RESULT_SCHEMA_VERSION,
        candidate=candidate,
        protocol=protocol,
        settings_sha256=settings_digest(settings),
        scenario=scenario,
        trial=trial,
    )
    for field in ("verified", "elapsed_s", "delivered_bytes", "goodput_Bps",
                  "forward_wire_bytes", "reverse_wire_bytes", "error"):
        row.setdefault(field, None)
    _validate_row(row)
    return row


def write_results(output: Path, rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Validate and atomically write the three common result representations."""
    output = Path(output)
    materialized = [dict(row) for row in rows]
    for row in materialized:
        _validate_row(row)
    atomic_write(output / "results.json", json.dumps(materialized, indent=2, sort_keys=True) + "\n")
    atomic_write(
        output / "results.jsonl",
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in materialized),
    )
    atomic_write(output / "results.csv", _render_csv(materialized))
    return materialized

def write_statistics(output: Path, report: Mapping[str, Any]) -> dict[str, Any]:
    """Atomically write the shared statistical JSON and tabular projections."""
    materialized = dict(report)
    summaries = materialized.get("summaries")
    comparisons = materialized.get("comparisons")
    if not isinstance(summaries, list) or not all(isinstance(row, Mapping) for row in summaries):
        raise ValueError("statistics summaries must be a list of objects")
    if not isinstance(comparisons, list) or not all(isinstance(row, Mapping) for row in comparisons):
        raise ValueError("statistics comparisons must be a list of objects")
    summary_rows = [dict(row) for row in summaries]
    comparison_rows = [dict(row) for row in comparisons]
    atomic_write(output / "statistics.json", json.dumps(materialized, indent=2, sort_keys=True) + "\n")
    atomic_write(output / "summaries.csv", _render_csv(summary_rows, ()))
    atomic_write(output / "comparisons.csv", _render_csv(comparison_rows, ()))
    return materialized


def append_result(output: Path, row: Mapping[str, Any]) -> None:
    """Append one validated row to the crash-readable common JSONL artifact."""
    _validate_row(row)
    with (Path(output) / "results.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row, sort_keys=True) + "\n")
        stream.flush()


def _validate_row(row: Mapping[str, Any]) -> None:
    missing = [field for field in COMMON_FIELDS if field not in row]
    if missing:
        raise ValueError("result row is missing common field(s): " + ", ".join(missing))
    if row["result_schema_version"] != RESULT_SCHEMA_VERSION:
        raise ValueError(f"unsupported result_schema_version: {row['result_schema_version']!r}")
    for field in ("candidate", "protocol", "settings_sha256", "scenario", "status"):
        if not isinstance(row[field], str) or not row[field]:
            raise ValueError(f"result {field} must be a nonempty string")
    trial = row["trial"]
    if isinstance(trial, bool) or not isinstance(trial, int) or trial < 0:
        raise ValueError("result trial must be a nonnegative integer")
    for field in ("elapsed_s", "delivered_bytes", "goodput_Bps", "forward_wire_bytes", "reverse_wire_bytes"):
        value = row[field]
        if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))
                                  or not math.isfinite(value) or value < 0):
            raise ValueError(f"result {field} must be a finite nonnegative number or null")
    if not isinstance(row["verified"], bool):
        raise ValueError("result verified must be boolean")
    if row["error"] is not None and not isinstance(row["error"], str):
        raise ValueError("result error must be a string or null")
    if row["status"] not in ("ok", "error"):
        raise ValueError(f"result status must be 'ok' or 'error', not {row['status']!r}")
    if row["status"] == "ok" and not row["verified"]:
        raise ValueError("an ok result must be verified")
    if row["status"] != "ok" and (row["delivered_bytes"] is not None or row["goodput_Bps"] is not None):
        raise ValueError("a failed result delivers nothing: delivered_bytes and goodput_Bps must be null")


def _render_csv(
    rows: list[dict[str, Any]], leading_fields: Iterable[str] = COMMON_FIELDS
) -> str:
    present = {key for row in rows for key in row}
    fields: list[str] = list(leading_fields)
    fields.extend(sorted(present.difference(fields)))
    output = io.StringIO(newline="")
    writer: csv.DictWriter = csv.DictWriter(output, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: _csv_value(value) for key, value in row.items()})
    return output.getvalue()


def _csv_value(value: Any) -> Any:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    return value


def atomic_write(path: Path, content: str) -> None:
    """Write ``content`` so a reader never observes a partial file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="", dir=path.parent,
        prefix=f".{path.name}.", delete=False,
    ) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    try:
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


__all__ = [
    "COMMON_FIELDS",
    "RESULT_SCHEMA_VERSION",
    "append_result",
    "atomic_write",
    "result_row",
    "settings_digest",
    "write_results",
    "write_statistics",
]
