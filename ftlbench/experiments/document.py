"""Parse an experiment document once into an immutable :class:`Experiment`.

``ftlbench run`` and every component below it start from the object returned
here; nothing downstream re-validates the raw document. Its numeric and
boolean fields are declared once below and also render
``schemas/experiment.schema.json`` (:func:`json_schema`, written by
``ftlbench schema``); rules a JSON Schema cannot express (unique candidate
names, overlapping paths, streaming capability, arrival timing) are runtime-only.

``protocols`` lists protocol modules to load beyond the installed ones, by
dotted name or by path relative to the experiment file. The normalized
document instead lists the modules that define the candidates' protocols, by
module name, so a saved ``experiment.json`` names everything it needs.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path, PurePosixPath
import random
import re
from typing import Any, Iterator, Mapping

from ftlbench import registry
from ftlbench.settings import Field, Settings, boolean, integer, number

SCHEMA_VERSION = 3
DEFAULT_NAME = "Protocol experiment"
EXPERIMENT_FIELDS = {
    "seed": integer(default=1, minimum=0),
    "repetitions": integer(default=1, minimum=1),
    "timeout_s": number(default=60, exclusive_minimum=0),
}
SIZE_BYTES = integer(minimum=0)
PASSES = integer(
    default=1, minimum=1,
    description="How many times one trial offers the file set, in one protocol session. Above 1, pass N is "
                "offered under pass-N/ (zero-padded) with its own generated content.",
)
ARRIVALS = Settings("arrivals", "Arrivals", {
    "interval_s": number(
        exclusive_minimum=0,
        description="Fixed inter-arrival interval, or normal mean. With size_scaled, the reference interval for a "
                    "mean-sized workload file.",
    ),
    "stddev_s": number(
        default=0, minimum=0,
        description="Standard deviation of seeded normal inter-arrival gaps; negative samples are clamped to zero. "
                    "With size_scaled, scaled by the previous file's size alongside interval_s.",
    ),
    "size_scaled": boolean(
        default=False,
        description="Scale each gap by the previous file's size divided by mean workload file size, including "
                    "across pass boundaries. Empty files add no gap; at least one file must be nonempty.",
    ),
    "seed": integer(
        minimum=0,
        description="Arrival RNG seed, independent of generated file bytes. Omit to use the experiment seed.",
    ),
})
LINK = Settings("link", "Link", {
    "rate_Bps": number(default=1_000_000, exclusive_minimum=0),
    "latency_ms": number(default=20, minimum=0),
    "loss_percent": number(default=0, minimum=0, maximum=100),
    "queue_packets": integer(default=1000, minimum=1),
})
ANALYSIS = Settings("analysis", "Analysis", {
    "confidence": number(default=0.95, exclusive_minimum=0, exclusive_maximum=1),
    "resamples": integer(default=2000, minimum=100),
    "seed": integer(default=0, minimum=0),
})
_TOP_LEVEL = {"$schema", "schema_version", "name", *EXPERIMENT_FIELDS, "protocols",
              "workload", "candidates", "network", "analysis"}
_UNSAFE_COMPONENT = re.compile(r"[/\\\x00-\x1f\x7f\ud800-\udfff]")


@dataclass(frozen=True, slots=True)
class Candidate:
    name: str
    protocol: str
    settings: Mapping[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "protocol": self.protocol, "settings": dict(self.settings)}


@dataclass(frozen=True, slots=True)
class PlannedTrial:
    """One Trial of the plan: which Candidate runs, under which trial label and seed, in which position.

    ``index`` counts trials in run order from 1; ``repetition`` is the trial
    label every candidate of one repetition shares, as does ``seed``; ``order``
    is the candidate's position within its repetition.
    """

    index: int
    repetition: int
    order: int
    seed: int
    candidate: Candidate

    @property
    def directory(self) -> str:
        """The trial directory's name under ``trials/``: one path component whatever the candidate's name.

        Replace unsafe characters with ``_``. If the component would exceed
        255 bytes, use the unique trial index alone; the result row retains the label.
        """
        index = f"{self.index:04d}"
        component = f"{index}-{_UNSAFE_COMPONENT.sub('_', self.candidate.name)}"
        return component if len(component.encode("utf-8")) <= 255 else index


@dataclass(frozen=True, slots=True)
class Experiment:
    """A validated experiment: generated ``files`` offered ``passes`` times over ``network``."""

    name: str
    seed: int
    repetitions: int
    timeout_s: float
    candidates: tuple[Candidate, ...]
    analysis: Mapping[str, Any]
    files: tuple[Mapping[str, Any], ...]
    passes: int
    network: Mapping[str, Mapping[str, Any]]
    protocol_modules: tuple[str, ...]
    arrivals: Mapping[str, float | bool] | None = None

    @property
    def offered_files(self) -> tuple[Mapping[str, Any], ...]:
        """What one trial transfers in one session: ``files``, or ``passes`` copies under ``pass-N/``.

        Each entry is ``{"path", "size_bytes", "workload_path"}``; ``workload_path``
        is the declared file the entry copies.
        """
        width = len(str(self.passes))
        return tuple(
            {"path": entry["path"] if self.passes == 1 else f"pass-{index:0{width}d}/{entry['path']}",
             "size_bytes": entry["size_bytes"], "workload_path": entry["path"]}
            for index in range(1, self.passes + 1) for entry in self.files
        )

    @property
    def arrival_times(self) -> tuple[float, ...]:
        """Per-file offsets, independent of candidate speed and repetition order."""
        count = len(self.files) * self.passes
        if self.arrivals is None:
            return (0.0,) * count
        rng = random.Random(f"{self.arrivals.get('seed', self.seed)}:file-arrivals")
        interval, deviation = self.arrivals["interval_s"], self.arrivals["stddev_s"]
        sizes = [entry["size_bytes"] for entry in self.files]
        reference = sum(sizes) / len(sizes) if self.arrivals.get("size_scaled", False) else None
        times = [0.0]
        for index in range(count - 1):
            gap = interval if deviation == 0 else max(0.0, rng.gauss(interval, deviation))
            if reference is not None:
                gap *= sizes[index % len(sizes)] / reference
            times.append(times[-1] + gap)
        return tuple(times)

    @property
    def trial_count(self) -> int:
        """How many Trials :meth:`trials` yields."""
        return len(self.candidates) * self.repetitions

    def trials(self) -> Iterator[PlannedTrial]:
        """Every Trial in run order: each repetition runs every candidate once, in an order shuffled from ``seed``.

        Repetition ``r`` uses trial seed ``(seed + r) % 2147483647 + 1`` for every candidate. Trials are
        produced one repetition at a time, so the plan is never held whole.
        """
        rng = random.Random(self.seed)
        index = 0
        for repetition in range(1, self.repetitions + 1):
            order = list(self.candidates)
            rng.shuffle(order)
            seed = (self.seed + repetition) % 2147483647 + 1
            for position, candidate in enumerate(order):
                index += 1
                yield PlannedTrial(index, repetition, position, seed, candidate)

    @property
    def document(self) -> dict[str, Any]:
        """The complete normalized document, recorded as ``experiment.json``."""
        result: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION, "name": self.name, "seed": self.seed,
            "repetitions": self.repetitions, "timeout_s": self.timeout_s,
            "protocols": list(self.protocol_modules),
            "workload": {"files": [dict(entry) for entry in self.files]},
            "candidates": [candidate.as_dict() for candidate in self.candidates],
            "network": {direction: dict(link) for direction, link in self.network.items()},
            "analysis": dict(self.analysis),
        }
        if self.passes != 1:
            result["workload"]["passes"] = self.passes
        if self.arrivals is not None:
            result["workload"]["arrivals"] = dict(self.arrivals)
        return result


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _object(value, allowed, where):
    if not isinstance(value, dict):
        raise ValueError(f"{where} must be an object")
    unknown = value.keys() - set(allowed)
    if unknown:
        raise ValueError(f"unknown {where} settings: {', '.join(sorted(unknown))}")
    return value


def _integer(value, where, minimum):
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{where} must be an integer >= {minimum}")
    return value


def _field(spec: Field, value, where):
    spec.check(value, where)
    return value


def _candidates(value) -> tuple[Candidate, ...]:
    if not isinstance(value, list) or not value:
        raise ValueError("candidates must be a nonempty list")
    result, labels = [], set()
    for supplied in value:
        candidate = _object(supplied, {"name", "protocol", "settings"}, "candidate")
        label, protocol_name = candidate.get("name"), candidate.get("protocol")
        if not isinstance(label, str) or not label or label in labels:
            raise ValueError("candidate names must be nonempty and unique")
        if not isinstance(protocol_name, str):
            raise ValueError(f"candidate {label} protocol must be a string")
        settings = registry.protocol(protocol_name).settings.validate(
            candidate.get("settings", {}), f"candidate {label} settings")
        labels.add(label)
        result.append(Candidate(label, protocol_name, settings))
    return tuple(result)


def _protocol_modules(value, base: Path | None) -> None:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError("protocols must be a list of module names or paths")
    for reference in value:
        registry.load(reference, base=base)


def _files(value) -> tuple[dict[str, Any], ...]:
    if not isinstance(value, list) or not value:
        raise ValueError("workload.files must be a nonempty list")
    files, names = [], set()
    for entry in value:
        entry = _object(entry, {"path", "size_bytes"}, "workload file")
        name = entry.get("path")
        if not isinstance(name, str) or not name:
            raise ValueError("file path must be a nonempty relative POSIX path")
        path = PurePosixPath(name)
        if (path.is_absolute() or path.as_posix() != name or not path.parts or "\\" in name or
                any(part in (".", "..") for part in path.parts) or
                any(ord(char) < 32 or ord(char) == 127 for char in name)):
            raise ValueError(f"unsafe or noncanonical file path: {name!r}")
        if name in names:
            raise ValueError(f"duplicate file path: {name}")
        names.add(name)
        files.append({"path": name, "size_bytes": _field(SIZE_BYTES, entry.get("size_bytes"), f"{name} size_bytes")})
    for name in names:
        if any(parent.as_posix() in names for parent in PurePosixPath(name).parents):
            raise ValueError(f"file path overlaps another file: {name}")
    return tuple(files)


def _network(value) -> dict[str, dict[str, Any]]:
    network = _object(value, {"forward", "reverse"}, "network")
    return {direction: LINK.with_defaults(network.get(direction, {}), direction)
            for direction in ("forward", "reverse")}


def _arrivals(value) -> dict[str, float | bool]:
    value = ARRIVALS.validate(value, "workload.arrivals")
    if "interval_s" not in value:
        raise ValueError("workload.arrivals.interval_s is required")
    result = {"interval_s": value["interval_s"],
              "stddev_s": value.get("stddev_s", ARRIVALS.fields["stddev_s"].default)}
    for key in ("size_scaled", "seed"):
        if key in value:
            result[key] = value[key]
    return result


def resolve_experiment(value, *, base: Path | None = None) -> Experiment:
    """Validate and normalize an experiment before any output exists.

    ``base`` resolves relative protocol module paths (default: the working directory).
    """
    value = _object(value, _TOP_LEVEL, "experiment")
    if _integer(value.get("schema_version"), "schema_version", 1) != SCHEMA_VERSION:
        raise ValueError(f"unsupported experiment schema_version: {value['schema_version']}")
    name = value.get("name", DEFAULT_NAME)
    if not isinstance(name, str) or not name.strip():
        raise ValueError("name must be a nonempty string")
    _protocol_modules(value.get("protocols", []), base)
    candidates = _candidates(value.get("candidates"))
    workload = _object(value.get("workload"), {"files", "passes", "arrivals"}, "workload")
    arrivals = _arrivals(workload["arrivals"]) if "arrivals" in workload else None
    if arrivals is not None:
        for candidate in candidates:
            if not registry.protocol(candidate.protocol).streaming:
                raise ValueError(f"protocol {candidate.protocol!r} does not support streaming arrivals")
    experiment = Experiment(
        name=name.strip(),
        **{key: _field(spec, value.get(key, spec.default), key) for key, spec in EXPERIMENT_FIELDS.items()},
        candidates=candidates,
        analysis=ANALYSIS.with_defaults(value.get("analysis", {}), "analysis"),
        files=_files(workload.get("files")),
        passes=_field(PASSES, workload.get("passes", PASSES.default), "workload.passes"),
        network=_network(value.get("network", {})),
        protocol_modules=tuple(sorted({registry.provider(candidate.protocol) for candidate in candidates})),
        arrivals=arrivals,
    )
    if arrivals is not None and arrivals.get("size_scaled", False) and \
            not any(entry["size_bytes"] for entry in experiment.files):
        raise ValueError("size-scaled arrivals need at least one nonempty file")
    if arrivals is not None and experiment.arrival_times[-1] >= experiment.timeout_s:
        raise ValueError("last file arrival must be before timeout_s; allow additional time to drain the queue")
    return experiment


def json_schema(candidate_ref: str) -> dict[str, Any]:
    """The experiment's JSON Schema; ``candidate_ref`` is the generated candidate schema's relative path."""
    name = {"type": "string", "pattern": "\\S"}
    arrivals = {**ARRIVALS.json_schema(), "required": ["interval_s"],
                "description": "Release files in declared order across all passes, starting at time zero, "
                               "independently of transfer completion. Omit for an upfront batch."}
    return {
        "title": "FTL Bench experiment",
        "description": "An experiment accepted by `ftlbench run`.",
        "type": "object",
        "additionalProperties": False,
        "required": ["schema_version", "workload", "candidates"],
        "properties": {
            "$schema": {"type": "string"},
            "schema_version": {"const": SCHEMA_VERSION},
            "name": {**name, "default": DEFAULT_NAME},
            **{key: spec.schema() for key, spec in EXPERIMENT_FIELDS.items()},
            "protocols": {
                "type": "array",
                "items": name,
                "description": "Protocol modules to load beyond the installed ones: dotted module names, or paths "
                               "to a .py file or package directory relative to this file.",
            },
            "workload": {
                "type": "object",
                "additionalProperties": False,
                "required": ["files"],
                "properties": {
                    "files": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "additionalProperties": False,
                            "required": ["path", "size_bytes"],
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "minLength": 1,
                                    "pattern": "^(?!/)(?!.*\\\\)(?!.*(?:^|/)\\.{1,2}(?:/|$))[^\\u0000-\\u001f\\u007f]+$",
                                    "description": "A canonical relative POSIX path. Runtime validation also "
                                                   "rejects duplicate and overlapping file paths.",
                                },
                                "size_bytes": SIZE_BYTES.schema(),
                            },
                        },
                    },
                    "passes": PASSES.schema(),
                    "arrivals": arrivals,
                },
            },
            "candidates": {
                "type": "array",
                "minItems": 1,
                "items": {"$ref": candidate_ref},
                "description": "Candidate names must be unique; runtime validation enforces this.",
            },
            "network": {
                "type": "object",
                "additionalProperties": False,
                "properties": {"forward": {"$ref": "#/$defs/link"}, "reverse": {"$ref": "#/$defs/link"}},
            },
            "analysis": ANALYSIS.json_schema(),
        },
        "$defs": {"link": LINK.json_schema()},
    }


def load_experiment(path: Path) -> Experiment:
    path = Path(path)
    value = json.loads(path.read_text(), object_pairs_hook=_unique_object)
    return resolve_experiment(value, base=path.resolve().parent)


__all__ = ["Candidate", "Experiment", "PlannedTrial", "json_schema", "load_experiment", "resolve_experiment"]
