"""Parse an experiment document once into an immutable :class:`Experiment`.

``ftlbench run`` and every component below it start from the object returned
here; nothing downstream re-validates the raw document. Defaults live in one
table and match ``schemas/experiment.schema.json``.

``protocols`` lists protocol modules to load beyond the installed ones, by
dotted name or by path relative to the experiment file. The normalized
document instead lists the modules that define the candidates' protocols, by
module name, so a saved ``experiment.json`` names everything it needs.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import math
from pathlib import Path, PurePosixPath
import random
from typing import Any, Mapping

from ftlbench import registry

SCHEMA_VERSION = 3
DEFAULTS = {"name": "Protocol experiment", "seed": 1, "repetitions": 1, "timeout_s": 60}
LINK_DEFAULTS = {"rate_Bps": 1_000_000, "latency_ms": 20, "loss_percent": 0, "queue_packets": 1000}
ANALYSIS_DEFAULTS = {"confidence": 0.95, "resamples": 2000, "seed": 0}
_TOP_LEVEL = {"$schema", "schema_version", "name", "seed", "repetitions", "timeout_s", "protocols",
              "workload", "candidates", "network", "analysis"}


@dataclass(frozen=True, slots=True)
class Candidate:
    name: str
    protocol: str
    settings: Mapping[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "protocol": self.protocol, "settings": dict(self.settings)}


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


def _number(value, where, minimum, *, positive=False, below=None):
    try:
        valid = (not isinstance(value, bool) and isinstance(value, (int, float)) and
                 math.isfinite(value) and value >= minimum and (not positive or value > 0))
    except OverflowError:
        valid = False
    if not valid:
        raise ValueError(f"{where} must be finite and {'positive' if positive else f'>= {minimum}'}")
    if below is not None and value >= below:
        raise ValueError(f"{where} must be less than {below}")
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
        files.append({"path": name, "size_bytes": _integer(entry.get("size_bytes"), f"{name} size_bytes", 0)})
    for name in names:
        if any(parent.as_posix() in names for parent in PurePosixPath(name).parents):
            raise ValueError(f"file path overlaps another file: {name}")
    return tuple(files)


def _network(value) -> dict[str, dict[str, Any]]:
    network = _object(value, {"forward", "reverse"}, "network")
    links = {}
    for direction in ("forward", "reverse"):
        link = {**LINK_DEFAULTS, **_object(network.get(direction, {}), set(LINK_DEFAULTS), direction)}
        _number(link["rate_Bps"], f"{direction}.rate_Bps", 0, positive=True)
        _number(link["latency_ms"], f"{direction}.latency_ms", 0)
        if _number(link["loss_percent"], f"{direction}.loss_percent", 0) > 100:
            raise ValueError(f"{direction}.loss_percent must be <= 100")
        _integer(link["queue_packets"], f"{direction}.queue_packets", 1)
        links[direction] = link
    return links


def _analysis(value) -> dict[str, Any]:
    analysis = {**ANALYSIS_DEFAULTS, **_object(value, set(ANALYSIS_DEFAULTS), "analysis")}
    _number(analysis["confidence"], "analysis.confidence", 0, positive=True, below=1)
    _integer(analysis["resamples"], "analysis.resamples", 100)
    _integer(analysis["seed"], "analysis.seed", 0)
    return analysis


def _arrivals(value) -> dict[str, float | bool]:
    value = _object(value, {"interval_s", "stddev_s", "size_scaled", "seed"}, "workload.arrivals")
    result = {
        "interval_s": _number(value.get("interval_s"), "workload.arrivals.interval_s", 0, positive=True),
        "stddev_s": _number(value.get("stddev_s", 0), "workload.arrivals.stddev_s", 0),
    }
    if "size_scaled" in value:
        if not isinstance(value["size_scaled"], bool):
            raise ValueError("workload.arrivals.size_scaled must be a boolean")
        result["size_scaled"] = value["size_scaled"]
    if "seed" in value:
        result["seed"] = _integer(value["seed"], "workload.arrivals.seed", 0)
    return result


def resolve_experiment(value, *, base: Path | None = None) -> Experiment:
    """Validate and normalize an experiment before any output exists.

    ``base`` resolves relative protocol module paths (default: the working directory).
    """
    value = _object(value, _TOP_LEVEL, "experiment")
    if _integer(value.get("schema_version"), "schema_version", 1) != SCHEMA_VERSION:
        raise ValueError(f"unsupported experiment schema_version: {value['schema_version']}")
    name = value.get("name", DEFAULTS["name"])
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
        seed=_integer(value.get("seed", DEFAULTS["seed"]), "seed", 0),
        repetitions=_integer(value.get("repetitions", DEFAULTS["repetitions"]), "repetitions", 1),
        timeout_s=_number(value.get("timeout_s", DEFAULTS["timeout_s"]), "timeout_s", 0, positive=True),
        candidates=candidates,
        analysis=_analysis(value.get("analysis", {})),
        files=_files(workload.get("files")),
        passes=_integer(workload.get("passes", 1), "workload.passes", 1),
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


def load_experiment(path: Path) -> Experiment:
    path = Path(path)
    value = json.loads(path.read_text(), object_pairs_hook=_unique_object)
    return resolve_experiment(value, base=path.resolve().parent)


__all__ = ["Candidate", "DEFAULTS", "Experiment", "load_experiment", "resolve_experiment"]
