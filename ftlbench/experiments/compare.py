"""Reproducible comparison of real upload candidates over an emulated link.

Usage: ftlbench run --experiment experiment.json --output results/run-01

The experiment JSON is validated and saved in full before any trial
runs. The exact Python sources and
installed Python package versions are retained alongside it for reproduction.
The workload is generated deterministically into a temporary directory outside
the run root. Its manifest and each trial's received files remain inspectable.

Each trial transfers the whole workload once to a fresh, empty receiver inside
its own rootless network namespace with the resolved forward/reverse shaping,
and SHA256-verifies every file afterwards (ftlbench.experiments.network). Every
trial is therefore an independent cold start: no receiver state, connection or
file history carries between trials.

Candidates run in a per-repetition order shuffled with random.Random(seed), and
every candidate in a repetition uses the same trial seed derived from the
experiment seed, so the sequence is reproducible. The lab's tools and receiver
libraries are resolved for every configured protocol before the run directory
exists, so a missing dependency fails immediately and leaves no partial run.
Rows are appended to results.jsonl as each trial finishes; results.json,
results.csv, statistics.json, summaries.csv, comparisons.csv, summary.json, and
report.html are written even when individual transfers fail.
An infrastructure error (the harness itself raising) is recorded explicitly and
aborts the remaining trials rather than inventing performance numbers. The
command exits nonzero if any trial failed, the run was interrupted, or fewer
than the planned trials completed.

Artifacts (never overwritten; --output must not exist):
  experiment.json  resolved, self-contained spec
  workload.json    generated [{path, size_bytes, sha256}], sorted by path
  manifest.json    UTC time, environment, client versions, source hashes,
                   reproduction command and measurement caveats
  source/         exact hashed ftlbench and protocol-module sources, runnable via PYTHONPATH
  requirements.txt  recorded installed Python package versions
  results.jsonl    one row per finished trial, appended incrementally
  results.json     every row, in execution order, with the shared comparison fields
  statistics.json  shared statistics; the single source of every reported number
  summaries.csv, comparisons.csv  tabular projections of statistics.json
  summary.json     run bookkeeping: planned/completed trials, failures, abort reason
  report.html      self-contained report rendered from results.json and statistics.json
  trials/NNNN-protocol/  trial logs, exact shaping output, traffic.pcap and receiver.pcap

Measurement caveats: elapsed_s measures the client adapter invocation, including
connection/authentication/transfer, but excludes lab provisioning, capture setup,
teardown and post-transfer SHA256 verification. goodput_Bps is delivered bytes
divided by elapsed_s for verified successes only. Failed trials never contribute
to means. Wire counters come from packet captures at both endpoints:
forward_wire_bytes/forward_frames count what the sender transmitted before the
emulated loss (retransmissions included), reverse_* what the receiver
transmitted, *_lost_frames the frames the other side never received; all are
null (never estimated) when unavailable. Exact shaping commands are kept in
each trial's shaping.log. The synthetic workload, link settings, timeout and
single host are the whole scope of these numbers; no external dataset is pooled
and no root privileges are used, so host scheduling adds variance.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import platform
import random
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path

from ftlbench.experiments import lab_server
from ftlbench.experiments.document import Experiment
from ftlbench.experiments.network import run_trial
from ftlbench.experiments.recorder import RunRecorder
from ftlbench.experiments.spec import generate_workload
from ftlbench.experiments.trial import LINK_FIELDS
from ftlbench.reporting.statistics import succeeded

# Lab tool versions, with the exact command producing them; protocol integrations
# add their own client versions for the configured candidates.
_LAB_VERSION_COMMANDS = (
    ("tcpdump", ("tcpdump", "--version")),
    ("util-linux", ("unshare", "--version")),
    ("iproute2", ("ip", "-V")),
    ("traffic-control", ("tc", "-V")),
    ("ethtool", ("ethtool", "--version")),
)
_SKIP_SOURCE_DIRS = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}

_CAVEATS = (
    "Every trial is an independent cold start: a fresh empty receiver and a new rootless network "
    "namespace. No bytes, connection or receiver history carry over between trials.",
    "elapsed_s measures client connection/authentication/transfer, including scheduled production gaps "
    "for streaming workloads. Lab and server provisioning, capture startup/shutdown and receiver SHA256 "
    "verification are excluded from elapsed_s and goodput_Bps.",
    "goodput_Bps is delivered_bytes / elapsed_s over verified successes only. Failed trials report no "
    "delivered_bytes or goodput_Bps and are excluded from every mean; their count is reported.",
    "Both endpoints are captured, on either side of the emulated link. forward_wire_bytes and "
    "forward_frames count what the sender transmitted before emulated loss (retransmissions included), "
    "not delivered bytes; reverse_* count what the receiver transmitted; *_lost_frames count frames the "
    "other end never received, cross-checked against netem's drop counters (*_netem_drops). The link "
    "carries no other traffic (IPv6 off, ARP off with static neighbours). Counters are null when no "
    "capture was available, never estimated.",
    "Rate, delay, loss and queue limits are applied per direction by the network harness. Exact "
    "provisioning and shaping commands with their output are kept in each trial's shaping.log.",
    "Workload bytes, permissions and modification times are deterministic. The source files are "
    "temporary; workload.json records their hashes and per-trial receiver contents are retained.",
    "Results cover exactly the files, link settings, timeout and one host of this experiment. No other "
    "dataset is pooled.",
    "Trials run unprivileged in user+network namespaces, so host CPU scheduling and contention add "
    "variance that is not attributable to the protocols.",
    "Captures contain generated payloads and any plaintext protocol exchange, including ephemeral "
    "per-trial lab credentials, never user credentials. Lab credentials expire when the receiver exits.",
    "The saved source/ packages (ftlbench and every protocol module the candidates use) and requirements.txt "
    "preserve the Python implementation and dependency "
    "versions. Match the recorded Python, kernel and native tool versions when reproducing the setup.",
    "Empty receivers do not imply cold filesystem caches: host cache state is not reset. Workload "
    "source pages and native tool code may remain cached across repetitions.",
    "SHA256 verification proves delivered bytes, not identical security or power-loss durability "
    "across candidates.",
    "Streaming arrival schedules are seeded and independent of candidate speed. File delivery latency "
    "starts at scheduled availability, so it includes queueing but excludes earlier production gaps. "
    "Source bytes are generated before trials; adapters receive only released queue entries.",
)


def _sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def _command_version(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    output = (result.stdout or "") + (result.stderr or "")
    for line in output.splitlines():
        if line.strip():
            return line.strip()
    return None


def _integrations(experiment):
    """Each configured protocol's lab integration, once, in configured order."""
    seen = {}
    for candidate in experiment.candidates:
        lab = lab_server.integration(candidate.protocol)
        seen.setdefault(id(lab), lab)
    return list(seen.values())


def _software_versions(labs):
    commands = dict(_LAB_VERSION_COMMANDS)
    for lab in labs:
        commands.update(lab.version_commands)
    return {name: {"command": " ".join(command), "version": _command_version(command)}
            for name, command in commands.items()}


def _optional_dependencies(labs):
    versions = {}
    for lab in labs:
        for name, _ in lab.python_modules:
            try:
                versions[name] = metadata.version(name)
            except metadata.PackageNotFoundError:
                versions[name] = None
    return versions


def _source_roots(experiment):
    """ftlbench's package and the top-level package (or single module) of every protocol module used."""
    roots = {"ftlbench": Path(__file__).resolve().parent.parent}
    for module in experiment.protocol_modules:
        top = module.split(".")[0]
        spec = importlib.util.find_spec(top)
        locations = list(spec.submodule_search_locations or []) if spec is not None else []
        if spec is not None and len(locations) == 1:
            roots[top] = Path(locations[0]).resolve()
        elif spec is not None and spec.origin and not locations:
            roots[top] = Path(spec.origin).resolve()
        else:
            raise RuntimeError(f"cannot locate the source of protocol module {module!r} to archive it")
    return roots


def _source_files(roots):
    """Every archived file, keyed by its path under the run's ``source/`` directory."""
    files = {}
    for top, root in roots.items():
        if root.is_file():
            files[root.name] = root
            continue
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root)
            if (not path.is_file() or path.suffix in (".pyc", ".pyo")
                    or any(part in _SKIP_SOURCE_DIRS or part.startswith(".") for part in relative.parts)):
                continue
            files[f"{top}/{relative.as_posix()}"] = path
    return files


def _source_hashes(roots):
    files = {name: _sha256_file(path) for name, path in _source_files(roots).items()}
    combined = hashlib.sha256()
    for name in sorted(files):
        combined.update(name.encode("utf-8"))
        combined.update(b"\x00")
        combined.update(files[name].encode("ascii"))
        combined.update(b"\n")
    return {"roots": {top: str(root) for top, root in roots.items()}, "file_count": len(files),
            "digest": combined.hexdigest(), "files": files}


def _manifest(experiment):
    labs = _integrations(experiment)
    return {
        "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "reproduction_command": "PYTHONPATH=source python -m ftlbench run --experiment experiment.json --output NEWDIR",
        "environment": {
            "python": {"implementation": platform.python_implementation(),
                       "version": platform.python_version()},
            "kernel": {"system": platform.system(), "release": platform.release(),
                       "version": platform.version()},
            "machine": platform.machine(),
            "cpu_count": os.cpu_count(),
        },
        "software": _software_versions(labs),
        "dependencies": _optional_dependencies(labs),
        "python_packages": dict(sorted(
            (distribution.metadata["Name"], distribution.version)
            for distribution in metadata.distributions() if distribution.metadata["Name"]
        )),
        "source": _source_hashes(_source_roots(experiment)),
        "method": "independent cold-state trials; each trial provisions a fresh receiver and namespace",
        "caveats": [*_CAVEATS, *(caveat for lab in labs for caveat in lab.caveats)],
    }


def _preflight(experiment, output):
    """Fail before creating any run artifact when the lab obviously cannot run."""
    if sys.platform != "linux":
        raise RuntimeError("the real comparison harness requires Linux user/network namespaces")
    if output.exists():
        raise ValueError(f"output directory already exists: {output}")
    for top, root in _source_roots(experiment).items():
        if output.resolve().is_relative_to(root):
            raise ValueError(f"output must be outside the {top} source package")
    # The network lab owns what each protocol needs; ask it rather than keeping a
    # second list of tools here. Namespace, shaping and capture checks still
    # happen inside run_trial.
    for candidate in experiment.candidates:
        lab_server.resolve_tools(candidate.protocol)
        lab_server.check_protocol_dependencies(candidate.protocol)


def _artifact_relative(run_root, trial_dir, artifact):
    if not isinstance(artifact, str) or not artifact:
        return None
    relative = Path(artifact)
    if relative.is_absolute():
        try:
            relative = relative.relative_to(run_root)
        except ValueError:
            return None
    elif relative.parts and relative.parts[0] == "trials":
        pass  # already relative to the run root
    else:
        relative = trial_dir.relative_to(run_root) / relative
    if ".." in relative.parts:
        return None
    if not (run_root / relative).is_file():
        return None
    return relative.as_posix()


def _result_row(base, result, run_root, trial_dir):
    if not isinstance(result, dict):
        raise RuntimeError("network run_trial returned a non-object result")
    row = dict(base)
    row.update(result)
    status = row.get("status")
    if status not in ("ok", "error"):
        raise RuntimeError(f"network run_trial returned an invalid status: {status!r}")
    row["status"] = status
    row["verified"] = row.get("verified") is True
    success = status == "ok" and row["verified"]
    if status == "ok" and not row["verified"]:
        row["status"] = "error"
        row["error"] = row.get("error") or "receiver verification failed"
        row["failure_phase"] = row.get("failure_phase") or "verify"
    row["delivered_bytes"] = row.get("delivered_bytes") if success else None
    row["goodput_Bps"] = row.get("goodput_Bps") if success else None
    for key in LINK_FIELDS:
        value = row.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            row[key] = None
    row["error"] = row.get("error") or None
    row["implementation"] = row.get("implementation") or base["candidate"]
    row["capture"] = _artifact_relative(run_root, trial_dir, row.get("capture"))
    row["receiver_capture"] = _artifact_relative(run_root, trial_dir, row.get("receiver_capture"))
    row["timeline"] = _artifact_relative(run_root, trial_dir, row.get("timeline"))
    return row


def _failure_row(base, error):
    row = dict(base)
    row.update(status="error", verified=False, infrastructure_error=True, failure_phase="infrastructure",
               error=f"{type(error).__name__}: {error}"[:4096], delivered_bytes=None,
               goodput_Bps=None, **dict.fromkeys(LINK_FIELDS),
               capture=None, receiver_capture=None, timeline=None, implementation=base["candidate"])
    return row


def _print_progress(row, completed, planned):
    label = f"[{completed}/{planned}] {row['candidate']} (trial {row['trial']})"
    if row.get("status") == "ok" and row.get("verified") is True:
        print(f"{label}: verified, {row['elapsed_s']:.3f} s, {row['goodput_Bps']:,.0f} B/s", flush=True)
    else:
        detail = str(row.get("error") or "verification failed").splitlines()[0][:160]
        print(f"{label}: FAILED - {detail}", flush=True)


def _archive_source(run_root, manifest):
    """Retain the exact hashed sources, refusing a concurrently changing source tree."""
    roots = {top: Path(root) for top, root in manifest["source"]["roots"].items()}
    origins = _source_files(roots)
    for relative, expected in manifest["source"]["files"].items():
        destination = run_root / "source" / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(origins[relative], destination)
        if _sha256_file(destination) != expected:
            raise RuntimeError(f"source changed while recording experiment: {relative}")
    (run_root / "requirements.txt").write_text("".join(
        f"{name}=={version}\n" for name, version in manifest["python_packages"].items()
    ))


def _finalize(recorder, aborted):
    experiment, rows = recorder.experiment, recorder.rows
    recorder.write_json("summary.json", {
        "experiment": experiment.name,
        "created_utc": recorder.manifest["created_utc"],
        "seed": experiment.seed,
        "repetitions": experiment.repetitions,
        "candidates": [candidate.name for candidate in experiment.candidates],
        "trials_planned": len(experiment.candidates) * experiment.repetitions,
        "trials_completed": len(rows),
        "failures": sum(not succeeded(row) for row in rows),
        "infrastructure_errors": sum(bool(row.get("infrastructure_error")) for row in rows),
        "aborted": aborted,
        "caveats": recorder.manifest["caveats"],
    })
    recorder.finalize()


def run(experiment: Experiment, output) -> int:
    output = Path(output)
    _preflight(experiment, output)
    recorder = RunRecorder(output, experiment, _manifest(experiment))
    _archive_source(output, recorder.manifest)

    planned = len(experiment.candidates) * experiment.repetitions
    rows = recorder.rows
    aborted = None
    interrupted = False
    failure = None
    temporary = None
    try:
        temporary = Path(tempfile.mkdtemp(prefix="ftlbench-compare-source-"))
        files = generate_workload(experiment, temporary / "workload")
        arrivals = dict(zip((entry.relative for entry in files), experiment.arrival_times))
        recorder.write_json("workload.json", [
            {"path": entry.relative, "size_bytes": entry.size, "sha256": entry.sha256,
             **({"arrival_s": arrivals[entry.relative]} if experiment.arrivals is not None else {})}
            for entry in sorted(files, key=lambda entry: entry.relative)
        ])
        rng = random.Random(experiment.seed)
        index = 0
        for repetition in range(1, experiment.repetitions + 1):
            order = list(experiment.candidates)
            rng.shuffle(order)
            seed = (experiment.seed + repetition) % 2147483647 + 1
            for position, candidate in enumerate(order):
                index += 1
                directory = output / "trials" / f"{index:04d}-{candidate.name}"
                directory.mkdir(parents=True)
                base = {"candidate": candidate.name, "protocol": candidate.protocol, "trial": repetition,
                        "seed": seed, "order": position,
                        "trial_dir": directory.relative_to(output).as_posix(),
                        "started_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
                try:
                    result = run_trial(experiment, candidate, temporary / "workload", files, directory, seed)
                except KeyboardInterrupt:
                    raise
                except Exception as error:
                    row = recorder.record(_failure_row(base, error), candidate=candidate.name, trial=repetition)
                    _print_progress(row, len(rows), planned)
                    aborted = {"reason": f"infrastructure error in trial {index} "
                                         f"({candidate.name} repetition {repetition})",
                               "error": row["error"], "planned_trials": planned,
                               "completed_trials": len(rows)}
                    break
                row = recorder.record(_result_row(base, result, output, directory),
                                      candidate=candidate.name, trial=repetition)
                _print_progress(row, len(rows), planned)
            if aborted is not None:
                break
    except KeyboardInterrupt:
        interrupted = True
    except Exception as error:  # harness bug: keep the partial audit trail, then re-raise
        failure = error
    finally:
        if temporary is not None:
            shutil.rmtree(temporary, ignore_errors=True)

    if interrupted:
        aborted = {"reason": "interrupted", "error": None, "planned_trials": planned,
                   "completed_trials": len(rows)}
    elif failure is not None:
        aborted = {"reason": "harness error", "error": f"{type(failure).__name__}: {failure}",
                   "planned_trials": planned, "completed_trials": len(rows)}
    _finalize(recorder, aborted)
    if interrupted:
        print(f"ftlbench run: interrupted after {len(rows)} of {planned} trials", file=sys.stderr)
        return 130
    if failure is not None:
        raise failure
    if aborted is not None:
        print(f"ftlbench run: aborted after {len(rows)} of {planned} trials", file=sys.stderr)
        return 1
    complete = len(rows) == planned and all(succeeded(row) for row in rows)
    print(f"Report: {output / 'report.html'}", flush=True)
    return 0 if complete else 1

