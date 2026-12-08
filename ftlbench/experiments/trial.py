"""The Trial lifecycle, independent of where the Lab runs it.

A Trial is one candidate's transfer of the whole workload to a fresh, empty
receiver.  :class:`Trial` owns everything that makes the outcome comparable and
trustworthy, whatever machinery hosts it: the cold-receiver check, the phase
order (provision, transfer, drain and teardown, verify, measure), the phase a
failure is attributed to, the cleanup errors teardown collects, strict
verification that the delivery directory holds exactly the offered files, the
completion metrics derived from file change times, and the activity deadline.

Everything that depends on where the trial runs sits behind :class:`LabHost`:
provisioning the link, receiver and capture, running the upload adapter on the
sender side, draining the link and releasing it again, and reading the wire
metrics back.  :mod:`ftlbench.experiments.lab_server` hosts a trial in
rootless network namespaces with ``tc netem`` shaping and packet capture;
:mod:`ftlbench.experiments.local_host` hosts it on loopback with real receiver
and adapter processes but no shaping and no capture.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import shutil
import signal
import time
from typing import Any, Protocol

from ftlbench import registry
from ftlbench.experiments import runner
from ftlbench.experiments.lab_contract import LabError, WorkerConfig
from ftlbench.metrics import telemetry_values
from ftlbench.reporting.timeline import PHASE_FIELDS, completion_metrics, deliveries

TIMELINE_NAME = "timeline.json"
# Link fields every managed row carries; None when the wire could not be observed.
LINK_FIELDS = (
    "forward_wire_bytes", "reverse_wire_bytes", "forward_frames", "reverse_frames",
    "forward_lost_frames", "reverse_lost_frames", "forward_lost_bytes", "reverse_lost_bytes",
    "forward_duplicate_bytes", "forward_netem_drops", "reverse_netem_drops", "other_frames",
)
# A trial gets the transfer timeout plus this budget to provision, drain and
# verify before it reports an infrastructure failure.
DEADLINE_GRACE_S = 45.0


class DeadlineExceeded(Exception):
    """The per-trial activity watchdog fired."""


def _timestamp() -> str:
    now = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + f".{int(now * 1000) % 1000:03d}Z"


class Log:
    """Append-only trial log shared by every role of one trial."""

    def __init__(self, path: Path, label: str):
        self.path = Path(path)
        self.label = label

    def line(self, message: str) -> None:
        try:
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(f"{_timestamp()} {self.label} {message}\n")
        except OSError:
            pass


def write_atomic(path: Path, text: str) -> None:
    """Write a trial file atomically so a reader never sees a partial write."""
    temporary = path.with_name(path.name + ".partial")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def write_json(path: Path, payload) -> None:
    write_atomic(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


@dataclass(frozen=True, slots=True)
class Observation:
    """What a host knows about the wire after teardown.

    ``values`` holds the link and phase fields it measured; fields it could not
    measure stay absent and the trial records them as ``None``.  ``timeline`` is
    the host's timeline document (the trial adds the file deliveries and
    writes it); ``first_sent_ns`` maps a workload file to when its first payload
    byte left the sender.  ``capture`` and ``receiver_capture`` name the capture
    files in the trial directory, or are ``None`` when nothing was captured.
    """

    implementation: str
    notes: Sequence[str] = ()
    capture: str | None = None
    receiver_capture: str | None = None
    values: Mapping[str, Any] = field(default_factory=dict)
    timeline: dict | None = None
    first_sent_ns: Mapping[str, int] = field(default_factory=dict)


class LabHost(Protocol):
    """Where and how one Trial's link, receiver and sender actually run.

    A host is built for one trial from its :class:`WorkerConfig`.  Failures
    to provision or measure raise :class:`LabError`.
    """

    def provision(self) -> None:
        """Bring up the link, the real receiver delivering into the config's receiver root, and any capture."""
        ...

    def prepare_transfer(self) -> None:
        """Build the sender's invocation: the integration's adapter options and the offered entries.

        A failure here is a lab failure (it raises), not a transfer failure; it
        happens before the transfer clock starts.
        """
        ...

    def transfer(self, *, started: float) -> Mapping[str, Any]:
        """Run the prepared upload adapter on the sender side against the receiver.

        ``started`` is the monotonic origin of the arrival schedule and the
        deadline.  Returns the adapter outcome: ``status`` ``"ok"`` with the
        adapter's ``candidate_metrics``, or ``"error"`` with an ``error`` text.
        """
        ...

    def teardown_steps(self) -> Sequence[tuple[str, Callable[[], object]]]:
        """Named release actions in order (drain the link, stop capture, stop roles, remove the link).

        Each runs even if an earlier one fails; a failure is recorded as a cleanup
        error and never masks the trial's result.  Steps must tolerate a host
        whose provisioning stopped part way.
        """
        ...

    def observe(self) -> Observation:
        """Wire metrics once everything has stopped; a host that cannot capture says so in its notes."""
        ...


class Trial:
    """One transfer trial: check the receiver; provision; transfer; tear down; verify; measure."""

    def __init__(self, config: WorkerConfig, host: LabHost, log: Log):
        self.config = config
        self.host = host
        self.log = log
        self.protocol = config.protocol
        self.trial = Path(config.trial_dir)
        self.receiver_root = Path(config.receiver_root)
        self.receiver_scratch = Path(config.receiver_scratch)
        self.files = config.file_entries()
        self._budget = max(1.0, float(config.timeout_s) + DEADLINE_GRACE_S)
        self.elapsed = 0.0
        self.offered_ns = 0
        self.error: str | None = None
        self.telemetry: dict[str, float] = {}
        self.failure_phase: str | None = None
        self.cleanup_errors: list[str] = []
        self.notes: list[str] = []

    def _check_receiver(self) -> None:
        """Create the empty receiver root and its scratch directory on the same filesystem."""
        for path, label in ((self.receiver_root, "receiver directory"),
                            (self.receiver_scratch, "receiver scratch directory")):
            if path.is_symlink():
                raise LabError(f"the {label} must not be a symlink")
            if path.exists():
                if not path.is_dir():
                    raise LabError(f"the {label} path exists and is not a directory")
                if any(path.iterdir()):
                    raise LabError(f"the {label} is not empty; every trial needs a cold receiver")
            path.mkdir(parents=True, exist_ok=True)
        if self.receiver_root.stat().st_dev != self.receiver_scratch.stat().st_dev:
            raise LabError("the receiver scratch directory is not on the receiver directory's filesystem")

    def _transfer(self) -> None:
        self.host.prepare_transfer()
        started = time.monotonic()
        self.offered_ns = time.time_ns()
        try:
            outcome = self.host.transfer(started=started)
        except DeadlineExceeded:
            # The activity watchdog is an infrastructure failure, reported by
            # the caller; it must not be recorded as a transfer failure with a
            # fabricated transfer duration.  ``elapsed`` still holds the real
            # adapter interval measured in the finally block below.
            raise
        except Exception as error:  # noqa: BLE001 - trial-level failure
            outcome = {"status": "error", "error": f"{type(error).__name__}: {error}"}
        finally:
            self.elapsed = time.monotonic() - started
        if outcome.get("status") != "ok":
            self.error = self._scrub(str(outcome.get("error") or "the upload adapter reported a failure"))
            self.failure_phase = "transfer"
        else:
            self.telemetry = telemetry_values(registry.protocol(self.protocol).metrics,
                                              outcome.get("candidate_metrics"))
        self.log.line(
            f"transfer finished: status={outcome.get('status')} elapsed={self.elapsed:.3f}s"
            + (f" error={self.error}" if self.error else "")
        )

    def _scrub(self, text: str) -> str:
        """Keep per-trial secrets out of the saved log and result.

        Adapters already redact what they know; this is the artifact boundary
        that must hold even if an adapter error ever carries a secret through.
        """
        return self.config.scrub(text)

    def _verify(self) -> tuple[bool, str | None]:
        """The receiver directory must hold exactly the offered files, byte for byte, and nothing else."""
        try:
            runner.verify(self.receiver_root, self.files)
        except ValueError as error:
            return False, str(error)
        except OSError as error:
            return False, f"could not read the receiver contents: {error}"
        return True, None

    def _remove_scratch(self) -> None:
        try:
            shutil.rmtree(self.receiver_scratch)
        except FileNotFoundError:
            pass
        except OSError as error:
            self.log.line(f"cleanup: receiver scratch: {error}")
            self.cleanup_errors.append(self._scrub(f"receiver scratch: {type(error).__name__}: {error}"))

    def _teardown(self) -> None:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for name, action in self.host.teardown_steps():
            try:
                action()
            except Exception as error:  # noqa: BLE001 - cleanup must never mask the result
                self.log.line(f"cleanup: {name}: {type(error).__name__}: {error}")
                self.cleanup_errors.append(self._scrub(f"{name}: {type(error).__name__}: {error}"))

    def _delivered_ns(self) -> dict[str, int]:
        """When each workload file became whole at its final path, in epoch nanoseconds.

        A file's inode change time is the moment it last changed: its final
        rename or link for publishing receivers, its last write for in-place
        ones. Nothing touches a file after the transfer, and verification only
        reads it, so the ctime is when it was delivered, with no polling that
        could perturb the transfer.
        """
        return {entry.relative: os.stat(self.receiver_root / entry.relative, follow_symlinks=False).st_ctime_ns
                for entry in self.files}

    def _deliveries(self, delivered_ns: dict[str, int], first_sent_ns: Mapping[str, int],
                    origin_ns: int) -> dict:
        def seconds(value: int) -> float:
            return (value - origin_ns) / 1_000_000_000

        return deliveries(seconds(self.offered_ns), (
            (entry.relative, entry.size, seconds(delivered_ns[entry.relative]),
             seconds(first_sent_ns[entry.relative]) if entry.relative in first_sent_ns else None)
            for entry in self.files
        ), offered_by_file={
            entry.relative: seconds(self.offered_ns) + arrival
            for entry, arrival in zip(self.files, self.config.arrival_s)
        } if self.config.arrival_s else None)

    def _measure(self, verified: bool, observation: Observation) -> dict:
        """Completion metrics from the delivered files, joined with what the host saw on the wire."""
        delivered_ns = None
        if verified:
            try:
                delivered_ns = self._delivered_ns()
            except OSError as error:
                self.notes.append(f"file delivery times unavailable: {error}")
        completion = completion_metrics(
            None if delivered_ns is None else self._deliveries(delivered_ns, {}, self.offered_ns))
        values = {key: None for key in (*PHASE_FIELDS, *LINK_FIELDS)}
        values.update(completion)
        values.update(observation.values)
        values["timeline"] = None
        document = observation.timeline
        if document is not None:
            origin = document["origin_epoch_s"]
            document["deliveries"] = (
                None if delivered_ns is None or origin is None
                else self._deliveries(delivered_ns, observation.first_sent_ns, round(origin * 1_000_000_000))
            )
            write_json(self.trial / TIMELINE_NAME, document)
            values["timeline"] = TIMELINE_NAME
        return values

    def _expired(self, signum, frame):
        raise DeadlineExceeded(f"the lab used its {self._budget:.0f} s activity budget")

    def run(self) -> dict:
        """Run the trial and return its result; raises ``LabError`` or ``DeadlineExceeded`` when no result exists.

        The activity deadline (the transfer timeout plus ``DEADLINE_GRACE_S``)
        covers provisioning and the transfer; teardown is never cut short.
        Needs the main thread, which owns ``SIGALRM``, and refuses to run while
        the real-time interval timer is already armed (it is not ours to replace).
        """
        if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
            raise LabError("the trial's activity deadline needs the process's real-time interval "
                           "timer, which is already armed")
        previous = signal.signal(signal.SIGALRM, self._expired)
        signal.setitimer(signal.ITIMER_REAL, self._budget)
        try:
            try:
                self._check_receiver()
                self.host.provision()
                self._transfer()
            finally:
                self._teardown()
                # The receiver has stopped; its scratch never counts, whatever happened.
                self._remove_scratch()
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

        verified, detail = self._verify()
        if verified:
            self.log.line("receiver contents verified against the generated workload")
        else:
            self.log.line(f"receiver verification failed: {detail}")
            if self.error is None:
                self.error = f"receiver verification failed: {detail}"
                self.failure_phase = "verify"
            else:
                self.notes.append(f"receiver verification also failed: {detail}")

        observation = self.host.observe()
        measured = self._measure(verified, observation)
        delivered = sum(entry.size for entry in self.files) if verified else None
        goodput = delivered / self.elapsed if (verified and self.elapsed > 0) else None
        return {
            "status": "ok" if (self.error is None and verified) else "error",
            "elapsed_s": round(self.elapsed, 6),
            "verified": verified,
            "error": self.error,
            "failure_phase": self.failure_phase,
            "cleanup_errors": self.cleanup_errors,
            "delivered_bytes": delivered,
            "goodput_Bps": goodput,
            **measured,
            "capture": observation.capture,
            "receiver_capture": observation.receiver_capture,
            "implementation": observation.implementation,
            **self.telemetry,
            "notes": [self._scrub(note) for note in (*self.notes, *observation.notes)],
        }
