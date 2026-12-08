"""Contract between the managed network lab and protocol integrations.

The lab (``lab_server`` / ``network``) owns namespaces, shaping, capture,
timing and verification. Everything protocol-specific about a managed trial is
declared by one :class:`LabIntegration` attached to the protocol's registry
entry: its receiver port, extra executables and Python modules, per-trial
secrets, the real receiver it starts, the adapter options it hands the sender,
and the provenance and caveats recorded with the run. The lab gives the
receiver an empty delivery directory and a scratch directory and verifies that
the delivery directory ends up holding exactly the offered files. Adding a
managed protocol means writing one integration; the lab has no per-protocol
branches.

It also holds :class:`SubprocessReceiver`, the reusable receiver that is a
real child process announcing readiness on its output.
"""
from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field, fields
import json
import os
from pathlib import Path
import shlex
import subprocess
import threading
import time
from typing import Any, Callable, Mapping, Protocol, Sequence

from ftlbench import processes
from ftlbench.experiments.types import FileEntry

SENDER_ADDRESS = "10.0.0.1"
# Where the namespaces lab's receiver listens: fixed, never taken from the environment.
LAB_ADDRESS = "10.0.0.2"
# The name protocols import.  It is the lab address unless the local host's helper
# processes (and what they exec) were started with this variable set, which only
# the local host does; ``roles.python_environment`` strips it for everything else and
# ``lab_server.resolve_tools`` refuses a namespaces trial that sees it.
RECEIVER_ADDRESS_ENV = "FTLBENCH_LAB_RECEIVER_ADDRESS"
RECEIVER_ADDRESS = os.environ.get(RECEIVER_ADDRESS_ENV, LAB_ADDRESS)
LAB_USER = "lab"
TERM_TIMEOUT = 5.0


class LabError(RuntimeError):
    """The lab could not be provisioned or measured; no trial result exists."""


@dataclass(frozen=True, slots=True)
class WorkerConfig:
    """The private per-trial document ``network`` writes and both lab roles read.

    It lives in the trial's mode-0700 secrets directory because ``settings``,
    ``environment`` and ``redact`` may carry secret values.
    """

    VERSION = 4

    config_path: str
    protocol: str
    protocol_modules: tuple[str, ...]
    seed: int
    repo_root: str
    trial_dir: str
    source: str
    receiver_root: str
    receiver_scratch: str
    timeout_s: float
    network: Mapping[str, Mapping[str, Any]]
    tools: Mapping[str, str]
    settings: Mapping[str, str]
    environment: Mapping[str, str]
    redact: tuple[str, ...]
    protocol_options: Mapping[str, Any]
    files: tuple[Mapping[str, Any], ...]
    arrival_s: tuple[float, ...] = ()

    def to_json(self) -> str:
        return json.dumps({"version": self.VERSION, **asdict(self)}, indent=2, sort_keys=True) + "\n"

    @classmethod
    def load(cls, path: str | Path) -> "WorkerConfig":
        try:
            payload = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise LabError(f"unreadable lab worker config: {error}") from None
        if not isinstance(payload, dict) or payload.pop("version", None) != cls.VERSION:
            raise LabError(f"lab worker config is not version {cls.VERSION}")
        expected = {item.name for item in fields(cls)}
        missing, unknown = expected - payload.keys(), payload.keys() - expected
        if missing or unknown:
            raise LabError(f"lab worker config mismatch: missing {sorted(missing)}, unknown {sorted(unknown)}")
        payload["redact"] = tuple(payload["redact"])
        payload["protocol_modules"] = tuple(payload["protocol_modules"])
        payload["files"] = tuple(payload["files"])
        payload["arrival_s"] = tuple(payload["arrival_s"])
        return cls(**payload)

    def file_entries(self) -> list[FileEntry]:
        """The offered workload as ordered ``FileEntry`` values."""
        return [FileEntry(entry["relative"], Path(entry["path"]), entry["size"], entry["sha256"])
                for entry in self.files]

    def scrub(self, text: str) -> str:
        """``text`` with every declared secret replaced, for anything that reaches a log, result or error."""
        for secret in self.redact:
            text = text.replace(secret, "<redacted>")
        return text


class Receiver(Protocol):
    """A started receiver; ``start`` returns a one-line provenance detail."""

    def start(self, deadline: float) -> str: ...

    def stop(self) -> None: ...


@dataclass(frozen=True, slots=True)
class LabSecrets:
    """Per-trial material an integration generated.

    ``settings`` (file paths and values) reach the receiver and the adapter
    options through the private worker config. ``redact`` lists secret values
    scrubbed from every saved log, error and note. ``environment`` is set only
    around the upload call, for adapters that read credentials by variable name.
    """

    settings: Mapping[str, str] = field(default_factory=dict)
    redact: tuple[str, ...] = ()
    environment: Mapping[str, str] = field(default_factory=dict)


class ToolRunner(Protocol):
    """Run one bounded helper command; raises ``RuntimeError`` with ``description`` on failure."""

    def __call__(self, arguments: Sequence[str], description: str, *,
                 cwd: Path | None = None, env: Mapping[str, str] | None = None) -> None: ...


@dataclass(frozen=True, slots=True)
class PrepareContext:
    """Where an integration may create per-trial secrets (mode 0700, removed after the trial).

    ``python_environment`` is the environment for helper Python processes: its
    ``PYTHONPATH`` reaches ftlbench and every loaded protocol module.
    ``address`` is where the receiver will listen, for secrets that embed it
    (a pinned SSH host key entry); the lab says it explicitly.
    """

    protocol: str
    port: int
    secrets_dir: Path
    tools: Mapping[str, str]
    run: ToolRunner
    python_environment: Mapping[str, str]
    address: str = LAB_ADDRESS


@dataclass(frozen=True, slots=True)
class ReceiverContext:
    """Inputs for starting the real receiver inside the receiver namespace.

    ``root`` is where the receiver must deliver the workload: it starts empty and,
    after the trial, must hold exactly the offered files and nothing else.
    ``scratch`` is an empty private directory on ``root``'s filesystem for the
    receiver's staging and state (so a file can be published into ``root`` by
    rename); it is never verified and is removed after the trial.
    """

    protocol: str
    port: int
    root: Path
    scratch: Path
    settings: Mapping[str, str]
    tools: Mapping[str, str]
    log: Any


@dataclass(frozen=True, slots=True)
class SenderContext:
    """Inputs for the upload adapter's options; candidates never override lab endpoints."""

    protocol: str
    port: int
    receiver_root: Path
    settings: Mapping[str, str]
    options: Mapping[str, Any]


class LabIntegration:
    """Managed-lab support for one protocol family. Subclasses override what they need.

    ``tools`` are executables beyond the lab's own; ``python_modules`` are
    ``(module, what needs it)`` pairs checked before any namespace exists;
    ``version_commands`` are ``(label, argv)`` pairs recorded in the manifest.
    """

    port: int = 0
    tools: tuple[str, ...] = ()
    python_modules: tuple[tuple[str, str], ...] = ()
    version_commands: tuple[tuple[str, tuple[str, ...]], ...] = ()
    caveats: tuple[str, ...] = ()

    def describe(self, protocol: str) -> str:
        """The receiver implementation, recorded as execution provenance."""
        raise NotImplementedError

    def prepare(self, context: PrepareContext) -> LabSecrets:
        return LabSecrets()

    def receiver(self, context: ReceiverContext) -> Receiver:
        raise NotImplementedError

    def adapter_options(self, context: SenderContext) -> dict[str, Any]:
        raise NotImplementedError

    def payload_decoder(self, files: Sequence[str]) -> Callable[[Any], Any]:
        """A fresh goodput decoder for one trial (see :mod:`ftlbench.reporting.goodput`).

        It maps a captured forward ``Segment`` to ``(stream, start, end, file)``,
        or to a list of them when one segment packs several files:
        the byte range of transfer payload it carries, excluding protocol
        overhead where the wire format allows, and the relative path of its
        workload file when the protocol reveals it. ``files`` are the relative
        paths in the order the adapter receives them.
        """
        raise NotImplementedError


class SubprocessReceiver:
    """A receiver that is a real child process (HTTP sink or BSR receive)."""

    def __init__(self, arguments, ready_pattern, log, label):
        self.arguments = arguments
        self.ready_pattern = ready_pattern
        self.log = log
        self.label = label
        self.process = None
        self.ready = threading.Event()
        self.lines = deque(maxlen=40)
        self.pump = None

    def start(self, deadline: float) -> str:
        self.log.line(f"{self.label}: {' '.join(shlex.quote(part) for part in self.arguments)}")
        self.process = subprocess.Popen(
            self.arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self.pump = threading.Thread(target=self._drain, name="receiver-pump", daemon=True)
        self.pump.start()
        remaining = deadline - time.monotonic()
        if not self.ready.wait(max(0.0, remaining)):
            raise LabError(f"{self.label} did not become ready: {self.tail()}")
        if self.process.poll() is not None:
            raise LabError(
                f"{self.label} exited with status {self.process.returncode} before serving: {self.tail()}"
            )
        return self.lines[-1] if self.lines else self.label

    def _drain(self) -> None:
        stream = self.process.stdout
        if stream is None:
            self.ready.set()
            return
        for line in stream:
            text = line.rstrip("\n")
            self.lines.append(text)
            self.log.line(f"{self.label}: {text}")
            if self.ready_pattern in text:
                self.ready.set()
        self.ready.set()

    def tail(self) -> str:
        return " | ".join(list(self.lines)[-8:]) or "no output"

    def stop(self) -> None:
        process = self.process
        if process is None:
            return
        processes.stop(process, term_timeout=TERM_TIMEOUT)
        if self.pump is not None:
            self.pump.join(timeout=2.0)
