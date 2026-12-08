"""Helper processes of a lab host and what they run.

A host keeps its receiver, and for the local host its sender too, in child
*role* processes that speak a line protocol: the child prints JSON ``event``
lines, the host answers with commands on the child's stdin, and closing stdin
asks the role to stop.  :class:`RoleProcess` is the host's end of that channel;
:func:`run_role` is the child's life cycle; :func:`start_receiver` and
:func:`prepare_adapter` are what the namespaces and local hosts share: the real
receiver of the protocol's lab integration and the upload adapter's invocation.
"""
from __future__ import annotations

from collections import deque
import json
import os
from pathlib import Path
import queue
import signal
import subprocess
import sys
import threading
import time
import traceback
from typing import Any, Callable, Mapping, Sequence

from ftlbench import processes, registry
from ftlbench.experiments import runner
from ftlbench.experiments.lab_contract import (
    RECEIVER_ADDRESS_ENV,
    TERM_TIMEOUT,
    LabError,
    ReceiverContext,
    SenderContext,
    WorkerConfig,
)
from ftlbench.experiments.trial import Log

READY_TIMEOUT = 30.0
SHUTDOWN_GRACE = 10.0


class Stop(BaseException):
    """A role was asked to shut down; deliberately not an ``Exception`` so no trial-level handler absorbs it."""


def python_environment(repo_root: str | Path) -> dict:
    """Environment that keeps this checkout and path-loaded protocol modules importable for helper interpreters.

    It pins the receiver address to the lab's: the local host alone sets
    ``RECEIVER_ADDRESS_ENV``, on the environment it hands its own children.
    """
    environment = dict(os.environ)
    environment.pop(RECEIVER_ADDRESS_ENV, None)
    existing = environment.get("PYTHONPATH", "")
    environment["PYTHONPATH"] = os.pathsep.join(
        part for part in (str(repo_root), *registry.search_path(), existing) if part
    )
    return environment


def emit(payload: dict) -> None:
    print(json.dumps(payload, sort_keys=True), flush=True)


def load_protocols(config: WorkerConfig) -> None:
    """Load the experiment's protocol modules into this process."""
    try:
        for module in config.protocol_modules:
            registry.load(module)
    except ValueError as error:
        raise LabError(str(error)) from None


def load_config(config_path: str) -> WorkerConfig:
    """The trial's worker config, with the experiment's protocol modules loaded in this process."""
    config = WorkerConfig.load(config_path)
    load_protocols(config)
    return config


def run_role(config_path: str, label: str, serve: Callable[[WorkerConfig, Log], int]) -> int:
    """Shared life cycle of a child role: load the config, then hand control to ``serve(config, log)``.

    ``serve`` reports ``ready`` and answers commands until stdin closes.  SIGTERM
    and SIGINT end it quietly; a failure is reported as an ``error`` event.
    """
    config = load_config(config_path)
    log = Log(Path(config.trial_dir) / "lab.log", label)

    def _stop(signum, frame):
        raise Stop()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        return serve(config, log)
    except Stop:
        return 0
    except LabError as error:
        message = config.scrub(str(error))
        log.line(f"{label} setup failed: {message}")
        emit({"event": "error", "error": message})
        return 1
    except BaseException as error:  # noqa: BLE001 - reported to the lab worker
        log.line(f"{label} crashed:\n" + config.scrub(traceback.format_exc()))
        emit({"event": "error", "error": config.scrub(f"{type(error).__name__}: {error}")})
        return 1


def start_receiver(config: WorkerConfig, log) -> tuple[object, str]:
    """Start the protocol's real receiver delivering into the config's receiver root."""
    protocol = config.protocol
    lab = registry.protocol(protocol).lab
    deadline = time.monotonic() + READY_TIMEOUT
    receiver = lab.receiver(ReceiverContext(
        protocol=protocol,
        port=lab.port,
        root=Path(config.receiver_root),
        scratch=Path(config.receiver_scratch),
        settings=config.settings,
        tools=config.tools,
        log=log,
    ))
    try:
        detail = receiver.start(deadline)
    except BaseException:
        receiver.stop()
        raise
    return receiver, detail


def prepare_adapter(config: WorkerConfig) -> Callable[[float], Mapping[str, Any]]:
    """Build the upload adapter's invocation for the config's workload; the returned callable runs it.

    Building (the lab integration's endpoint options, the offered entries) can
    fail, which is a lab failure; only running the callable is the transfer.  It
    takes the monotonic origin of the arrival schedule and the deadline and
    returns the runner outcome.  The candidate's secret environment is set only
    around the call.
    """
    lab = registry.protocol(config.protocol).lab
    options = {**lab.adapter_options(SenderContext(
        protocol=config.protocol,
        port=lab.port,
        receiver_root=Path(config.receiver_root),
        settings=config.settings,
        options=config.protocol_options,
    )), "protocol": config.protocol}
    entries = config.file_entries()

    def invoke(started: float) -> Mapping[str, Any]:
        os.environ.update(config.environment)
        try:
            return runner.invoke(Path(config.source), entries, options, float(config.timeout_s),
                                 arrival_s=config.arrival_s, started=started)
        finally:
            for name in config.environment:
                os.environ.pop(name, None)

    return invoke


class ChildChannel:
    """Line protocol between a host and one role process."""

    def __init__(self, process: subprocess.Popen, log: Log, label: str, noun: str):
        self.process = process
        self.log = log
        self.label = label
        self.noun = noun
        self.events: queue.Queue = queue.Queue()
        self.lines: deque = deque(maxlen=60)
        self.thread = threading.Thread(target=self._pump, name=f"{label}-output", daemon=True)

    def start(self) -> None:
        self.thread.start()

    def _pump(self) -> None:
        stream = self.process.stdout
        if stream is not None:
            for line in stream:
                text = line.rstrip("\n")
                self.lines.append(text)
                payload = None
                if text.startswith("{"):
                    try:
                        candidate = json.loads(text)
                    except ValueError:
                        candidate = None
                    if isinstance(candidate, dict) and "event" in candidate:
                        payload = candidate
                if payload is None:
                    self.log.line(f"{self.label}: {text}")
                else:
                    self.events.put(payload)
        returncode = self.process.wait()
        self.events.put({"event": "exit", "returncode": returncode})

    def tail(self, count: int = 10) -> str:
        return " | ".join(list(self.lines)[-count:]) or "no output"

    def await_event(self, name: str, timeout: float) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LabError(
                    f"the {self.label} {self.noun} did not report {name!r} within {timeout:g} s: {self.tail()}"
                )
            try:
                event = self.events.get(timeout=remaining)
            except queue.Empty:
                continue
            kind = event.get("event")
            if kind == "exit":
                raise LabError(f"the {self.label} {self.noun} exited before {name!r}: {self.tail()}")
            if kind == "error":
                raise LabError(f"{self.label} setup failed: {event.get('error')}")
            if kind == name:
                return event


class RoleProcess:
    """The host's end of one role process: a child ``python -m`` module that serves commands over its pipes."""

    def __init__(self, role: str, noun: str, log: Log):
        self.role = role
        self.noun = noun
        self.log = log
        self.process: subprocess.Popen | None = None
        self.channel: ChildChannel | None = None
        self.ready: dict = {}
        self.stopped: dict = {}

    def spawn(self, arguments: Sequence[str], *, cwd: str, env: Mapping[str, str]) -> None:
        self.log.line(f"{self.role} {self.noun}: {' '.join(arguments)}")
        self.process = subprocess.Popen(
            list(arguments),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
            cwd=cwd,
            env=dict(env),
        )
        self.channel = ChildChannel(self.process, self.log, self.role, self.noun)
        self.channel.start()

    def running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def send(self, line: str) -> None:
        if self.process is None or self.process.stdin is None:
            raise LabError(f"the {self.role} {self.noun} has no control channel")
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()

    def request(self, command: str, event: str, timeout: float) -> dict:
        assert self.channel is not None
        self.send(command)
        return self.channel.await_event(event, timeout)

    def stop(self) -> None:
        process = self.process
        if process is None:
            return

        def request() -> None:
            if process.stdin is not None:
                process.stdin.write("stop\n")
                process.stdin.flush()
                process.stdin.close()

        outcome = processes.stop(process, request=request, grace=SHUTDOWN_GRACE, term_timeout=TERM_TIMEOUT,
                                 group=True)
        failure = None
        if self.channel is not None:
            self.channel.thread.join(timeout=TERM_TIMEOUT)
            while not self.channel.events.empty():
                event = self.channel.events.get_nowait()
                if event.get("event") == "stopped":
                    self.stopped = event
                elif event.get("event") == "error":
                    failure = event.get("error")
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                stream.close()
        self.log.line(f"{self.role} {self.noun} exit status {process.returncode} ({outcome})")
        what = f"the {self.role} {self.noun}"
        if failure is not None:
            raise LabError(f"{what} failed while shutting down: {failure}")
        if outcome in ("terminated", "killed"):
            raise LabError(f"{what} did not stop when asked and was {outcome}")
        if process.returncode != 0:
            raise LabError(f"{what} exited with status {process.returncode}")


def wait_for_stdin_close() -> None:
    """Serve until the host closes this role's stdin."""
    while sys.stdin.readline():
        pass
