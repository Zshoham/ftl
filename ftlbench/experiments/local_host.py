"""Local lab host: run a Trial on loopback with real receiver and adapter processes.

This is the second adapter of :class:`ftlbench.experiments.trial.LabHost`.  It
needs no root, no namespaces and no packet-capture tool, so the trial
lifecycle can be exercised anywhere.  It is not a measurement environment:

* The receiver (the protocol's real lab receiver) and the sender (the real
  upload adapter, invoked exactly as the lab invokes it) each run in their own
  child process, joined to the host by the line protocol of
  :mod:`ftlbench.experiments.roles`.
* Those two helper processes are started with ``RECEIVER_ADDRESS_ENV`` set to
  loopback, so ``RECEIVER_ADDRESS`` is loopback in them and in every interpreter
  they launch (a receiver subprocess reads it too): every protocol that binds or
  dials it reaches the local receiver unchanged.  The namespaces lab never sees
  the variable (``roles.python_environment`` strips it).  Per-trial secrets that
  embed the address are made with :func:`prepare`, which hands the integration
  the same address explicitly.  Ports are the protocol's fixed lab port, so two
  local trials of one protocol cannot overlap.
* No link shaping is applied (the experiment's ``network`` settings are
  ignored) and nothing is captured: wire bytes, frames, loss, goodput phases and
  the timeline are absent from the result and the notes say so.  Completion
  metrics, verification and telemetry are real.

The helper roles are private: ``python -m ftlbench.experiments.local_host
receiver|sender --config PATH``.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Mapping

from ftlbench import registry
from ftlbench.experiments import roles
from ftlbench.experiments.lab_contract import (
    RECEIVER_ADDRESS_ENV, LabSecrets, PrepareContext, ToolRunner, WorkerConfig,
)
from ftlbench.experiments.roles import RoleProcess, emit, prepare_adapter, start_receiver, wait_for_stdin_close
from ftlbench.experiments.trial import Log, Observation
from ftlbench.metrics import TELEMETRY_PREFIX, telemetry_values

LOOPBACK_ADDRESS = "127.0.0.1"
# The adapter enforces the transfer timeout itself; this is the slack for it to report.
_TRANSFER_SLACK_S = 30.0


def prepare(protocol: str, secrets_dir: Path, tools: Mapping[str, str], run: ToolRunner,
            repo_root: str | Path) -> LabSecrets:
    """The protocol's per-trial secrets for a local host: ``lab.prepare`` told the receiver is on loopback."""
    lab = registry.protocol(protocol).lab
    return lab.prepare(PrepareContext(
        protocol=protocol,
        port=lab.port,
        secrets_dir=secrets_dir,
        tools=tools,
        run=run,
        python_environment=roles.python_environment(repo_root),
        address=LOOPBACK_ADDRESS,
    ))


class LocalHost:
    """Hosts a trial in two child processes on loopback; see the module docstring for what it leaves out."""

    def __init__(self, config: WorkerConfig, log: Log):
        roles.load_protocols(config)
        self.config = config
        self.log = log
        self.receiver = RoleProcess("receiver", "process", log)
        self.sender = RoleProcess("sender", "process", log)

    def _spawn(self, role: RoleProcess) -> dict:
        config = self.config
        environment = roles.python_environment(config.repo_root)
        environment["PYTHONUNBUFFERED"] = "1"
        environment[RECEIVER_ADDRESS_ENV] = LOOPBACK_ADDRESS
        role.spawn(
            [config.tools["python"], "-u", "-m", "ftlbench.experiments.local_host", role.role,
             "--config", config.config_path],
            cwd=config.repo_root, env=environment,
        )
        role.ready = role.channel.await_event("ready", roles.READY_TIMEOUT)
        self.log.line(f"{role.role} ready: {role.ready.get('detail')}")
        return role.ready

    def provision(self) -> None:
        # The roles read the trial's worker config; it may hold secrets, so it is private.
        path = Path(self.config.config_path)
        path.write_text(self.config.to_json(), encoding="utf-8")
        os.chmod(path, 0o600)
        self._spawn(self.receiver)
        self._spawn(self.sender)

    def prepare_transfer(self) -> None:
        self.sender.request(json.dumps({"command": "prepare"}), "prepared", roles.READY_TIMEOUT)

    def transfer(self, *, started: float):
        command = json.dumps({"command": "transfer", "started": started})
        event = self.sender.request(command, "transferred", float(self.config.timeout_s) + _TRANSFER_SLACK_S)
        return event["outcome"]

    def teardown_steps(self):
        return (("sender process", self.sender.stop), ("receiver process", self.receiver.stop))

    def observe(self) -> Observation:
        lab = registry.protocol(self.config.protocol).lab
        return Observation(
            implementation=(
                f"real {self.config.protocol} on the local host (loopback, {LOOPBACK_ADDRESS}); "
                f"receiver={lab.describe(self.config.protocol)}; no link shaping, no packet capture"
            ),
            notes=[
                "local host: the receiver and the upload adapter ran as real processes over loopback; no link "
                "shaping was applied and nothing was captured, so wire bytes, frames, loss, goodput phases and "
                "the timeline are absent",
            ],
        )


def _receiver_serve(config: WorkerConfig, log: Log) -> int:
    receiver, detail = start_receiver(config, log)
    try:
        emit({"event": "ready", "protocol": config.protocol, "detail": f"{detail} (loopback)"})
        wait_for_stdin_close()
    finally:
        receiver.stop()
    return 0


def _wire_outcome(config: WorkerConfig, outcome: Mapping) -> dict:
    """The runner outcome as plain JSON: only the declared telemetry survives, as numbers."""
    declared = telemetry_values(registry.protocol(config.protocol).metrics, outcome.get("candidate_metrics"))
    return {
        "status": outcome.get("status"),
        "error": outcome.get("error"),
        "candidate_metrics": {key[len(TELEMETRY_PREFIX):]: value for key, value in declared.items()},
    }


def _sender_serve(config: WorkerConfig, log: Log) -> int:
    emit({"event": "ready", "protocol": config.protocol, "detail": "upload adapter"})
    invoke = None
    for line in sys.stdin:
        if not line.startswith("{"):
            break
        command = json.loads(line)
        if command["command"] == "prepare":
            invoke = prepare_adapter(config)
            emit({"event": "prepared"})
            continue
        try:
            outcome = _wire_outcome(config, invoke(command["started"]))
        except Exception as error:  # noqa: BLE001 - a trial-level failure, not a lab failure
            outcome = {"status": "error", "error": f"{type(error).__name__}: {error}"}
        emit({"event": "transferred", "outcome": outcome})
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="role", required=True)
    for role, help_text in (
        ("receiver", "serve the protocol's real receiver"),
        ("sender", "run the upload adapter on request"),
    ):
        command = commands.add_parser(role, help=help_text)
        command.add_argument("--config", required=True, help="private JSON config written by the local host")
    args = parser.parse_args(argv)
    return roles.run_role(args.config, args.role, _receiver_serve if args.role == "receiver" else _sender_serve)


if __name__ == "__main__":
    raise SystemExit(main())
