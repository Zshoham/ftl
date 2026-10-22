"""Run one real upload trial inside a rootless Linux network lab.

``run_trial`` gives each trial its own user and network namespaces, a link
namespace between sender and receiver with directional ``tc netem`` shaping, a
real protocol receiver, and a packet capture at each endpoint.  Nothing outside
the trial is touched: the lab never configures a host interface, route, or
qdisc, and the receiver namespace has no path off the link.

Topology and measurement points::

    sender namespace          link namespace                         receiver namespace
    10.0.0.1 veth-snd <--> link-snd ==mirred==> link-rcv <--> veth-rcv 10.0.0.2
      tcpdump traffic.pcap     netem reverse       netem forward        tcpdump receiver.pcap

Each endpoint's capture sees what that side transmits before the link impairs
it and what arrives after, so ``forward_wire_bytes``/``forward_frames`` are what
the sender transmitted (retransmissions included), ``reverse_*`` what the
receiver transmitted, and ``*_lost_frames`` the frames one side sent that the
other never received (matched frame by frame by
:func:`ftlbench.reporting.capture.link_loss`).  Before the captures stop, the
link is drained until netem holds nothing in either direction; frames sent after
that are left unresolved rather than counted as lost, and netem's own drop
counters (``*_netem_drops``) are recorded as a cross-check.  netem drops lost
frames at enqueue, before any tap after it, which is why loss can only be
measured from both ends.  GSO/TSO/GRO are disabled on every lab interface so
that frame lengths and per-packet shaping are not distorted by coalescing, and
the lab refuses to continue when the kernel will not report them as off.

The link carries only the trial: every namespace disables IPv6 before a lab
interface appears in it, the endpoints turn ARP off and hold permanent
neighbour entries for fixed MAC addresses, and the link interfaces have no
addresses.  ``other_frames`` counts any captured frame that is not
sender/receiver IP traffic and is expected to be zero.

Each direction's tc JSON qdisc state is kept in the trial as
``forward-qdisc.json`` and ``reverse-qdisc.json`` so the rate actually applied
can be checked against the configured ``rate_Bps`` (tc reports netem's rate in
bytes per second), and ``environment.json`` records the TCP settings both
endpoints ran with.

Secrets: each protocol's lab integration generates its credentials per trial in
a private temporary directory that is removed after the trial, and every
declared secret is kept out of the trial logs and the returned result.  A
plaintext protocol such as FTP still exposes its ephemeral per-trial password in the raw
captures retained with the trial, as are the payload bytes it
uploads.  That password authorises nothing beyond the receiver of that one
trial, which stops when the trial ends; it is never a user credential.

The lab SSH server executes the client's real ``rsync``/``scp`` command lines,
so it is only appropriate for this trusted experiment, never as a general
service.  The worker runs in a private mount namespace and is the init process
of a private PID namespace, which is what lets it mount the namespace's own
``/proc`` and guarantees that killing the worker also kills the receiver and
everything it started.  The isolated SSH client is pinned to ``-F /dev/null``,
so the host's SSH configuration cannot change a trial.

Infrastructure failures (missing tools or libraries, namespace or shaping
failures, capture failures) raise ``RuntimeError``; a transfer that failed or
did not verify is returned with ``status='error'`` instead.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile
import time

from ftlbench import processes, registry
from ftlbench.experiments import lab_server
from ftlbench.experiments.document import Candidate, Experiment
from ftlbench.experiments.lab_contract import LabSecrets, PrepareContext, WorkerConfig
from ftlbench.experiments.types import Files

_REPO_ROOT = Path(__file__).resolve().parents[2]


def run_trial(experiment: Experiment, candidate: Candidate, source: Path, files: Files, output: Path,
              seed: int) -> dict:
    """Run one real transfer of ``files`` to a cold receiver and measure it.

    ``output`` must be an already created trial directory.  The receiver is
    provisioned inside the trial directory and the capture is written as
    ``traffic.pcap`` there.  Returns the trial result described in the project
    contract; raises ``RuntimeError`` when the lab itself cannot run.
    """
    protocol = candidate.protocol
    lab = lab_server.integration(protocol)
    protocol_options = dict(candidate.settings)
    network = {direction: dict(link) for direction, link in experiment.network.items()}
    timeout_s = float(experiment.timeout_s)
    trial = Path(output)
    if not trial.is_dir():
        raise ValueError("output must be an existing trial directory")
    trial = trial.resolve()
    source_path = Path(source)
    if not source_path.is_dir():
        raise ValueError("source must be an existing directory")
    entries = list(files)
    seed_value = int(seed)

    tools = lab_server.resolve_tools(protocol)
    lab_server.check_protocol_dependencies(protocol)

    secrets_dir = Path(tempfile.mkdtemp(prefix="ftlbench-lab-"))
    os.chmod(secrets_dir, 0o700)
    prepared = LabSecrets()
    try:
        prepared = lab.prepare(PrepareContext(
            protocol=protocol,
            port=lab.port,
            secrets_dir=secrets_dir,
            tools=tools,
            run=_tool_runner(trial),
            python_environment=_python_environment(),
        ))
        config_path = secrets_dir / "lab-config.json"
        config = WorkerConfig(
            config_path=str(config_path),
            protocol=protocol,
            protocol_modules=experiment.protocol_modules,
            seed=seed_value,
            repo_root=str(_REPO_ROOT),
            trial_dir=str(trial),
            source=str(source_path),
            receiver_root=str(trial / "receiver"),
            receiver_scratch=str(trial / "receiver-scratch"),
            timeout_s=timeout_s,
            network=network,
            tools=tools,
            settings=dict(prepared.settings),
            environment=dict(prepared.environment),
            redact=tuple(prepared.redact),
            protocol_options=protocol_options,
            files=tuple(
                {"relative": entry.relative, "path": str(entry.path), "size": entry.size, "sha256": entry.sha256}
                for entry in entries
            ),
            arrival_s=experiment.arrival_times if experiment.arrivals is not None else (),
        )
        config_path.write_text(config.to_json(), encoding="utf-8")
        os.chmod(config_path, 0o600)
        result = _run_worker(tools, trial, config_path, timeout_s)
    except RuntimeError as error:
        raise RuntimeError(_redact(str(error), secrets_dir, prepared.redact)) from None
    finally:
        shutil.rmtree(secrets_dir, ignore_errors=True)

    _check_capture(trial)
    if isinstance(result.get("error"), str):
        result["error"] = _redact(result["error"], secrets_dir, prepared.redact)
    if isinstance(result.get("notes"), list):
        result["notes"] = [_redact(str(note), secrets_dir, prepared.redact) for note in result["notes"]]
    return result


# --------------------------------------------------------------------------
# per-trial secrets


def _tool_runner(trial: Path):
    """Bounded helper-command runner handed to integrations; defaults to the trial directory."""

    def run(arguments, description: str, *, cwd: Path | None = None, env=None) -> None:
        processes.run(arguments, stage=description, timeout=60, cwd=trial if cwd is None else cwd, env=env)

    return run


def _python_environment() -> dict:
    """Environment that keeps this checkout and path-loaded protocol modules importable for helper interpreters."""
    environment = dict(os.environ)
    existing = environment.get("PYTHONPATH", "")
    environment["PYTHONPATH"] = os.pathsep.join(
        part for part in (str(_REPO_ROOT), *registry.search_path(), existing) if part
    )
    return environment


# --------------------------------------------------------------------------
# lab worker


def _run_worker(tools: dict, trial: Path, config_path: Path, timeout_s: float) -> dict:
    log_path = trial / "lab.log"
    environment = _python_environment()
    environment["PYTHONUNBUFFERED"] = "1"
    arguments = [
        tools["unshare"],
        "--user",
        "--map-root-user",
        # A private mount namespace holds the fresh /proc mounted below, so
        # nothing can propagate back to the host mounts.
        "--mount",
        "--propagation",
        "private",
        # The worker becomes the init process of a private PID namespace.  That
        # is what makes the namespace-local /proc below meaningful, and it lets
        # the kernel kill the receiver namespace and every process beneath the
        # worker as soon as the worker dies, however it dies.
        "--pid",
        "--fork",
        "--mount-proc",
        "--net",
        tools["python"],
        "-u",
        "-m",
        "ftlbench.experiments.lab_server",
        "run",
        "--config",
        str(config_path),
    ]
    deadline = time.monotonic() + timeout_s + lab_server.WORKER_KILL_GRACE_S
    with log_path.open("a", encoding="utf-8") as stream:
        stream.write(f"$ {' '.join(shlex.quote(part) for part in arguments)}\n")
        stream.flush()
        try:
            process = subprocess.Popen(
                arguments,
                stdin=subprocess.DEVNULL,
                stdout=stream,
                stderr=subprocess.STDOUT,
                cwd=str(_REPO_ROOT),
                env=environment,
                start_new_session=True,
            )
        except OSError as error:
            raise RuntimeError(f"could not start the network lab: {error}") from None
        try:
            returncode = process.wait(timeout=max(1.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            _kill_worker(process)
            raise RuntimeError(
                f"the network lab did not finish within {timeout_s:g} s plus its grace budget; "
                f"see {trial / 'lab.log'}"
            ) from None
        except BaseException:
            # Cancellation and any other exceptional exit must not leave the
            # trial's processes running: the caller deletes the secrets this
            # worker was started with as soon as this call returns.
            _kill_worker(process)
            raise
    return _outcome(trial, returncode)


def _kill_worker(process: subprocess.Popen) -> None:
    """Kill the worker and the private PID namespace it owns, then reap it.

    The worker is the init process of a private PID namespace, so its death
    makes the kernel kill the receiver namespace and every process started
    below it.  SIGKILL is used directly because an init process does not
    receive SIGTERM sent from an ancestor namespace; a wedged process is left
    unreaped after 10 s rather than blocking the caller that is cancelling.
    """
    processes.kill(process, reap_timeout=10.0)


def _outcome(trial: Path, returncode: int) -> dict:
    path = trial / "result.json"
    if not path.is_file():
        raise RuntimeError(
            f"the network lab produced no result (exit status {returncode}); {_log_tail(trial / 'lab.log')}"
        )
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise RuntimeError(f"the network lab wrote an unreadable result: {error}") from None
    if not isinstance(payload, dict):
        raise RuntimeError(f"the network lab wrote an invalid result; {_log_tail(trial / 'lab.log')}")
    if payload.get("outcome") == "infrastructure_error":
        raise RuntimeError(f"{payload.get('error')}; {_log_tail(trial / 'lab.log')}")
    result = payload.get("result")
    if not isinstance(result, dict) or result.get("status") not in ("ok", "error"):
        raise RuntimeError(f"the network lab reported an invalid trial result; {_log_tail(trial / 'lab.log')}")
    required = ("elapsed_s", "verified", "error", "delivered_bytes", "goodput_Bps",
                *lab_server.LINK_FIELDS, "capture", "receiver_capture", "implementation")
    missing = [key for key in required if key not in result]
    if missing:
        raise RuntimeError(f"the network lab result is missing {', '.join(missing)}")
    if result["capture"] != lab_server.CAPTURE_NAME:
        raise RuntimeError(
            f"the network lab reported capture {result['capture']!r} instead of {lab_server.CAPTURE_NAME!r}"
        )
    return result


def _check_capture(trial: Path) -> None:
    capture = trial / lab_server.CAPTURE_NAME
    if not capture.is_file():
        raise RuntimeError(f"the network lab did not write {capture.name} in {trial}")
    if capture.stat().st_size == 0:
        raise RuntimeError(f"the network lab wrote an empty {capture.name} in {trial}")


def _log_tail(path: Path, lines: int = 6) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return "no lab log"
    return "lab log tail: " + " | ".join(text[-lines:])


def _redact(text: str, secrets_dir: Path, secrets) -> str:
    text = text.replace(str(secrets_dir), "<secrets-dir>")
    for secret in secrets:
        if secret:
            text = text.replace(secret, "<redacted>")
    return text
