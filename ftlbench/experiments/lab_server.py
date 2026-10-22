"""Rootless network lab used by :mod:`ftlbench.experiments.network`.

``network.run_trial`` launches the ``run`` role of this module inside one
``unshare --user --map-root-user --mount --pid --fork --mount-proc --net``
instance.  That process owns the sender's private network namespace; two
nested namespaces hold the emulated link and the receiver, joined by two veth
pairs, so no host interface, route, qdisc, or process outside the trial is
touched::

    sender namespace (worker)   link namespace (child)            receiver namespace (child)
    10.0.0.1/24 veth-snd <--> link-snd ==mirred==> link-rcv <--> veth-rcv 10.0.0.2/24
      |                         |  netem reverse    netem forward |       |
      |-- tcpdump traffic.pcap  |  (egress)         (egress)      |       |-- tcpdump receiver.pcap
      |-- upload adapter                                                  |-- real protocol receiver

The ``link`` role wires its two interfaces together with tc ``mirred``
redirects (no addresses, no bridge, no routing, so the link itself never
transmits) and impairs each direction with netem on its way out.  Both
endpoints are therefore captured before and after the impairment: the sender's
capture records forward frames as sent and reverse frames as received, the
receiver's capture the opposite, and a frame one side sent that the other never
received was lost on the link.  Every namespace disables IPv6 before any lab
interface appears in it, and both endpoints turn ARP off and use permanent
neighbour entries for fixed MAC addresses, so the link carries only the
trial's own traffic.

The ``receiver`` role configures the receiver end of the link, captures it, and
serves the real receiver that the protocol's lab integration provides (see
:mod:`ftlbench.experiments.lab_contract`).  The receiver namespace has no
route off the link, so nothing in the lab is reachable from the host network,
and the SSH credentials are ephemeral keys that exist only for the duration of
one trial.

The SSH server executes commands verbatim with ``/bin/sh -c`` because that is
what real sshd does for ``rsync --server`` and ``scp -t``.  It is therefore
only safe for a trusted experiment: the client in this lab is the project's own
upload adapter.  Keys and passwords live in a private temporary directory that
``network.run_trial`` removes after the trial, and are kept out of the trial
log and result.  FTP is a plaintext protocol, so its ephemeral per-trial
password is nevertheless readable in the retained captures; it
authorises only the receiver of that one trial, which stops when the trial
ends, and it is never a user credential.

The lab worker owns a private mount namespace and is the init process of a
private PID namespace.  The mount namespace holds the fresh ``/proc`` that
util-linux mounts for the PID namespace and keeps it private, so no mount can
propagate back to the host.  Because the worker is that namespace's init, the
kernel kills the receiver namespace and every process started below the worker
as soon as the worker dies, so cancelling a trial cannot leave processes
behind.  The isolated SSH client runs with ``-F /dev/null`` (the adapter turns
``ssh_config`` into ``-F``), so no user or system SSH configuration can change
the client between trials and the lab never touches the host's configuration.

All roles are private interfaces; ``network.run_trial`` is the only supported
entry point.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Mapping
import argparse
import importlib.util
import json
import os
from pathlib import Path
import queue
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback

from ftlbench import processes
from ftlbench.experiments import runner
from ftlbench.experiments.lab_contract import (
    RECEIVER_ADDRESS,
    SENDER_ADDRESS,
    TERM_TIMEOUT,
    LabError,
    WorkerConfig,
    LabIntegration,
    ReceiverContext,
    SenderContext,
)
from ftlbench.experiments.types import FileEntry
from ftlbench.metrics import telemetry_values
from ftlbench import registry
from ftlbench.reporting.capture import CaptureError, link_loss
from ftlbench.reporting.goodput import wire_delivery
from ftlbench.reporting.timeline import PHASE_FIELDS, completion_metrics, deliveries, from_captures

CAPTURE_NAME = "traffic.pcap"
RECEIVER_CAPTURE_NAME = "receiver.pcap"
TIMELINE_NAME = "timeline.json"
SENDER_IFACE = "veth-snd"
RECEIVER_IFACE = "veth-rcv"
LINK_SENDER_IFACE = "link-snd"
LINK_RECEIVER_IFACE = "link-rcv"
# Fixed, locally administered addresses so both endpoints hold permanent
# neighbour entries and never need ARP.
SENDER_MAC = "02:00:00:00:00:01"
RECEIVER_MAC = "02:00:00:00:00:02"
LINK_SENDER_MAC = "02:00:00:00:01:01"
LINK_RECEIVER_MAC = "02:00:00:00:01:02"
PREFIX_LENGTH = 24
# Link fields every managed row carries; None when the captures could not be read.
LINK_FIELDS = (
    "forward_wire_bytes", "reverse_wire_bytes", "forward_frames", "reverse_frames",
    "forward_lost_frames", "reverse_lost_frames", "forward_lost_bytes", "reverse_lost_bytes",
    "forward_duplicate_bytes", "forward_netem_drops", "reverse_netem_drops", "other_frames",
)

_COMMAND_TIMEOUT = 20.0
_READY_TIMEOUT = 30.0
_SHUTDOWN_GRACE = 10.0
_DRAIN_TIMEOUT = 10.0
_DRAIN_SETTLE_S = 0.05
# The lab worker gives the transfer timeout plus this budget to provision,
# capture and verify before it reports an infrastructure failure.
DEADLINE_GRACE_S = 45.0
# network.run_trial waits this much longer before it kills the worker group, so
# the worker normally gets to write its result and flush the capture.
WORKER_KILL_GRACE_S = 90.0
_OFFLOAD_FEATURES = ("tcp-segmentation-offload", "generic-segmentation-offload", "generic-receive-offload")
_BASE_TOOLS = ("unshare", "ip", "tc", "tcpdump", "ethtool", "sh")


class _DeadlineExceeded(Exception):
    """The per-trial activity watchdog fired."""


class _Stop(Exception):
    """The receiver namespace was asked to shut down."""


def integration(protocol: str) -> LabIntegration:
    """The protocol's managed-lab integration."""
    return registry.protocol(protocol).lab


# --------------------------------------------------------------------------
# tool and dependency discovery


def resolve_tools(protocol: str) -> dict[str, str]:
    """Resolve every executable the requested protocol needs, or explain what is missing."""
    required = list(dict.fromkeys((*_BASE_TOOLS, *integration(protocol).tools)))
    missing = [name for name in required if shutil.which(name) is None]
    if missing:
        raise RuntimeError(
            "the network lab needs these executables on PATH for protocol "
            f"{protocol!r}: {', '.join(missing)}"
        )
    tools = {name: shutil.which(name) or "" for name in required}
    tools["python"] = sys.executable
    return tools


def check_protocol_dependencies(protocol: str) -> None:
    """Reject a protocol whose optional receiver library is unavailable, before any namespace work."""
    for module, description in integration(protocol).python_modules:
        try:
            available = importlib.util.find_spec(module) is not None
        except (ImportError, ValueError):
            available = False
        if not available:
            raise RuntimeError(
                f"{module} is required for {description}; install it for the interpreter "
                f"running the trial ({sys.executable})"
            )


# --------------------------------------------------------------------------
# logging and command execution


def _timestamp() -> str:
    now = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + f".{int(now * 1000) % 1000:03d}Z"


class _Log:
    """Append-only trial log shared by the lab worker and the receiver namespace."""

    def __init__(self, path: Path, label: str):
        self.path = Path(path)
        self.label = label

    def line(self, message: str) -> None:
        try:
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(f"{_timestamp()} {self.label} {message}\n")
        except OSError:
            pass


class _ShapingLog:
    """Record of every provisioning/shaping command and its exact output."""

    def __init__(self, path: Path):
        self.path = Path(path)

    def record(self, arguments, returncode: int, output: str) -> None:
        lines = ["$ " + " ".join(shlex.quote(part) for part in arguments), f"exit={returncode}"]
        text = output.strip()
        if text:
            lines.append(text)
        lines.append("")
        try:
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write("\n".join(lines))
        except OSError:
            pass


def _execute(arguments, *, log, shaping, stage, timeout=_COMMAND_TIMEOUT, check=True) -> processes.Completed:
    """Run one provisioning command, logging it and recording its exact output in shaping.log."""
    log.line(f"{stage}: {' '.join(shlex.quote(part) for part in arguments)}")
    completed = processes.run(arguments, stage=stage, timeout=timeout, check=False, error=LabError)
    shaping.record(arguments, completed.returncode, completed.output)
    if check and completed.returncode:
        detail = completed.output.strip()[:processes.DETAIL_LIMIT] or "no output"
        raise LabError(f"{stage} failed with exit status {completed.returncode}: {detail}")
    return completed


def _write_atomic(path: Path, text: str) -> None:
    """Write a trial file atomically so a reader never sees a partial write."""
    temporary = path.with_name(path.name + ".partial")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def _write_json(path: Path, payload) -> None:
    _write_atomic(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


_TCP_SETTINGS = ("tcp_congestion_control", "tcp_rmem", "tcp_wmem")


def _tcp_settings() -> dict[str, str]:
    """Read the TCP settings this namespace actually runs with; the lab tunes none of them."""
    settings = {}
    for name in _TCP_SETTINGS:
        try:
            settings[name] = Path("/proc/sys/net/ipv4", name).read_text(encoding="utf-8").strip()
        except OSError as error:
            settings[name] = f"unreadable: {error}"
    return settings


def _qdisc_state_json(iface: str, *, tools, log, shaping) -> str:
    """tc's own JSON qdisc state, kept beside the trial so the shaped rate can be
    checked against the configured ``rate_Bps``; tc reports netem's rate in bytes
    per second, already in the spec's unit."""
    state = _execute(
        [tools["tc"], "-j", "qdisc", "show", "dev", iface],
        log=log,
        shaping=shaping,
        stage=f"read {iface} qdisc state as JSON",
        check=False,
    )
    return state.output


def _offload_state(text: str) -> dict[str, str]:
    state: dict[str, str] = {}
    for line in text.splitlines():
        if line[:1].isspace():
            continue
        name, separator, value = line.partition(":")
        if separator and name.strip() in _OFFLOAD_FEATURES:
            words = value.split()
            state[name.strip()] = words[0] if words else "unknown"
    return state


def _disable_offloads(iface: str, *, tools, log, shaping) -> str:
    """Disable segmentation/coalescing so shaping and capture lengths stay per-packet."""
    applied = _execute(
        [tools["ethtool"], "-K", iface, "tso", "off", "gso", "off", "gro", "off"],
        log=log,
        shaping=shaping,
        stage=f"disable GSO/TSO/GRO on {iface}",
        check=False,
    )
    readback = _execute(
        [tools["ethtool"], "-k", iface],
        log=log,
        shaping=shaping,
        stage=f"read offload state of {iface}",
        check=False,
    )
    state = _offload_state(readback.output)
    summary = ", ".join(f"{name}={state.get(name, 'not reported')}" for name in _OFFLOAD_FEATURES)
    log.line(f"{iface} offloads: {summary}")
    wrong = [name for name in _OFFLOAD_FEATURES if state.get(name) != "off"]
    if applied.returncode or wrong:
        raise LabError(
            f"could not disable GSO/TSO/GRO on {iface} ({summary}); capture lengths and per-packet "
            f"shaping would be misleading: {applied.output.strip()[:256] or 'ethtool reported no error'}"
        )
    return summary


def netem_arguments(shape, seed: int) -> list[str]:
    """Build the exact netem arguments for one direction.

    The spec states ``rate_Bps`` in bytes per second, while ``netem rate`` is
    given in bits per second, so the value is converted exactly once here.  tc
    holds the rate as whole bytes per second, so the configured byte rate is
    rounded to that granularity and a rate that rounds to zero is refused: tc
    accepts such a qdisc but omits the rate from it, shaping nothing.
    """
    rate = float(shape["rate_Bps"])
    rate_bytes = int(round(rate))
    if rate_bytes < 1:
        raise LabError(
            f"the configured rate {rate:g} B/s is below the one byte per second tc's netem rate can "
            f"hold; tc would accept the qdisc and shape nothing"
        )
    return [
        "limit",
        str(int(shape["queue_packets"])),
        "delay",
        f"{float(shape['latency_ms']):g}ms",
        "rate",
        f"{rate_bytes * 8}bit",
        "loss",
        f"{float(shape['loss_percent']):g}%",
        "seed",
        str(int(seed) % (2**32)),
    ]


def _start_receiver(config: WorkerConfig, log) -> tuple[object, str]:
    protocol = config.protocol
    lab = integration(protocol)
    deadline = time.monotonic() + _READY_TIMEOUT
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


# --------------------------------------------------------------------------
# namespace isolation shared by every role


def _isolate_namespace(log: _Log) -> str:
    """Keep the link silent except for the trial: no IPv6 (autoconfiguration, DAD, MLD, router solicitation).

    Must run in each namespace before any lab interface is created in or moved
    into it, so new interfaces inherit the disabled default. ARP is switched off
    per interface and replaced by permanent neighbour entries.
    """
    root = Path("/proc/sys/net/ipv6/conf")
    if not root.is_dir():
        log.line("IPv6 is not available in this kernel; nothing to disable")
        return "IPv6 unavailable"
    for scope in ("default", "all"):
        path = root / scope / "disable_ipv6"
        try:
            path.write_text("1\n", encoding="ascii")
            value = path.read_text(encoding="ascii").strip()
        except OSError as error:
            raise LabError(f"could not disable IPv6 in the lab namespace ({path}): {error}") from None
        if value != "1":
            raise LabError(f"IPv6 stays enabled in the lab namespace ({path} reads {value!r})")
    return "IPv6 disabled"


def _configure_endpoint(iface: str, address: str, peer_address: str, peer_mac: str, *, tools, log,
                        shaping) -> str:
    """Address one end of the link with ARP off and a permanent neighbour entry for the peer."""
    ip = tools["ip"]
    for arguments, stage in (
        ([ip, "link", "set", "lo", "up"], "bring up loopback"),
        ([ip, "link", "set", iface, "arp", "off"], f"turn ARP off on {iface}"),
        ([ip, "addr", "add", f"{address}/{PREFIX_LENGTH}", "dev", iface], f"address {iface}"),
    ):
        _execute(arguments, log=log, shaping=shaping, stage=stage)
    offloads = _disable_offloads(iface, tools=tools, log=log, shaping=shaping)
    for arguments, stage in (
        ([ip, "link", "set", iface, "up"], f"bring up {iface}"),
        ([ip, "neigh", "replace", peer_address, "lladdr", peer_mac, "dev", iface, "nud", "permanent"],
         f"static neighbour {peer_address} on {iface}"),
    ):
        _execute(arguments, log=log, shaping=shaping, stage=stage)
    return offloads


def _emit(payload: dict) -> None:
    print(json.dumps(payload, sort_keys=True), flush=True)


def _child_role(config_path: str, label: str, serve) -> int:
    """Shared life cycle of a nested namespace role.

    Isolate the namespace, report ``waiting`` so the worker can move
    interfaces in, wait for ``go``, then hand control to ``serve(config, log,
    shaping)``, which reports ``ready`` and answers commands until stdin closes.
    """
    config = _load_config(config_path)
    trial = Path(config.trial_dir)
    log = _Log(trial / "lab.log", label)
    shaping = _ShapingLog(trial / "shaping.log")

    def _stop(signum, frame):
        raise _Stop()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        isolation = _isolate_namespace(log)
        _emit({"event": "waiting"})
        if sys.stdin.readline().strip() != "go":
            raise LabError(f"the lab worker did not start the {label} namespace")
        return serve(config, log, shaping, isolation)
    except _Stop:
        return 0
    except LabError as error:
        log.line(f"{label} setup failed: {error}")
        _emit({"event": "error", "error": str(error)})
        return 1
    except BaseException as error:  # noqa: BLE001 - reported to the lab worker
        log.line(f"{label} crashed:\n" + traceback.format_exc())
        _emit({"event": "error", "error": f"{type(error).__name__}: {error}"})
        return 1


# --------------------------------------------------------------------------
# link namespace role


def _netem_stats(tools, iface: str) -> dict:
    """netem's own counters on one interface: packets sent, drops, and what is still queued."""
    state = processes.run([tools["tc"], "-s", "-j", "qdisc", "show", "dev", iface],
                          stage=f"read {iface} netem counters", timeout=_COMMAND_TIMEOUT, error=LabError)
    try:
        entries = json.loads(state.output)
    except ValueError:
        raise LabError(f"tc reported unreadable counters for {iface}: {state.output[:256]}") from None
    netem = next((entry for entry in entries if entry.get("kind") == "netem"), None)
    if netem is None:
        raise LabError(f"no netem qdisc on {iface}")
    return {key: netem.get(key) for key in ("packets", "bytes", "drops", "qlen", "backlog")}


def _link_configure(config: WorkerConfig, log, shaping) -> tuple[list[str], str]:
    """Wire the two link interfaces together and impair each direction on its way out."""
    tools = config.tools
    tc = tools["tc"]
    offloads = []
    for iface in (LINK_SENDER_IFACE, LINK_RECEIVER_IFACE):
        _execute([tools["ip"], "link", "set", iface, "arp", "off"], log=log, shaping=shaping,
                 stage=f"turn ARP off on {iface}")
        offloads.append(f"{iface}: {_disable_offloads(iface, tools=tools, log=log, shaping=shaping)}")
    commands = []
    # Every frame entering one link interface leaves through the other: a wire
    # with no addresses, bridge or routing, so the link itself never transmits.
    for source, target in ((LINK_SENDER_IFACE, LINK_RECEIVER_IFACE), (LINK_RECEIVER_IFACE, LINK_SENDER_IFACE)):
        for arguments, stage in (
            ([tc, "qdisc", "add", "dev", source, "handle", "ffff:", "ingress"], f"ingress qdisc on {source}"),
            ([tc, "filter", "add", "dev", source, "parent", "ffff:", "matchall", "action", "mirred", "egress",
              "redirect", "dev", target], f"redirect {source} to {target}"),
        ):
            _execute(arguments, log=log, shaping=shaping, stage=stage)
            commands.append(" ".join(arguments))
    for direction, iface in (("forward", LINK_RECEIVER_IFACE), ("reverse", LINK_SENDER_IFACE)):
        arguments = [tc, "qdisc", "add", "dev", iface, "root", "netem",
                     *netem_arguments(config.network[direction], config.seed)]
        _execute(arguments, log=log, shaping=shaping, stage=f"netem {direction} shaping on {iface}")
        commands.append(" ".join(arguments))
        _write_atomic(Path(config.trial_dir) / f"{direction}-qdisc.json",
                      _qdisc_state_json(iface, tools=tools, log=log, shaping=shaping))
    for iface in (LINK_SENDER_IFACE, LINK_RECEIVER_IFACE):
        _execute([tools["ip"], "link", "set", iface, "up"], log=log, shaping=shaping, stage=f"bring up {iface}")
    return commands, "; ".join(offloads)


def _link_drain(tools, log) -> dict:
    """Wait until the link is empty and quiet; report when, with netem's counters at that moment.

    The link counts as drained at a poll that finds netem holding no frame in
    either direction, provided the next poll, ``_DRAIN_SETTLE_S`` later, finds
    no frame entered netem in between. Every frame an endpoint's tap recorded
    before the first of those polls finished had therefore reached netem and
    been delivered or dropped, so ``epoch_s`` (when that poll finished)
    separates resolved frames from ones still in flight, and the counters it
    read count exactly the drops among the resolved frames.
    """
    def entered(stats: dict) -> tuple:
        return tuple(stats.get(key) for key in ("packets", "drops", "qlen"))

    deadline = time.monotonic() + _DRAIN_TIMEOUT
    quiet = None
    while True:
        forward = _netem_stats(tools, LINK_RECEIVER_IFACE)
        reverse = _netem_stats(tools, LINK_SENDER_IFACE)
        finished = time.time()
        empty = not forward.get("qlen") and not reverse.get("qlen")
        if empty and quiet is not None and quiet["entered"] == (entered(forward), entered(reverse)):
            log.line(f"link drained: forward={quiet['forward']} reverse={quiet['reverse']}")
            return {"epoch_s": quiet["epoch_s"], "forward": quiet["forward"], "reverse": quiet["reverse"]}
        quiet = {"epoch_s": finished, "entered": (entered(forward), entered(reverse)),
                 "forward": forward, "reverse": reverse} if empty else None
        if time.monotonic() >= deadline:
            log.line(f"link did not drain within {_DRAIN_TIMEOUT:g} s: forward={forward} reverse={reverse}")
            return {"epoch_s": None, "forward": forward, "reverse": reverse}
        time.sleep(_DRAIN_SETTLE_S)


def _link_serve(config: WorkerConfig, log, shaping, isolation: str) -> int:
    commands, offloads = _link_configure(config, log, shaping)
    _emit({"event": "ready", "detail": f"link namespace ({isolation}, ARP off)", "shaping": commands,
           "offloads": offloads})
    for line in sys.stdin:
        if line.strip() == "drain":
            _emit({"event": "drained", **_link_drain(config.tools, log)})
    return 0


# --------------------------------------------------------------------------
# receiver namespace role


def _receiver_serve(config: WorkerConfig, log, shaping, isolation: str) -> int:
    offloads = _configure_endpoint(RECEIVER_IFACE, RECEIVER_ADDRESS, SENDER_ADDRESS, SENDER_MAC,
                                   tools=config.tools, log=log, shaping=shaping)
    capture = _Capture(config.tools, log, Path(config.trial_dir) / RECEIVER_CAPTURE_NAME, RECEIVER_IFACE)
    receiver = None
    try:
        capture.start()
        receiver, detail = _start_receiver(config, log)
        _emit({"event": "ready", "protocol": config.protocol, "detail": f"{detail} ({isolation}, ARP off)",
               "offloads": offloads, "tcp": _tcp_settings()})
        while sys.stdin.readline():
            pass
    finally:
        # The capture stops first so the receiver's own shutdown traffic, which
        # the sender's capture no longer records either, is left out of both.
        capture.stop()
        if receiver is not None:
            try:
                receiver.stop()
            except Exception as error:  # pragma: no cover - defensive teardown
                log.line(f"receiver shutdown: {error}")
        _emit({"event": "stopped", "capture_notes": capture.notes})
    return 0


# --------------------------------------------------------------------------
# lab worker role


class _ChildChannel:
    """Line protocol between the lab worker and one nested namespace."""

    def __init__(self, process: subprocess.Popen, log: _Log, label: str):
        self.process = process
        self.log = log
        self.label = label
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
                    f"the {self.label} namespace did not report {name!r} within {timeout:g} s: {self.tail()}"
                )
            try:
                event = self.events.get(timeout=remaining)
            except queue.Empty:
                continue
            kind = event.get("event")
            if kind == "exit":
                raise LabError(f"the {self.label} namespace exited before {name!r}: {self.tail()}")
            if kind == "error":
                raise LabError(f"{self.label} setup failed: {event.get('error')}")
            if kind == name:
                return event


class _Namespace:
    """A nested network namespace: a child lab_server role that owns the interfaces moved into it."""

    def __init__(self, role: str, interfaces: tuple[str, ...], config: WorkerConfig, log: _Log,
                 shaping: _ShapingLog):
        self.role = role
        self.interfaces = interfaces
        self.config = config
        self.tools = config.tools
        self.log = log
        self.shaping = shaping
        self.process: subprocess.Popen | None = None
        self.channel: _ChildChannel | None = None
        self.ready: dict = {}
        self.stopped: dict = {}

    def start(self) -> dict:
        arguments = [
            self.tools["unshare"], "--net", self.tools["python"], "-u", "-m",
            "ftlbench.experiments.lab_server", self.role, "--config", self.config.config_path,
        ]
        self.log.line(f"{self.role} namespace: {' '.join(arguments)}")
        self.process = subprocess.Popen(
            arguments,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
            cwd=self.config.repo_root,
            env=dict(os.environ),
        )
        self.channel = _ChildChannel(self.process, self.log, self.role)
        self.channel.start()
        self.channel.await_event("waiting", _READY_TIMEOUT)
        for iface in self.interfaces:
            _execute(
                [self.tools["ip"], "link", "set", iface, "netns", f"/proc/{self.process.pid}/ns/net"],
                log=self.log, shaping=self.shaping, stage=f"move {iface} into the {self.role} namespace",
            )
        self.send("go")
        self.ready = self.channel.await_event("ready", _READY_TIMEOUT)
        self.log.line(f"{self.role} ready: {self.ready.get('detail')}")
        return self.ready

    def running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def send(self, line: str) -> None:
        if self.process is None or self.process.stdin is None:
            raise LabError(f"the {self.role} namespace has no control channel")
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

        processes.stop(process, request=request, grace=_SHUTDOWN_GRACE, term_timeout=TERM_TIMEOUT, group=True)
        if self.channel is not None:
            self.channel.thread.join(timeout=TERM_TIMEOUT)
            while not self.channel.events.empty():
                event = self.channel.events.get_nowait()
                if event.get("event") == "stopped":
                    self.stopped = event
        self.log.line(f"{self.role} namespace exit status {process.returncode}")


class _Link:
    """Both veth pairs and the sender's end: sender <-> link namespace <-> receiver."""

    def __init__(self, config: WorkerConfig, log: _Log, shaping: _ShapingLog):
        self.tools = config.tools
        self.log = log
        self.shaping = shaping
        self.offloads = "unknown"
        self.isolation = "unknown"

    def create(self) -> None:
        self.isolation = _isolate_namespace(self.log)
        ip = self.tools["ip"]
        for arguments, stage in (
            ([ip, "link", "add", SENDER_IFACE, "address", SENDER_MAC, "type", "veth", "peer", "name",
              LINK_SENDER_IFACE, "address", LINK_SENDER_MAC], "create sender veth pair"),
            ([ip, "link", "add", LINK_RECEIVER_IFACE, "address", LINK_RECEIVER_MAC, "type", "veth", "peer",
              "name", RECEIVER_IFACE, "address", RECEIVER_MAC], "create receiver veth pair"),
        ):
            _execute(arguments, log=self.log, shaping=self.shaping, stage=stage)

    def configure_sender(self) -> None:
        self.offloads = _configure_endpoint(SENDER_IFACE, SENDER_ADDRESS, RECEIVER_ADDRESS, RECEIVER_MAC,
                                            tools=self.tools, log=self.log, shaping=self.shaping)
        state = _execute([self.tools["ip"], "-o", "link", "show", SENDER_IFACE], log=self.log,
                         shaping=self.shaping, stage="read link state", check=False)
        for line in state.output.splitlines():
            self.log.line(f"link: {line.strip()}")

    def delete(self) -> None:
        _execute([self.tools["ip"], "link", "del", SENDER_IFACE], log=self.log, shaping=self.shaping,
                 stage=f"delete {SENDER_IFACE}", check=False)


class _Capture:
    """tcpdump on one lab interface, stopped so that it flushes every captured frame."""

    def __init__(self, tools: dict, log: _Log, path: Path, iface: str):
        self.tools = tools
        self.log = log
        self.path = path
        self.iface = iface
        self.process: subprocess.Popen | None = None
        self.lines: deque = deque(maxlen=20)
        self.notes: list[str] = []

    def _tail(self) -> str:
        return " | ".join(self.lines) or "no output"

    def start(self) -> None:
        arguments = [
            self.tools["tcpdump"], "-i", self.iface, "-n", "-s", "0",
            # Ring-buffer block batching (the -B default) can hold a whole
            # short trial inside an unretired block, so capture must be
            # immediate; -U writes each packet out as it is read.
            "--immediate-mode", "-U", "-w", str(self.path),
        ]
        self.log.line(f"capture: {' '.join(shlex.quote(part) for part in arguments)}")
        ready = threading.Event()
        self.process = subprocess.Popen(
            arguments, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, bufsize=1
        )
        stream = self.process.stderr

        def drain():
            for line in stream or ():
                text = line.rstrip("\n")
                self.lines.append(text)
                if "listening on" in text:
                    ready.set()
            ready.set()

        threading.Thread(target=drain, name="capture-stderr", daemon=True).start()
        if not ready.wait(_READY_TIMEOUT) or self.process.poll() is not None:
            raise LabError(f"tcpdump could not capture on {self.iface}: {self._tail()}")
        self.log.line(f"capture started: {self._tail()}")

    def stop(self) -> None:
        process = self.process
        if process is not None:
            # SIGINT lets tcpdump flush its buffer before exiting.
            outcome = processes.stop(process, request=lambda: process.send_signal(signal.SIGINT),
                                     grace=TERM_TIMEOUT, term_timeout=TERM_TIMEOUT)
            if outcome == "killed":
                self.notes.append(f"tcpdump on {self.iface} was killed before it could flush; "
                                  "its capture may be truncated")
        for line in self.lines:
            self.log.line(f"tcpdump {self.iface}: {line}")
            if "dropped by kernel" in line and not line.strip().startswith("0 "):
                self.notes.append(f"capture on {self.iface} reported kernel drops: {line.strip()}")


class _Trial:
    """One real transfer trial: provision link, receiver and capture; transfer; tear down; verify; measure."""

    def __init__(self, config: WorkerConfig, log: _Log, shaping: _ShapingLog):
        self.config = config
        self.log = log
        self.protocol = config.protocol
        self.lab = integration(self.protocol)
        self.trial = Path(config.trial_dir)
        self.source = Path(config.source)
        self.receiver_root = Path(config.receiver_root)
        self.receiver_scratch = Path(config.receiver_scratch)
        self.files = [
            FileEntry(entry["relative"], Path(entry["path"]), entry["size"], entry["sha256"])
            for entry in config.files
        ]
        self.link = _Link(config, log, shaping)
        self.path = _Namespace("link", (LINK_SENDER_IFACE, LINK_RECEIVER_IFACE), config, log, shaping)
        self.receiver = _Namespace("receiver", (RECEIVER_IFACE,), config, log, shaping)
        self.capture = _Capture(config.tools, log, self.trial / CAPTURE_NAME, SENDER_IFACE)
        self.drained: dict = {}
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

    def _provision(self) -> None:
        self._check_receiver()
        self.link.create()
        self.path.start()
        self.receiver.start()
        self.link.configure_sender()
        self.capture.start()
        # Read-only record of the TCP settings each namespace actually runs
        # with, so a reader never has to assume the host defaults carried over.
        _write_json(self.trial / "environment.json",
                    {"sender": _tcp_settings(), "receiver": self.receiver.ready.get("tcp") or {}})

    def _transfer(self) -> None:
        options = {**self.lab.adapter_options(SenderContext(
            protocol=self.protocol,
            port=self.lab.port,
            receiver_root=self.receiver_root,
            settings=self.config.settings,
            options=self.config.protocol_options,
        )), "protocol": self.protocol}
        environment = self.config.environment
        os.environ.update(environment)
        started = time.monotonic()
        self.offered_ns = time.time_ns()
        try:
            outcome = runner.invoke(self.source, self.files, options, float(self.config.timeout_s),
                                    arrival_s=self.config.arrival_s, started=started)
        except _DeadlineExceeded:
            # The activity watchdog is an infrastructure failure, reported by
            # _worker_main; it must not be recorded as a transfer failure with a
            # fabricated transfer duration.  ``elapsed`` still holds the real
            # adapter interval measured in the finally block below.
            raise
        except Exception as error:  # noqa: BLE001 - trial-level failure
            outcome = {"status": "error", "error": f"{type(error).__name__}: {error}"}
        finally:
            for name in environment:
                os.environ.pop(name, None)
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
        for secret in self.config.redact:
            text = text.replace(secret, "<redacted>")
        return text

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

    def _drain(self) -> None:
        if self.path.running() and self.capture.process is not None:
            self.drained = self.path.request("drain", "drained", _DRAIN_TIMEOUT + _COMMAND_TIMEOUT)

    def _teardown(self) -> None:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for name, action in (
            ("link drain", self._drain),
            ("sender capture", self.capture.stop),
            ("receiver namespace", self.receiver.stop),
            ("link namespace", self.path.stop),
            ("veth link", self.link.delete),
        ):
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

    def _measure(self, verified: bool) -> dict:
        """Wire metrics from both captures: attempts, losses, goodput, phases, deliveries and the timeline."""
        empty = {key: None for key in (*PHASE_FIELDS, *LINK_FIELDS)}
        sender_path = self.trial / CAPTURE_NAME
        receiver_path = self.trial / RECEIVER_CAPTURE_NAME
        endpoints = {"sender_ip": SENDER_ADDRESS, "receiver_ip": RECEIVER_ADDRESS}
        delivered_ns = None
        if verified:
            try:
                delivered_ns = self._delivered_ns()
            except OSError as error:
                self.notes.append(f"file delivery times unavailable: {error}")
        completion = completion_metrics(
            None if delivered_ns is None else self._deliveries(delivered_ns, {}, self.offered_ns))
        try:
            loss = link_loss(sender_path, receiver_path, **endpoints, until_epoch_s=self.drained.get("epoch_s"))
            wire = wire_delivery(sender_path, receiver_path, **endpoints,
                                 decoder=self.lab.payload_decoder([entry.relative for entry in self.files]))
            document = from_captures(sender_path, receiver_path, **endpoints, lost=loss, goodput=wire.goodput)
        except (CaptureError, ValueError, OSError) as error:
            self.notes.append(f"wire-byte metrics unavailable: {error}")
            return {**empty, **completion, "timeline": None}
        origin = document["origin_epoch_s"]
        document["deliveries"] = (
            None if delivered_ns is None or origin is None
            else self._deliveries(delivered_ns, wire.first_sent_ns, round(origin * 1_000_000_000))
        )
        drained = self.drained.get("epoch_s") is not None
        values = {**empty, **completion, "forward_duplicate_bytes": wire.duplicate_bytes}
        for direction in ("forward", "reverse"):
            result = loss[direction]
            drops = _mapping_int(self.drained.get(direction), "drops")
            values.update({
                f"{direction}_wire_bytes": result.attempted_bytes,
                f"{direction}_frames": result.attempted_frames,
                f"{direction}_lost_frames": result.lost_frames if drained else None,
                f"{direction}_lost_bytes": result.lost_bytes if drained else None,
                f"{direction}_netem_drops": drops,
            })
            if not drained:
                continue
            if drops is not None and drops != result.lost_frames:
                self.notes.append(
                    f"{direction}: the captures account for {result.lost_frames} lost frame(s) but netem "
                    f"counted {drops} drop(s)"
                )
            if result.unresolved_frames:
                self.notes.append(f"{direction}: {result.unresolved_frames} frame(s) sent after the link "
                                  "drained were still in flight when the captures stopped and are not counted "
                                  "as lost")
            if result.unmatched_arrivals:
                self.notes.append(f"{direction}: {result.unmatched_arrivals} received frame(s) match no sent "
                                  "frame; a capture missed frames, so losses may be undercounted")
        if not drained:
            self.notes.append("the link never drained, so lost frames cannot be told from frames in flight "
                              "and are not reported")
        values["other_frames"] = loss["other_frames"]
        if loss["other_frames"]:
            self.notes.append(f"{loss['other_frames']} captured frame(s) were not sender/receiver IP traffic; "
                              "the lab link is meant to carry nothing else")
        values.update({key: (document["phases"] or {}).get(key) for key in PHASE_FIELDS})
        _write_json(self.trial / TIMELINE_NAME, document)
        values["timeline"] = TIMELINE_NAME
        return values

    def _implementation(self) -> str:
        return (
            f"real {self.protocol} in a rootless userns+netns lab ({SENDER_ADDRESS} <-> link namespace <-> "
            f"{RECEIVER_ADDRESS}); receiver={self.lab.describe(self.protocol)}; tc netem per direction in the "
            "link namespace; tcpdump at both endpoints"
        )

    def run(self) -> dict:
        try:
            self._provision()
            self._transfer()
        finally:
            self._teardown()
            # The receiver has stopped; its scratch never counts, whatever happened.
            self._remove_scratch()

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

        measured = self._measure(verified)
        delivered = sum(entry.size for entry in self.files) if verified else None
        goodput = delivered / self.elapsed if (verified and self.elapsed > 0) else None

        notes = [
            "both endpoints are captured: each direction's wire bytes and frames are what the sending side "
            "transmitted (before emulated loss, retransmissions included); lost frames are sent frames the "
            "other side never received, cross-checked against netem's drop counter",
            *self.notes,
            *self.capture.notes,
            *(self.receiver.stopped.get("capture_notes") or []),
        ]
        notes.extend(f"link: {command}" for command in self.path.ready.get("shaping") or [])
        notes.append(f"{SENDER_IFACE} offloads: {self.link.offloads}")
        notes.append(f"{RECEIVER_IFACE} offloads: {self.receiver.ready.get('offloads') or 'not reported'}")
        notes.append(f"link offloads: {self.path.ready.get('offloads') or 'not reported'}")
        notes.append(
            f"lab link isolation: {self.link.isolation} in every namespace, ARP off with static neighbours"
        )
        notes.append(
            "exact provisioning and shaping commands with their output are in shaping.log; each direction's tc "
            "JSON qdisc state is in forward-qdisc.json and reverse-qdisc.json (tc reports netem rate in B/s), "
            "and both endpoints' TCP settings are in environment.json"
        )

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
            "capture": CAPTURE_NAME,
            "receiver_capture": RECEIVER_CAPTURE_NAME,
            "implementation": self._implementation(),
            **self.telemetry,
            "notes": [self._scrub(note) for note in notes],
        }


def _mapping_int(value, key: str) -> int | None:
    number = value.get(key) if isinstance(value, dict) else None
    return number if isinstance(number, int) and not isinstance(number, bool) else None


def _arm_watchdog(seconds: float) -> None:
    def _expired(signum, frame):
        raise _DeadlineExceeded(f"the lab used its {seconds:.0f} s activity budget")

    signal.signal(signal.SIGALRM, _expired)
    signal.setitimer(signal.ITIMER_REAL, max(1.0, seconds))


def _write_outcome(trial: Path, payload: dict) -> None:
    _write_json(trial / "result.json", payload)


def _load_config(config_path: str) -> WorkerConfig:
    """The trial's worker config, with the experiment's protocol modules loaded in this process."""
    config = WorkerConfig.load(config_path)
    try:
        for module in config.protocol_modules:
            registry.load(module)
    except ValueError as error:
        raise LabError(str(error)) from None
    return config


def _worker_main(config_path: str) -> int:
    config = _load_config(config_path)
    trial = Path(config.trial_dir)
    log = _Log(trial / "lab.log", "lab")
    shaping = _ShapingLog(trial / "shaping.log")
    log.line(
        f"lab start: protocol={config.protocol} seed={config.seed} timeout_s={config.timeout_s} "
        f"forward={config.network['forward']} reverse={config.network['reverse']}"
    )
    _arm_watchdog(float(config.timeout_s) + DEADLINE_GRACE_S)
    try:
        result = _Trial(config, log, shaping).run()
    except _DeadlineExceeded as error:
        message = f"the lab did not finish within its activity budget: {error}"
        log.line(message)
        _write_outcome(trial, {"outcome": "infrastructure_error", "error": message})
        return 1
    except LabError as error:
        log.line(f"lab failed: {error}")
        _write_outcome(trial, {"outcome": "infrastructure_error", "error": str(error)})
        return 1
    except BaseException as error:  # noqa: BLE001 - reported as an infrastructure failure
        log.line("lab crashed:\n" + traceback.format_exc())
        _write_outcome(trial, {"outcome": "infrastructure_error", "error": f"{type(error).__name__}: {error}"})
        return 1
    _write_outcome(trial, {"outcome": "result", "result": result})
    log.line(f"lab result: status={result['status']} verified={result['verified']} error={result['error']}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="role", required=True)
    for role, help_text in (
        ("run", "own the sender namespace and run one trial"),
        ("link", "wire and impair the link in its nested namespace"),
        ("receiver", "serve the receiver in its nested namespace"),
    ):
        command = commands.add_parser(role, help=help_text)
        command.add_argument("--config", required=True, help="private JSON config written by network.run_trial")
    args = parser.parse_args(argv)
    if args.role == "run":
        return _worker_main(args.config)
    if args.role == "link":
        return _child_role(args.config, "link", _link_serve)
    return _child_role(args.config, "receiver", _receiver_serve)


if __name__ == "__main__":
    raise SystemExit(main())
