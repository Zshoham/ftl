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

The trial lifecycle itself (ordering, failure phases, verification, deadline,
completion metrics) lives in :mod:`ftlbench.experiments.trial`; this module is
its namespaces host (:class:`_NamespacesHost`) and the roles that host runs.

All roles are private interfaces; ``network.run_trial`` is the only supported
entry point.
"""
from __future__ import annotations

from collections import deque
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import traceback

from ftlbench import processes
from ftlbench.experiments import roles
from ftlbench.experiments.lab_contract import (
    LAB_ADDRESS,
    RECEIVER_ADDRESS,
    RECEIVER_ADDRESS_ENV,
    SENDER_ADDRESS,
    TERM_TIMEOUT,
    LabError,
    WorkerConfig,
    LabIntegration,
)
from ftlbench.experiments.roles import RoleProcess, emit, prepare_adapter, start_receiver
from ftlbench.experiments.trial import DeadlineExceeded, Log, Observation, Trial, write_atomic, write_json
from ftlbench import registry
from ftlbench.reporting.capture import CaptureError, link_loss
from ftlbench.reporting.goodput import wire_delivery
from ftlbench.reporting.timeline import PHASE_FIELDS, from_captures

CAPTURE_NAME = "traffic.pcap"
RECEIVER_CAPTURE_NAME = "receiver.pcap"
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

_COMMAND_TIMEOUT = 20.0
_DRAIN_TIMEOUT = 10.0
_DRAIN_SETTLE_S = 0.05
# network.run_trial waits this much longer than the trial's own deadline before
# it kills the worker group, so the worker normally gets to write its result and
# flush the capture.
WORKER_KILL_GRACE_S = 90.0
_OFFLOAD_FEATURES = ("tcp-segmentation-offload", "generic-segmentation-offload", "generic-receive-offload")
_BASE_TOOLS = ("unshare", "ip", "tc", "tcpdump", "ethtool", "sh")


def integration(protocol: str) -> LabIntegration:
    """The protocol's managed-lab integration."""
    return registry.protocol(protocol).lab


# --------------------------------------------------------------------------
# tool and dependency discovery


def resolve_tools(protocol: str) -> dict[str, str]:
    """Resolve every executable the requested protocol needs, or explain what is missing.

    Also refuses to go on when the environment moved ``RECEIVER_ADDRESS`` off the lab's address:
    that variable belongs to the local host's children, and a namespaces trial that saw it would
    prepare secrets for an endpoint the receiver does not listen on.
    """
    if RECEIVER_ADDRESS != LAB_ADDRESS:
        raise RuntimeError(
            f"{RECEIVER_ADDRESS_ENV} is set to {RECEIVER_ADDRESS!r}, but the network lab's receiver is "
            f"always {LAB_ADDRESS}; unset it before running trials in the lab"
        )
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


# --------------------------------------------------------------------------
# namespace isolation shared by every role


def _isolate_namespace(log: Log) -> str:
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


def _child_role(config_path: str, label: str, serve) -> int:
    """Shared life cycle of a nested namespace role.

    Isolate the namespace, report ``waiting`` so the worker can move
    interfaces in, wait for ``go``, then hand control to ``serve(config, log,
    shaping, isolation)``, which reports ``ready`` and answers commands until
    stdin closes.
    """

    def namespaced(config: WorkerConfig, log: Log) -> int:
        shaping = _ShapingLog(Path(config.trial_dir) / "shaping.log")
        isolation = _isolate_namespace(log)
        emit({"event": "waiting"})
        if sys.stdin.readline().strip() != "go":
            raise LabError(f"the lab worker did not start the {label} namespace")
        return serve(config, log, shaping, isolation)

    return roles.run_role(config_path, label, namespaced)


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
        write_atomic(Path(config.trial_dir) / f"{direction}-qdisc.json",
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
    emit({"event": "ready", "detail": f"link namespace ({isolation}, ARP off)", "shaping": commands,
           "offloads": offloads})
    for line in sys.stdin:
        if line.strip() == "drain":
            emit({"event": "drained", **_link_drain(config.tools, log)})
    return 0


# --------------------------------------------------------------------------
# receiver namespace role


def _receiver_serve(config: WorkerConfig, log, shaping, isolation: str) -> int:
    offloads = _configure_endpoint(RECEIVER_IFACE, LAB_ADDRESS, SENDER_ADDRESS, SENDER_MAC,
                                   tools=config.tools, log=log, shaping=shaping)
    capture = _Capture(config.tools, log, Path(config.trial_dir) / RECEIVER_CAPTURE_NAME, RECEIVER_IFACE)
    receiver = None
    try:
        capture.start()
        receiver, detail = start_receiver(config, log)
        emit({"event": "ready", "protocol": config.protocol, "detail": f"{detail} ({isolation}, ARP off)",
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
        emit({"event": "stopped", "capture_notes": capture.notes})
    return 0


# --------------------------------------------------------------------------
# lab worker role


class _Namespace(RoleProcess):
    """A nested network namespace: a child lab_server role that owns the interfaces moved into it."""

    def __init__(self, role: str, interfaces: tuple[str, ...], config: WorkerConfig, log: Log,
                 shaping: _ShapingLog):
        super().__init__(role, "namespace", log)
        self.interfaces = interfaces
        self.config = config
        self.tools = config.tools
        self.shaping = shaping

    def start(self) -> dict:
        self.spawn(
            [self.tools["unshare"], "--net", self.tools["python"], "-u", "-m",
             "ftlbench.experiments.lab_server", self.role, "--config", self.config.config_path],
            cwd=self.config.repo_root, env=os.environ,
        )
        self.channel.await_event("waiting", roles.READY_TIMEOUT)
        for iface in self.interfaces:
            _execute(
                [self.tools["ip"], "link", "set", iface, "netns", f"/proc/{self.process.pid}/ns/net"],
                log=self.log, shaping=self.shaping, stage=f"move {iface} into the {self.role} namespace",
            )
        self.send("go")
        self.ready = self.channel.await_event("ready", roles.READY_TIMEOUT)
        self.log.line(f"{self.role} ready: {self.ready.get('detail')}")
        return self.ready


class _Link:
    """Both veth pairs and the sender's end: sender <-> link namespace <-> receiver."""

    def __init__(self, config: WorkerConfig, log: Log, shaping: _ShapingLog):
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
        self.offloads = _configure_endpoint(SENDER_IFACE, SENDER_ADDRESS, LAB_ADDRESS, RECEIVER_MAC,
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

    def __init__(self, tools: dict, log: Log, path: Path, iface: str):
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
        if not ready.wait(roles.READY_TIMEOUT) or self.process.poll() is not None:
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


class _NamespacesHost:
    """Hosts a trial in rootless network namespaces: veth link, tc netem shaping, tcpdump at both ends."""

    def __init__(self, config: WorkerConfig, log: Log, shaping: _ShapingLog):
        self.config = config
        self.log = log
        self.protocol = config.protocol
        self.lab = integration(self.protocol)
        self.trial = Path(config.trial_dir)
        self.link = _Link(config, log, shaping)
        self.path = _Namespace("link", (LINK_SENDER_IFACE, LINK_RECEIVER_IFACE), config, log, shaping)
        self.receiver = _Namespace("receiver", (RECEIVER_IFACE,), config, log, shaping)
        self.capture = _Capture(config.tools, log, self.trial / CAPTURE_NAME, SENDER_IFACE)
        self.drained: dict = {}

    def provision(self) -> None:
        self.link.create()
        self.path.start()
        self.receiver.start()
        self.link.configure_sender()
        self.capture.start()
        # Read-only record of the TCP settings each namespace actually runs
        # with, so a reader never has to assume the host defaults carried over.
        write_json(self.trial / "environment.json",
                   {"sender": _tcp_settings(), "receiver": self.receiver.ready.get("tcp") or {}})

    def prepare_transfer(self) -> None:
        self._invoke = prepare_adapter(self.config)

    def transfer(self, *, started: float):
        return self._invoke(started)

    def _drain(self) -> None:
        if self.path.running() and self.capture.process is not None:
            self.drained = self.path.request("drain", "drained", _DRAIN_TIMEOUT + _COMMAND_TIMEOUT)

    def teardown_steps(self):
        return (
            ("link drain", self._drain),
            ("sender capture", self.capture.stop),
            ("receiver namespace", self.receiver.stop),
            ("link namespace", self.path.stop),
            ("veth link", self.link.delete),
        )

    def _implementation(self) -> str:
        return (
            f"real {self.protocol} in a rootless userns+netns lab ({SENDER_ADDRESS} <-> link namespace <-> "
            f"{LAB_ADDRESS}); receiver={self.lab.describe(self.protocol)}; tc netem per direction in the "
            "link namespace; tcpdump at both endpoints"
        )

    def _link_values(self, loss: dict, wire, document: dict, notes: list[str]) -> dict:
        """Per-direction wire, loss and netem figures, with a note for every inconsistency between the captures."""
        drained = self.drained.get("epoch_s") is not None
        values = {"forward_duplicate_bytes": wire.duplicate_bytes}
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
                notes.append(
                    f"{direction}: the captures account for {result.lost_frames} lost frame(s) but netem "
                    f"counted {drops} drop(s)"
                )
            if result.unresolved_frames:
                notes.append(f"{direction}: {result.unresolved_frames} frame(s) sent after the link "
                             "drained were still in flight when the captures stopped and are not counted "
                             "as lost")
            if result.unmatched_arrivals:
                notes.append(f"{direction}: {result.unmatched_arrivals} received frame(s) match no sent "
                             "frame; a capture missed frames, so losses may be undercounted")
        if not drained:
            notes.append("the link never drained, so lost frames cannot be told from frames in flight "
                         "and are not reported")
        values["other_frames"] = loss["other_frames"]
        if loss["other_frames"]:
            notes.append(f"{loss['other_frames']} captured frame(s) were not sender/receiver IP traffic; "
                         "the lab link is meant to carry nothing else")
        values.update({key: (document["phases"] or {}).get(key) for key in PHASE_FIELDS})
        return values

    def observe(self) -> Observation:
        """Wire metrics from both captures: attempts, losses, goodput, phases and the timeline."""
        sender_path = self.trial / CAPTURE_NAME
        receiver_path = self.trial / RECEIVER_CAPTURE_NAME
        endpoints = {"sender_ip": SENDER_ADDRESS, "receiver_ip": LAB_ADDRESS}
        notes = [
            "both endpoints are captured: each direction's wire bytes and frames are what the sending side "
            "transmitted (before emulated loss, retransmissions included); lost frames are sent frames the "
            "other side never received, cross-checked against netem's drop counter",
        ]
        values: dict = {}
        document = None
        first_sent_ns: dict = {}
        try:
            loss = link_loss(sender_path, receiver_path, **endpoints, until_epoch_s=self.drained.get("epoch_s"))
            wire = wire_delivery(sender_path, receiver_path, **endpoints,
                                 decoder=self.lab.payload_decoder([entry["relative"] for entry in self.config.files]))
            document = from_captures(sender_path, receiver_path, **endpoints, lost=loss, goodput=wire.goodput)
        except (CaptureError, ValueError, OSError) as error:
            notes.append(f"wire-byte metrics unavailable: {error}")
        else:
            values = self._link_values(loss, wire, document, notes)
            first_sent_ns = wire.first_sent_ns
        notes.extend(self.capture.notes)
        notes.extend(self.receiver.stopped.get("capture_notes") or [])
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
        return Observation(
            implementation=self._implementation(),
            notes=notes,
            capture=CAPTURE_NAME,
            receiver_capture=RECEIVER_CAPTURE_NAME,
            values=values,
            timeline=document,
            first_sent_ns=first_sent_ns,
        )


def _mapping_int(value, key: str) -> int | None:
    number = value.get(key) if isinstance(value, dict) else None
    return number if isinstance(number, int) and not isinstance(number, bool) else None


def _write_outcome(trial: Path, payload: dict) -> None:
    write_json(trial / "result.json", payload)


def _worker_main(config_path: str) -> int:
    config = roles.load_config(config_path)
    trial = Path(config.trial_dir)
    log = Log(trial / "lab.log", "lab")
    shaping = _ShapingLog(trial / "shaping.log")
    log.line(
        f"lab start: protocol={config.protocol} seed={config.seed} timeout_s={config.timeout_s} "
        f"forward={config.network['forward']} reverse={config.network['reverse']}"
    )
    try:
        result = Trial(config, _NamespacesHost(config, log, shaping), log).run()
    except DeadlineExceeded as error:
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
