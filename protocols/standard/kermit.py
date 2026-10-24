"""Native C-Kermit reliability over an intentionally unreliable UDP carrier."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import threading

from ftlbench.api import (
    FileQueue, Files, LabError, LabIntegration, Options, RECEIVER_ADDRESS, TERM_TIMEOUT,
    relative_parts, stop_process,
)
from .kermit_transport import PacketCarrier
from .kermit_wire import CapturedKermit, wire_name
from .net import _deadline, _ready_batches, _remaining
from .ssh import _read_stderr

# -F attaches a LOCAL socketpair, not a network TCP connection. Explicitly turn
# off reliable-channel optimizations: native ACKs/windows/retries must repair loss.
# The socketpair/UDP carrier is 8-bit transparent and CRC-16 guards every packet,
# so MINIMAL prefixing suffices (NONE corrupts files after native retransmission).
# The empty protocol commands stop local-mode SEND from typing "kermit -ir" at
# the server and sleeping 400 ms before every transaction.
_LINK_COMMANDS = (
    "set reliable off,set streaming off,set transfer locking-shift off,"
    "set parity none,set flow none,set prefixing minimal,set protocol kermit {} {} {},"
    "set receive packet-length 1400,set send packet-length 1400,"
    "set send timeout 1 fixed,set receive timeout 1"
)


def _arguments(executable: str, descriptor: int, commands: str) -> list[str]:
    # Actions must be inside -C, after the settings. CLI -s/-x would run BEFORE
    # -C and silently leave reliable-channel optimizations and defaults enabled.
    return [executable, "-Y", "-Q", "-i", "-P", "-q", "-D", "0", "-F", str(descriptor),
            "-C", _LINK_COMMANDS + "," + commands]


def upload_kermit(source: Path, files: Files, options: Options, timeout: float) -> None:
    deadline = _deadline(timeout)
    if isinstance(files, FileQueue):
        deadline = min(deadline, files.deadline)
    host = options.get("host")
    if not isinstance(host, str) or not host or any(ord(c) < 32 for c in host):
        raise ValueError("Kermit host is required")
    port = options.get("port", 1649)
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("invalid Kermit port")
    carrier = PacketCarrier((host, port))
    try:
        carrier.start()
        batches = _ready_batches(files, deadline) if isinstance(files, FileQueue) else [list(files)]
        for ready in batches:
            if ready:
                _send_batch(source, ready, carrier, deadline)
    finally:
        carrier.close()


def _send_batch(source: Path, ready, carrier: PacketCarrier, deadline: float) -> None:
    """Send the released backlog as one native multi-file transaction."""
    carrier.check()
    with tempfile.TemporaryDirectory(prefix=".ftl-kermit-", dir=source) as directory:
        commands = []
        for index, entry in enumerate(ready):
            relative_parts(entry.relative)
            # Both filespec expansion and command-language interpolation are
            # native Kermit features. Stage safe hard links; encode every
            # as-name byte numerically so punctuation cannot become commands.
            # ADD SEND-LIST stores the alias verbatim and SEND evaluates it, so
            # it stays unbraced: braces would become part of the remote name.
            name = "".join(f"\\{{{byte}}}" for byte in wire_name(entry.relative))
            os.link(entry.path, Path(directory) / f"payload{index}")
            commands.append(f"add send-list payload{index} binary {name}")
        commands += ("send", "if fail exit 1", "exit 0")
        # A take file keeps large backlogs within command-line length limits.
        Path(directory, "commands").write_text("\n".join(commands) + "\n")
        with tempfile.TemporaryFile() as output:
            try:
                result = subprocess.run(
                    _arguments("kermit", carrier.native.fileno(), "take commands"),
                    cwd=directory, pass_fds=(carrier.native.fileno(),),
                    stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                    timeout=_remaining(deadline),
                )
            except subprocess.TimeoutExpired:
                raise TimeoutError("Kermit upload deadline exceeded") from None
            carrier.check()
            if result.returncode:
                raise OSError(f"Kermit transfer failed ({result.returncode}): {_read_stderr(output)}")


class KermitReceiver:
    """A rooted native server attached only to the loss-exposed packet carrier."""

    def __init__(self, root: Path, port: int, log, executable="kermit", host=RECEIVER_ADDRESS):
        self.root = root
        self.port = port
        self.log = log
        self.executable = executable
        self.host = host
        self.carrier = None
        self.process = None
        self.thread = None
        self.ready = threading.Event()

    def start(self, deadline: float) -> str:
        _remaining(deadline)
        self.carrier = PacketCarrier((self.host, self.port), receiver=True)
        self.port = self.carrier.udp.getsockname()[1]
        try:
            self.carrier.start()
            self.process = subprocess.Popen(
                _arguments(self.executable, self.carrier.native.fileno(),
                           "set receive pathnames relative,set file collision overwrite,"
                           "set file incomplete discard,set root .,disable all,enable send,"
                           "enable cd,enable mkdir,write error FTLBENCH-KERMIT-READY\\{10},server,exit"),
                cwd=self.root, pass_fds=(self.carrier.native.fileno(),), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            self.thread = threading.Thread(target=self._drain, name="kermit-receiver", daemon=True)
            self.thread.start()
            if not self.ready.wait(_remaining(deadline)) or self.process.poll() is not None:
                raise LabError("native Kermit receiver did not become ready; see lab.log")
            self.carrier.check()
        except BaseException:
            self.stop()
            raise
        detail = f"C-Kermit packet receiver on UDP {self.host}:{self.port} (native reliability)"
        self.log.line(detail)
        return detail

    def _drain(self) -> None:
        try:
            for line in self.process.stdout:
                self.log.line(f"kermit: {line.rstrip()}")
                if "FTLBENCH-KERMIT-READY" in line:
                    self.ready.set()
        finally:
            self.ready.set()

    def stop(self) -> None:
        if self.process is not None:
            stop_process(self.process, term_timeout=TERM_TIMEOUT)
        if self.carrier is not None:
            self.carrier.close()
        if self.thread is not None:
            self.thread.join(timeout=TERM_TIMEOUT)
        if self.process is not None:
            self.process.stdout.close()


class KermitLab(LabIntegration):
    port = 1649
    tools = ("kermit",)
    version_commands = (("kermit", ("kermit", "-Y", "-C", "show version,exit")),)
    caveats = (
        "Native C-Kermit packets cross the lab one unchanged packet per UDP datagram. "
        "The carrier adds no reliability, acknowledgements, retries or resequencing. "
        "C-Kermit's reliable-channel and streaming optimizations are explicitly disabled; "
        "native CRCs, ACK/NAK, sliding windows and retransmissions handle loss.",
        "Binary/literal-name transfers use FAST window 30, CRC-16 and minimal control prefixing, "
        "with negotiated packet length limited to 1400 (up to 1408 UDP payload bytes including "
        "long-packet framing). The send timeout is fixed at one second, C-Kermit's minimum, so a "
        "path with a round trip near or above one second would retransmit spuriously. "
        "A single UDP endpoint survives arrival gaps; each released backlog "
        "starts one native sender process and one multi-file Kermit transaction, and those costs "
        "remain measured.",
        "This UDP carrier is a lab transport, not native C-Kermit UDP support or serial-line "
        "emulation. The isolated receiver is plaintext, unauthenticated, rooted to its delivery "
        "tree, and permits uploads and directory creation/navigation. Files are written in place. "
        "Capture goodput decodes Kermit DATA bytes, excluding framing, quoting and duplicate packets.",
    )

    def describe(self, protocol: str) -> str:
        return "real C-Kermit over unreliable UDP packet carrier (native loss recovery)"

    def receiver(self, context):
        return KermitReceiver(context.root, context.port, context.log, context.tools["kermit"])

    def adapter_options(self, context) -> dict:
        return {"host": RECEIVER_ADDRESS, "port": context.port}

    def payload_decoder(self, files):
        return CapturedKermit(files)
