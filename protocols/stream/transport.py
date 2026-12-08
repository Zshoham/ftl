"""The paced-stream transport: one paced, authenticated UDP stream of every file, with pluggable repair.

A sender packs all files into one record stream (see :mod:`.wire`) and sends it
at a fixed ``rate_Bps`` from the first datagram: there is no handshake, because
the pre-shared key already authenticates the session. The receiver writes each
file into a private staging directory and renames it into place once complete,
then reports ``DONE``; ``DONE`` means every file is at its final path.
Sessions carry their start time and the receiver ignores sessions older than
two minutes, so recorded traffic cannot be replayed into later sessions. Fixed
pacing is not congestion control: ``rate_Bps`` must match the bottleneck of a
dedicated link.

The transport owns everything a stream protocol shares: the appendable
``SourceStream``, arrival admission from a live ``FileQueue``, the token-bucket
pacing loop, ``SETUP`` announcements and tail probes, feedback intake and
deadlines (``Sender``); datagram dispatch, session lifecycle, staging and
publication, completion and idle expiry (``Receiver``); and the ``send`` and
``receive`` command line (``main``).

What varies is how a protocol cuts the stream into datagrams and repairs
losses. That is the repair seam, with one adapter per side: ``SenderRepair``
decides which datagram goes next and what receiver feedback means;
``Reassembly`` turns arriving datagrams back into stream bytes and writes the
feedback. A ``StreamProtocol`` declares both adapters with the facts that tell
protocols apart, and everything else (``integration``) derives from it.
"""
from __future__ import annotations

import argparse
from abc import ABC, abstractmethod
from bisect import bisect_right
from collections.abc import Callable
from dataclasses import dataclass, fields
import json
import math
import os
from pathlib import Path
import secrets
import select
import socket
import sys
import time
from typing import Any

from ftlbench.api import Decoder, FileQueue, Settings

from . import wire

SESSION_MAX_AGE_S = 120.0
FINISHED_SESSION_TTL_S = 300.0
SETUP_COPIES = 2


class TransferError(Exception):
    pass


class StreamOptions:
    """Sender-chosen behavior every stream protocol has; the receiver learns the feedback settings from SETUP.

    A protocol's options are a frozen dataclass subclass that adds its own
    fields (its datagram unit and window) to ``rate_Bps``, ``ack_interval_s``
    and ``fsync`` and checks them in ``validate``; ``label`` names it in errors.
    """

    __slots__ = ()
    label = "stream"
    rate_Bps: float
    ack_interval_s: float
    fsync: bool

    @classmethod
    def from_mapping(cls, mapping):
        known = {item.name for item in fields(cls)}
        unknown = set(mapping) - known
        if unknown:
            raise TransferError(f"unknown {cls.label} options: {', '.join(sorted(unknown))}")
        options = cls(**{key: mapping[key] for key in known if key in mapping})
        if not (math.isfinite(options.rate_Bps) and options.rate_Bps > 0):
            raise TransferError("rate_Bps must be finite and positive")
        if not 0.001 <= options.ack_interval_s <= 60:
            raise TransferError("ack_interval_s must be within 0.001..60")
        options.validate()
        return options

    def validate(self) -> None:
        """Raise ``TransferError`` for protocol-specific fields that are out of range."""

    @property
    def ack_ms(self) -> int:
        return max(1, min(65535, round(self.ack_interval_s * 1000)))

    @property
    def probe_interval(self) -> float:
        return self.ack_interval_s / 4


def parse_address(text, *, bind=False):
    try:
        host, port = text.rsplit(":", 1)
        number = int(port)
        if not (0 if bind else 1) <= number <= 65535:
            raise ValueError()
        return socket.gethostbyname(host), number
    except (ValueError, OSError) as exc:
        raise TransferError("address must be an IPv4 HOST:PORT") from exc


def _wire_bytes(datagram):
    return len(datagram) + wire.IP_UDP_BYTES


class SourceStream:
    """Appendable random-access record stream; existing byte offsets never change."""

    MAX_OPEN = 32

    def __init__(self, entries=()):
        self.starts, self.records = [], []
        self.length = 0
        self.descriptors = {}
        self.append(entries)

    def append(self, entries):
        for relative, path in entries:
            size = os.stat(path).st_size
            header = wire.record_header(relative, size)
            self.starts.append(self.length)
            self.records.append((header, path, size))
            self.length += len(header) + size

    def _descriptor(self, index):
        fd = self.descriptors.pop(index, None)
        if fd is None:
            if len(self.descriptors) >= self.MAX_OPEN:
                os.close(self.descriptors.pop(next(iter(self.descriptors))))
            fd = os.open(self.records[index][1], os.O_RDONLY)
        self.descriptors[index] = fd
        return fd

    def read(self, start, end):
        parts = []
        index = bisect_right(self.starts, start) - 1
        while start < end:
            header, _path, size = self.records[index]
            relative = start - self.starts[index]
            if relative < len(header):
                take = min(len(header) - relative, end - start)
                parts.append(header[relative:relative + take])
            else:
                offset = relative - len(header)
                take = min(size - offset, end - start)
                data = os.pread(self._descriptor(index), take, offset)
                if len(data) != take:
                    raise TransferError(f"source file changed during transfer: {self.records[index][1]}")
                parts.append(data)
            start += take
            if start - self.starts[index] >= len(header) + size:
                index += 1
        return b"".join(parts)

    def close(self):
        for fd in self.descriptors.values():
            os.close(fd)
        self.descriptors.clear()


def walk_sources(paths):
    for raw in paths:
        root = Path(os.path.abspath(raw))
        if root.is_symlink():
            raise TransferError(f"symlink source is not supported: {root}")
        if root.is_file():
            yield root.name, root
        elif root.is_dir():
            for directory, subdirectories, names in os.walk(root):
                subdirectories.sort()
                for name in sorted(names):
                    path = Path(directory, name)
                    if path.is_symlink() or not path.is_file():
                        raise TransferError(f"only regular files are supported: {path}")
                    yield path.relative_to(root).as_posix(), path
        else:
            raise TransferError(f"source does not exist or is not regular: {root}")


# -- the repair seam ----------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Outbound:
    """What the transport hands a sender repair adapter."""

    stream: SourceStream
    queue: FileQueue | None             # a live producer, or ``None`` for a fixed file set
    deadline: float                     # monotonic time the transfer must end by
    seal: Callable[[int, bytes], bytes]  # ``(kind, body)`` to an authenticated datagram of this session


class SenderRepair(ABC):
    """The sender half of a protocol: which datagram goes out next and what feedback means.

    The transport paces, admits arrivals, repeats ``SETUP`` and checks
    completion; the adapter numbers its own transmissions and keeps whatever
    state its repair needs. ``unit_bytes`` is the stream bytes of one full
    datagram (it sizes the pacing burst) and ``units`` the packets or blocks
    announced so far, which ``DONE`` must echo.
    """

    unit_bytes: int
    units: int

    def __init__(self, options: StreamOptions, outbound: Outbound):
        self.options = options
        self.stream = outbound.stream
        self.queue = outbound.queue
        self.deadline = outbound.deadline
        self.seal = outbound.seal

    def start(self) -> None:
        """Acquire resources that live for the transfer; ``close`` releases them."""

    def close(self) -> None:
        pass

    def waitables(self) -> list:
        """Extra selectable objects whose readiness should wake the pacing loop."""
        return []

    def service(self) -> None:
        """Called every loop turn, before sending."""

    @abstractmethod
    def arrived(self, start: int, first: int) -> bool:
        """The stream grew at byte ``start`` and record ``first``; true when SETUP must be announced again."""

    @abstractmethod
    def setup(self) -> bytes:
        """A ``SETUP`` datagram describing the stream as it stands."""

    @abstractmethod
    def next_datagram(self, now: float) -> bytes | None:
        """The next repair or new-data datagram, or ``None`` when only waiting remains."""

    @abstractmethod
    def pending(self) -> bool:
        """Whether ``next_datagram`` has something to send right now."""

    @abstractmethod
    def report(self, body) -> None:
        """Apply a receiver report; raise ``wire.WireError`` if undecodable, ``TransferError`` if absurd."""

    @abstractmethod
    def counters(self) -> dict[str, Any]:
        """The protocol's own result fields."""


class Reassembly(ABC):
    """The receiver half of a protocol: stream bytes from datagrams, and the feedback about what is missing.

    It feeds the session's ``consume`` with stream bytes in order, calls
    ``configure`` when the first ``SETUP`` announces the feedback period and
    durability, and sets ``report_due`` when it notices a gap.
    """

    def __init__(self, session: "Session"):
        self.session = session

    @abstractmethod
    def setup(self, body, now: float) -> bool:
        """Apply a ``SETUP``; false when it was stale and changed nothing."""

    @abstractmethod
    def data(self, body, now: float) -> None:
        """Apply a ``DATA`` datagram."""

    @property
    @abstractmethod
    def complete(self) -> bool:
        """Every unit of a sealed stream has been consumed."""

    @property
    @abstractmethod
    def units(self) -> int:
        """Packets or blocks announced; ``DONE`` echoes it."""

    @abstractmethod
    def report(self) -> bytes:
        """The body of a ``REPORT`` for the sender."""

    @abstractmethod
    def release(self) -> None:
        """Drop buffered state."""


@dataclass(frozen=True, slots=True)
class StreamProtocol:
    """A stream protocol: its two repair adapters and the facts that tell it from the others.

    ``name`` is the registry name and also stems the key file, its lab setting
    and the staging directory; ``module`` is what ``python -m`` runs for its
    command line. ``decoder`` makes a fresh goodput decoder per trial.
    """

    name: str
    title: str
    summary: str
    module: str
    port: int
    framing: wire.Framing
    options: type[StreamOptions]
    settings: Settings
    sender: Callable[[Any, Outbound], SenderRepair]
    reassembly: Callable[["Session"], Reassembly]
    decoder: Callable[[], Decoder]
    description: str = ""
    caveats: tuple[str, ...] = ()
    python_modules: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        if set(self.settings.fields) != {item.name for item in fields(self.options)}:
            raise ValueError(f"{self.name}: settings and options declare different fields")

    @property
    def staging_dir_name(self) -> str:
        return f".{self.name}-staging"

    @property
    def key_setting(self) -> str:
        return f"{self.name}_key_file"


# -- sender -------------------------------------------------------------------


class Sender:
    """One paced session: arrivals, pacing, ``SETUP`` announcements, feedback intake and deadline."""

    def __init__(self, protocol: StreamProtocol, to, key, entries, options: StreamOptions, timeout):
        self.protocol = protocol
        self.queue = entries if isinstance(entries, FileQueue) else None
        self.deadline = time.monotonic() + timeout
        if self.queue is not None:
            self.deadline = min(self.deadline, self.queue.deadline)
        self.key = key
        self.options = options
        self.peer = parse_address(to)
        session = (int(time.time()) << 32) | secrets.randbits(32)
        self.session = session
        self.stream = SourceStream(() if self.queue is not None else entries)
        framing = protocol.framing  # Bound here, not through ``self``: the adapter must not keep its sender alive.
        self.repair = protocol.sender(options, Outbound(
            self.stream, self.queue, self.deadline, lambda kind, body: framing.seal(key, kind, session, body)))
        self.setups_sent = 0
        self.next_probe = 0.0
        self.done = False
        self.sent_bytes = self.received_bytes = self.local_drops = 0
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
            self.socket.connect(self.peer)
            self.socket.setblocking(False)
        except BaseException:
            self.socket.close()
            raise

    @property
    def files(self):
        return len(self.stream.records)

    def _arrivals(self):
        if self.queue is None:
            return
        ready = self.queue.poll()
        if not ready:
            return
        start, first = self.stream.length, len(self.stream.records)
        self.stream.append((entry.relative, entry.path) for entry in ready)
        if self.repair.arrived(start, first):
            self.setups_sent = 0

    def _next(self, now):
        """The next datagram to transmit, or ``None`` when only waiting remains."""
        if self.setups_sent < SETUP_COPIES:
            self.setups_sent += 1
            return self.repair.setup()
        datagram = self.repair.next_datagram(now)
        if datagram is None and now >= self.next_probe:
            self.next_probe = now + self.options.probe_interval
            return self.repair.setup()
        return datagram

    def _pending(self):
        return self.setups_sent < SETUP_COPIES or self.repair.pending()

    def _receive(self):
        framing = self.protocol.framing
        while True:
            try:
                datagram = self.socket.recv(65535)
            except (BlockingIOError, InterruptedError):
                return
            except ConnectionRefusedError:
                continue  # ICMP from a receiver not yet listening; keep sending.
            self.received_bytes += _wire_bytes(datagram)
            try:
                kind, session, body = framing.open(self.key, datagram)
            except wire.WireError:
                continue
            if session != self.session:
                continue
            if kind == wire.REPORT:
                try:
                    self.repair.report(body)
                except wire.WireError:
                    continue
            elif kind == wire.DONE:
                if ((self.queue is None or self.queue.closed)
                        and len(body) == wire.DONE_BODY.size
                        and wire.DONE_BODY.unpack(body)[0] == self.repair.units):
                    self.done = True
                    return
            elif kind == wire.ERROR:
                raise TransferError("receiver: " + bytes(body[:512]).decode("utf-8", "replace"))

    def run(self):
        """Deliver the files in one session and return the counters."""
        repair = self.repair
        rate = self.options.rate_Bps
        burst = max(2.0 * wire.link_bytes(repair.unit_bytes + 64), rate * 0.01)
        tokens, last = 0.0, time.monotonic()
        started = last
        try:
            repair.start()
            while True:
                now = time.monotonic()
                if now >= self.deadline:
                    raise TimeoutError(f"{self.protocol.name} transfer deadline exceeded")
                self._arrivals()
                self._receive()
                repair.service()
                if self.done:
                    break
                tokens = min(burst, tokens + (now - last) * rate)
                last = now
                while tokens > 0:
                    datagram = self._next(now)
                    if datagram is None:
                        break
                    try:
                        self.socket.send(datagram)
                        self.sent_bytes += _wire_bytes(datagram)
                    except (BlockingIOError, InterruptedError, ConnectionRefusedError):
                        self.local_drops += 1  # Reported missing later and repaired like wire loss.
                    tokens -= wire.link_bytes(len(datagram))
                if self._pending():
                    wait = max(0.0, -tokens / rate)
                else:
                    wait = max(0.0, self.next_probe - now)
                if self.queue is not None and self.queue.next_arrival_s is not None:
                    wait = min(wait, max(0.0, self.queue.started + self.queue.next_arrival_s - now))
                wait = min(wait, 0.05, max(0.0, self.deadline - now))
                select.select([self.socket, *repair.waitables()], [], [], wait)
            return {
                "status": "ok", "completed_files": self.files,
                "committed_bytes": sum(record[2] for record in self.stream.records),
                "elapsed_s": time.monotonic() - started, **repair.counters(),
                "forward_wire_bytes": self.sent_bytes, "reverse_wire_bytes": self.received_bytes,
                "local_queue_drops": self.local_drops,
            }
        finally:
            self.stream.close()
            self.socket.close()
            repair.close()


def send(protocol: StreamProtocol, to, key, entries, options: StreamOptions, timeout):
    """Deliver ordered ``(relative, path)`` pairs or a live FileQueue in one session and return counters."""
    return Sender(protocol, to, key, entries, options, timeout).run()


# -- receiver -----------------------------------------------------------------


def destination_parts(name, staging_dir_name):
    parts = name.split("/")
    if ("\\" in name or "\x00" in name or any(part in ("", ".", "..") for part in parts)
            or parts[0] == staging_dir_name):
        raise TransferError(f"unsafe destination name: {name[:200]!r}")
    return parts


class Session:
    """One sender's session at a receiver: staging, publication, feedback pacing and completion.

    ``reassembly`` is the protocol's adapter; it feeds ``consume`` the stream in order.
    """

    def __init__(self, receiver, peer, session, now):
        self.receiver = receiver
        self.peer = peer
        self.session = session
        self.max_buffer_bytes = receiver.max_buffer_bytes
        self.received = 0             # forward datagrams accepted
        self.configured = False       # the first SETUP has announced the feedback period and durability
        self.ack_interval = 0.1
        self.fsync = False
        self.parser = wire.RecordParser()
        self.current: tuple[str, int, list[str]] | None = None  # (staging name, fd, destination)
        self.unpublished = []         # completed files waiting for SETUP's durability flag
        self.files = 0
        self.done = False
        self.error: bytes | None = None  # set once the session failed; its datagrams get ERROR again
        self.report_due = False
        self.fresh = False            # a datagram arrived since the last report
        self.last_report = -math.inf
        self.next_periodic = now
        self.last_activity = now
        self.last_done = -math.inf
        self.reassembly = receiver.protocol.reassembly(self)

    # -- forward datagrams -------------------------------------------------
    def on_setup(self, body, now):
        if not self.reassembly.setup(body, now):
            return  # A delayed probe cannot change what was announced.
        self._check_complete(now)
        if not self.done:
            self.report_due = True

    def on_data(self, body, now):
        self.reassembly.data(body, now)
        self._check_complete(now)

    def configure(self, ack_interval, fsync):
        """Adopt the feedback period and durability the first SETUP announces; publish files that beat it."""
        self.ack_interval = ack_interval
        self.fsync = fsync
        self.configured = True
        for current in self.unpublished:
            self._publish(*current)
        self.unpublished.clear()

    def consume(self, payload):
        """Take the next stream bytes in order: stage each file and publish it once whole."""
        for event in self.parser.feed(payload):
            kind = event[0]
            if kind == "open":
                destination = destination_parts(event[1], self.receiver.protocol.staging_dir_name)
                staged = f"{self.session:016x}-{self.files}"
                fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o644,
                             dir_fd=self.receiver.staging_fd)
                self.current = (staged, fd, destination)
                self.files += 1
                continue
            current = self.current
            assert current is not None  # the parser opens a record before its data and close
            if kind == "data":
                view = event[1]
                while view:
                    view = view[os.write(current[1], view):]
            else:
                if self.configured:
                    self._publish(*current)
                else:
                    self.unpublished.append(current)
                self.current = None

    def _publish(self, staged, fd, destination):
        try:
            if self.fsync:
                os.fsync(fd)
        finally:
            os.close(fd)
        parent = self.receiver.directory(destination[:-1])
        try:
            os.rename(staged, destination[-1], src_dir_fd=self.receiver.staging_fd, dst_dir_fd=parent)
            if self.fsync:
                os.fsync(parent)
        finally:
            os.close(parent)

    def _check_complete(self, now):
        if self.done or not self.reassembly.complete:
            return
        if not self.parser.idle:
            raise TransferError("stream ended inside a file record")
        self.done = True
        self.reassembly.release()
        self.send_done(now)

    def send_done(self, now):
        if now - self.last_done >= min(0.01, self.ack_interval):
            self.last_done = now
            self.receiver.emit(self, wire.DONE, wire.DONE_BODY.pack(self.reassembly.units))

    # -- feedback -----------------------------------------------------------
    def tick(self, now):
        """Send a due report; return when the next one could be due."""
        if self.done or self.error is not None:
            return math.inf
        spacing = self.ack_interval / 4
        if self.report_due and now - self.last_report >= spacing:
            self._report(now)
        elif self.fresh and now >= self.next_periodic:
            self._report(now)
        if self.report_due:
            return self.last_report + spacing
        return self.next_periodic if self.fresh else math.inf

    def _report(self, now):
        self.receiver.emit(self, wire.REPORT, self.reassembly.report())
        self.report_due = self.fresh = False
        self.last_report = now
        self.next_periodic = now + self.ack_interval

    def close(self):
        pending = list(self.unpublished)
        if self.current is not None:
            pending.append(self.current)
        for staged, fd, _destination in pending:
            os.close(fd)
            try:
                os.unlink(staged, dir_fd=self.receiver.staging_fd)
            except FileNotFoundError:
                pass
        self.unpublished.clear()
        self.current = None
        self.reassembly.release()


class Receiver:
    def __init__(self, protocol: StreamProtocol, bind, output, key, *, staging=None,
                 max_buffer_bytes=256 * 1024 * 1024, idle_timeout=300.0):
        """``staging`` holds files until they are published by rename, so it must be on the
        output's filesystem; by default it is the protocol's staging directory inside ``output``."""
        self.protocol = protocol
        self.key = key
        self.max_buffer_bytes = max_buffer_bytes
        self.idle_timeout = idle_timeout
        output = Path(output)
        output.mkdir(parents=True, exist_ok=True)
        self.root_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
        try:
            staging = output / protocol.staging_dir_name if staging is None else Path(staging)
            staging.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.staging_fd = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            if os.fstat(self.staging_fd).st_dev != os.fstat(self.root_fd).st_dev:
                os.close(self.staging_fd)
                raise TransferError("the staging directory must be on the output's filesystem")
        except BaseException:
            os.close(self.root_fd)
            raise
        self.created = set()
        self.sessions = {}
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
        self.socket.bind(bind)
        self.socket.setblocking(False)

    def directory(self, parts):
        """An owned descriptor of the destination directory ``parts``, created as needed."""
        fd = os.dup(self.root_fd)
        try:
            for index, part in enumerate(parts):
                if tuple(parts[:index + 1]) not in self.created:
                    try:
                        os.mkdir(part, 0o755, dir_fd=fd)
                    except FileExistsError:
                        pass
                    self.created.add(tuple(parts[:index + 1]))
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            return fd
        except BaseException:
            os.close(fd)
            raise

    def emit(self, session, kind, body):
        try:
            self.socket.sendto(self.protocol.framing.seal(self.key, kind, session.session, body), session.peer)
        except (BlockingIOError, InterruptedError):
            pass  # Feedback is idempotent; the next report repeats it.

    def _datagram(self, datagram, peer, now):
        try:
            kind, session_id, body = self.protocol.framing.open(self.key, datagram)
        except wire.WireError:
            return
        if kind not in (wire.SETUP, wire.DATA):
            return
        session = self.sessions.get(session_id)
        if session is None:
            if abs(time.time() - (session_id >> 32)) > SESSION_MAX_AGE_S:
                return
            session = self.sessions[session_id] = Session(self, peer, session_id, now)
        elif session.peer != peer:
            return
        session.last_activity = now
        if session.error is not None:
            if now - session.last_done >= 0.01:
                session.last_done = now
                self.emit(session, wire.ERROR, session.error)
            return
        if session.done:
            session.send_done(now)
            return
        session.fresh = True
        session.received += 1
        try:
            if kind == wire.DATA:
                session.on_data(body, now)
            else:
                session.on_setup(body, now)
        except (OSError, ValueError, TransferError) as exc:
            print(f"{self.protocol.name}: session {session_id:016x} failed: {exc}", file=sys.stderr, flush=True)
            session.close()
            # The session stays known until it expires, so its datagrams cannot restart it.
            session.error = str(exc)[:512].encode("utf-8", "replace")
            session.last_done = now
            self.emit(session, wire.ERROR, session.error)

    def serve(self, until=None):
        wake = math.inf
        while until is None or not until():
            now = time.monotonic()
            timeout = min(1.0, max(0.0, wake - now))
            if select.select([self.socket], [], [], timeout)[0]:
                for _ in range(1024):
                    try:
                        datagram, peer = self.socket.recvfrom(65535)
                    except (BlockingIOError, InterruptedError):
                        break
                    self._datagram(datagram, peer, time.monotonic())
            now = time.monotonic()
            wake = math.inf
            for session_id, session in list(self.sessions.items()):
                finished = session.done or session.error is not None
                ttl = FINISHED_SESSION_TTL_S if finished else self.idle_timeout
                if now - session.last_activity > ttl:
                    session.close()
                    del self.sessions[session_id]
                    continue
                wake = min(wake, session.tick(now))

    def close(self):
        for session in self.sessions.values():
            session.close()
        os.close(self.staging_fd)
        os.close(self.root_fd)
        self.socket.close()


# -- command line ---------------------------------------------------------------


def main(protocol: StreamProtocol, argv=None):
    """The ``keygen``, ``receive`` and ``send`` commands of ``python -m <protocol.module>``."""
    parser = argparse.ArgumentParser(prog=f"python -m {protocol.module}", description=protocol.description,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser("keygen", help="create a private 256-bit shared authentication key")
    keygen.add_argument("--output", required=True, type=Path)
    receive = commands.add_parser("receive", help="receive sessions into a directory until interrupted")
    receive.add_argument("--bind", required=True)
    receive.add_argument("--output", required=True, type=Path)
    receive.add_argument("--staging", type=Path,
                         help="directory on the output's filesystem for unpublished files "
                              f"(default: OUTPUT/{protocol.staging_dir_name})")
    receive.add_argument("--key-file", required=True, type=Path)
    receive.add_argument("--max-buffer-bytes", type=int, default=256 * 1024 * 1024,
                         help="stream bytes held per session until repair completes them (default: 256 MiB)")
    receive.add_argument("--idle-timeout", type=float, default=300.0)
    send_command = commands.add_parser("send", help="send files and directory trees")
    send_command.add_argument("--to", required=True)
    send_command.add_argument("--key-file", required=True, type=Path)
    send_command.add_argument("--timeout", type=float, default=3600.0)
    defaults = protocol.options()
    for item in fields(protocol.options):
        flag = "--" + item.name.replace("_", "-")
        if item.type in (bool, "bool"):
            send_command.add_argument(flag, action="store_true")
        else:
            kind = int if item.type in (int, "int") else float
            send_command.add_argument(flag, dest=item.name, type=kind, default=getattr(defaults, item.name))
    send_command.add_argument("paths", nargs="+")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                stream.write(secrets.token_hex(32) + "\n")
        elif args.command == "receive":
            receiver = Receiver(protocol, parse_address(args.bind, bind=True), args.output,
                                wire.load_key(args.key_file), staging=args.staging,
                                max_buffer_bytes=args.max_buffer_bytes, idle_timeout=args.idle_timeout)
            try:
                host, port = receiver.socket.getsockname()
                print(f"Listening on {host}:{port}", flush=True)
                receiver.serve()
            finally:
                receiver.close()
        else:
            options = protocol.options.from_mapping({item.name: getattr(args, item.name)
                                                     for item in fields(protocol.options)})
            result = send(protocol, args.to, wire.load_key(args.key_file), list(walk_sources(args.paths)),
                          options, args.timeout)
            print(json.dumps(result, sort_keys=True), flush=True)
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TransferError, TimeoutError) as exc:
        print(f"{protocol.name}: {exc}", file=sys.stderr, flush=True)
        return 1


__all__ = [
    "FINISHED_SESSION_TTL_S", "Outbound", "Reassembly", "Receiver", "SESSION_MAX_AGE_S", "SETUP_COPIES",
    "Sender", "SenderRepair", "Session", "SourceStream", "StreamOptions", "StreamProtocol", "TransferError",
    "destination_parts", "main", "parse_address", "send", "walk_sources",
]
