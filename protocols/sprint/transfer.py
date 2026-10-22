r"""Sprint: one paced UDP stream of every file, repaired by receiver loss reports.

The sender packs all files into one record stream (see :mod:`.wire`), cuts it
into ``payload_bytes`` packets and sends them at a fixed ``rate_Bps`` from the
first datagram: there is no handshake, because the pre-shared key already
authenticates the session. The receiver reassembles the stream in order,
writes each file into a private staging directory and renames it into place
once complete, then reports ``DONE``.

Feedback is sparse, for links with little reverse capacity: the receiver
reports its cumulative sequence, the largest transmission number it has seen
and the missing sequence ranges when it notices a new gap, when a tail probe
arrives with data still missing, and every ``ack_interval_s`` while data flows.
Every forward datagram carries a transmission number, so on an order-preserving
path a missing sequence whose last transmission is older than the largest one
received is lost; the sender repairs it immediately, ahead of new data, without
round-trip timers. After the last packet the sender sends small ``SETUP`` probes
so tail losses are detected too.

Fixed pacing is not congestion control: set ``rate_Bps`` to the bottleneck
rate of a dedicated link. Datagrams are authenticated, NOT encrypted. Sessions
carry their start time and the receiver ignores sessions older than two
minutes, so recorded traffic cannot be replayed into later sessions.

Example (copy the key securely to both endpoints):
    python -m protocols.sprint.transfer keygen --output sprint.key
    python -m protocols.sprint.transfer receive --bind 0.0.0.0:9100 --output received \
        --key-file sprint.key
    python -m protocols.sprint.transfer send --to 192.0.2.1:9100 --key-file sprint.key \
        --rate-Bps 1000000 outbox
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import deque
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

from . import wire

STAGING_DIR_NAME = ".sprint-staging"
SESSION_MAX_AGE_S = 120.0
FINISHED_SESSION_TTL_S = 300.0
SETUP_COPIES = 2


class TransferError(Exception):
    pass


@dataclass(frozen=True, slots=True)
class SprintOptions:
    """Sender-chosen session behavior; the receiver learns the feedback settings from SETUP."""

    # Paced link bytes per second: every IPv4 fragment is charged with its IP and
    # Ethernet headers (1500-byte MTU), as a shaped Ethernet link counts them.
    rate_Bps: float = 1_000_000.0
    # Stream bytes per datagram. 1437 fills one 1500-byte frame; the default fills
    # exactly eight IPv4 fragments (8 * 1480 - 8 - 35), which saves ~2.5% of
    # per-frame overhead but loses a whole datagram with any one fragment.
    # Use 1437 on lossy links or paths that drop fragments.
    payload_bytes: int = 11797
    window_bytes: int = 64 * 1024 * 1024  # stream bytes in flight beyond the receiver's cumulative point
    ack_interval_s: float = 0.1           # receiver report period while data flows
    fsync: bool = False                   # fsync each file and its directory before publishing it

    @classmethod
    def from_mapping(cls, mapping) -> "SprintOptions":
        known = {item.name for item in fields(cls)}
        unknown = set(mapping) - known
        if unknown:
            raise TransferError(f"unknown sprint options: {', '.join(sorted(unknown))}")
        options = cls(**{key: mapping[key] for key in known if key in mapping})
        if not (math.isfinite(options.rate_Bps) and options.rate_Bps > 0):
            raise TransferError("rate_Bps must be finite and positive")
        if not 1 <= options.payload_bytes <= wire.MAX_PAYLOAD:
            raise TransferError(f"payload_bytes must be within 1..{wire.MAX_PAYLOAD}")
        if not options.payload_bytes <= options.window_bytes <= 1 << 40:
            raise TransferError("window_bytes must be within payload_bytes..2**40")
        if not 0.001 <= options.ack_interval_s <= 60:
            raise TransferError("ack_interval_s must be within 0.001..60")
        return options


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


class Sender:
    def __init__(self, to, key, entries, options: SprintOptions, timeout):
        from ftlbench.api import FileQueue

        self.queue = entries if isinstance(entries, FileQueue) else None
        self.deadline = time.monotonic() + timeout
        if self.queue is not None:
            self.deadline = min(self.deadline, self.queue.deadline)
        self.key = key
        self.options = options
        self.peer = parse_address(to)
        self.session = (int(time.time()) << 32) | secrets.randbits(32)
        self.stream = SourceStream(()) if self.queue is not None else SourceStream(entries)
        self.files = len(self.stream.records)
        self.count = -(-self.stream.length // options.payload_bytes)
        # Queue packets seal their byte bounds at release, including short tails.
        # Later arrivals append bytes, never extend a retransmittable packet.
        self.spans = [] if self.queue is not None else None
        self.window = max(1, options.window_bytes // options.payload_bytes)
        self.setup_flags = wire.FLAG_FSYNC if options.fsync else 0
        self.ack_ms = max(1, min(65535, round(options.ack_interval_s * 1000)))
        self.probe_interval = options.ack_interval_s / 4
        self.tx = 0
        self.last_tx = [0] * self.count
        self.next_sequence = 0
        self.cumulative = 0
        self.repairs = deque()
        self.repair_set = set()
        self.setups_sent = 0
        self.next_probe = 0.0
        self.done = False
        self.sent_bytes = self.received_bytes = 0
        self.data_payload = self.repair_payload = self.local_drops = 0
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        self.socket.connect(self.peer)
        self.socket.setblocking(False)

    def _arrivals(self):
        if self.queue is None:
            return
        ready = self.queue.poll()
        start = self.stream.length
        self.stream.append((entry.relative, entry.path) for entry in ready)
        for offset in range(start, self.stream.length, self.options.payload_bytes):
            self.spans.append((offset, min(offset + self.options.payload_bytes, self.stream.length)))
            self.last_tx.append(0)
        self.count = len(self.spans)
        self.files = len(self.stream.records)

    def _setup(self):
        self.tx += 1
        flags = self.setup_flags
        if self.queue is not None and not self.queue.closed:
            flags |= wire.FLAG_OPEN
        body = wire.SETUP_BODY.pack(self.tx, self.count, self.ack_ms, flags)
        return wire.seal(self.key, wire.SETUP, self.session, body)

    def _data(self, sequence):
        self.tx += 1
        self.last_tx[sequence] = self.tx
        if self.spans is None:
            start = sequence * self.options.payload_bytes
            end = min(start + self.options.payload_bytes, self.stream.length)
        else:
            start, end = self.spans[sequence]
        payload = self.stream.read(start, end)
        return wire.seal(self.key, wire.DATA, self.session,
                         wire.DATA_HEADER.pack(self.tx, sequence) + payload), len(payload)

    def _next(self, now):
        """The next datagram to transmit, or ``None`` when only waiting remains."""
        if self.setups_sent < SETUP_COPIES:
            self.setups_sent += 1
            return self._setup()
        while self.repairs:
            sequence = self.repairs.popleft()
            self.repair_set.discard(sequence)
            if sequence >= self.cumulative:
                datagram, size = self._data(sequence)
                self.repair_payload += size
                return datagram
        if self.next_sequence < min(self.count, self.cumulative + self.window):
            datagram, size = self._data(self.next_sequence)
            self.next_sequence += 1
            self.data_payload += size
            return datagram
        if now >= self.next_probe:
            self.next_probe = now + self.probe_interval
            return self._setup()
        return None

    def _pending(self):
        return (self.setups_sent < SETUP_COPIES or bool(self.repairs)
                or self.next_sequence < min(self.count, self.cumulative + self.window))

    def _receive(self):
        while True:
            try:
                datagram = self.socket.recv(65535)
            except (BlockingIOError, InterruptedError):
                return
            except ConnectionRefusedError:
                continue  # ICMP from a receiver not yet listening; keep sending.
            self.received_bytes += _wire_bytes(datagram)
            try:
                kind, session, body = wire.open_datagram(self.key, datagram)
            except wire.WireError:
                continue
            if session != self.session:
                continue
            if kind == wire.REPORT:
                try:
                    largest_tx, cumulative, ranges = wire.decode_report(body)
                except wire.WireError:
                    continue
                self._report(largest_tx, cumulative, ranges)
            elif kind == wire.DONE:
                if ((self.queue is None or self.queue.closed)
                        and len(body) == wire.DONE_BODY.size
                        and wire.DONE_BODY.unpack(body)[0] == self.count):
                    self.done = True
                    return
            elif kind == wire.ERROR:
                raise TransferError("receiver: " + bytes(body[:512]).decode("utf-8", "replace"))

    def _report(self, largest_tx, cumulative, ranges):
        if cumulative > self.count or largest_tx > self.tx or any(end > self.count for _, end in ranges):
            raise TransferError("receiver reported sequences that were never sent")
        self.cumulative = max(self.cumulative, cumulative)
        last_tx = self.last_tx
        for first, end in ranges:
            for sequence in range(max(first, self.cumulative), min(end, self.next_sequence)):
                if last_tx[sequence] < largest_tx and sequence not in self.repair_set:
                    self.repair_set.add(sequence)
                    self.repairs.append(sequence)

    def run(self):
        rate = self.options.rate_Bps
        burst = max(2.0 * wire.link_bytes(self.options.payload_bytes + 64), rate * 0.01)
        tokens, last = 0.0, time.monotonic()
        started = last
        try:
            while True:
                now = time.monotonic()
                if now >= self.deadline:
                    raise TimeoutError("sprint transfer deadline exceeded")
                self._arrivals()
                self._receive()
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
                select.select([self.socket], [], [], wait)
            elapsed = time.monotonic() - started
            return {
                "status": "ok", "completed_files": self.files, "committed_bytes": sum(r[2] for r in self.stream.records),
                "elapsed_s": elapsed, "packets": self.count,
                "forward_wire_bytes": self.sent_bytes, "reverse_wire_bytes": self.received_bytes,
                "data_payload_bytes": self.data_payload, "repair_payload_bytes": self.repair_payload,
                "local_queue_drops": self.local_drops,
            }
        finally:
            self.stream.close()
            self.socket.close()


def send(to, key, entries, options: SprintOptions, timeout):
    """Deliver ordered pairs or a live FileQueue in one session and return counters."""
    return Sender(to, key, entries, options, timeout).run()


def _destination_parts(name):
    parts = name.split("/")
    if ("\\" in name or "\x00" in name or any(part in ("", ".", "..") for part in parts)
            or parts[0] == STAGING_DIR_NAME):
        raise TransferError(f"unsafe destination name: {name[:200]!r}")
    return parts


class _Session:
    def __init__(self, receiver, peer, session, now):
        self.receiver = receiver
        self.peer = peer
        self.session = session
        self.cumulative = 0
        self.buffer = {}
        self.buffered = 0             # bytes held in buffer
        self.max_seen = -1
        self.largest_tx = 0
        self.count: int | None = None
        self.open = False
        self.setup_tx = -1
        self.ack_interval = 0.1
        self.fsync = False
        self.parser = wire.RecordParser()
        self.current: tuple[str, int, list[str]] | None = None  # (staging name, fd, destination)
        self.unpublished = []         # completed files waiting for SETUP's publication flags
        self.files = 0
        self.done = False
        self.error: bytes | None = None  # set once the session failed; its datagrams get ERROR again
        self.report_due = False
        self.fresh = False            # a datagram arrived since the last report
        self.last_report = -math.inf
        self.next_periodic = now
        self.last_activity = now
        self.last_done = -math.inf

    # -- forward datagrams -------------------------------------------------
    def on_setup(self, body, now):
        if len(body) != wire.SETUP_BODY.size:
            raise TransferError("malformed SETUP")
        tx, count, ack_ms, flags = wire.SETUP_BODY.unpack(body)
        if tx <= self.setup_tx:
            return  # Delayed probes cannot reopen or shrink the announced stream.
        opened = bool(flags & wire.FLAG_OPEN)
        if self.count is not None and (count < self.count or (not self.open and (opened or count != self.count))):
            raise TransferError("SETUP changed the sealed packet count")
        if (not opened and (count < self.cumulative or self.max_seen >= count)) or ack_ms == 0:
            raise TransferError("inconsistent SETUP")
        self.largest_tx = max(self.largest_tx, tx)
        self.setup_tx = tx
        first_setup = self.count is None
        self.count = count
        self.open = opened
        if first_setup:
            self.ack_interval = ack_ms / 1000
            self.fsync = bool(flags & wire.FLAG_FSYNC)
            for staged, fd, destination in self.unpublished:
                self._publish(staged, fd, destination)
            self.unpublished.clear()
        self._check_complete(now)
        if not self.done:
            self.report_due = True

    def on_data(self, body, now):
        if len(body) <= wire.DATA_HEADER.size:
            raise TransferError("empty DATA")
        tx, sequence = wire.DATA_HEADER.unpack_from(body)
        self.largest_tx = max(self.largest_tx, tx)
        if self.count is not None and not self.open and sequence >= self.count:
            raise TransferError("DATA beyond the announced stream")
        if sequence < self.cumulative or sequence in self.buffer:
            return
        payload = body[wire.DATA_HEADER.size:]
        if sequence != self.cumulative:
            if self.buffered + len(payload) > self.receiver.max_buffer_bytes:
                return  # Beyond the reassembly budget; reported missing and repaired later.
            self.buffer[sequence] = bytes(payload)
            self.buffered += len(payload)
        if sequence > self.max_seen + 1:
            self.report_due = True
        self.max_seen = max(self.max_seen, sequence)
        if sequence != self.cumulative:
            return
        self._consume(payload)
        self.cumulative += 1
        buffer = self.buffer
        while self.cumulative in buffer:
            payload = buffer.pop(self.cumulative)
            self.buffered -= len(payload)
            self._consume(payload)
            self.cumulative += 1
        self._check_complete(now)

    def _consume(self, payload):
        for event in self.parser.feed(payload):
            kind = event[0]
            if kind == "open":
                destination = _destination_parts(event[1])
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
                if self.count is None:
                    self.unpublished.append(current)
                else:
                    self._publish(*current)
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
        if self.done or self.count is None or self.open or self.cumulative < self.count:
            return
        if not self.parser.idle:
            raise TransferError("stream ended inside a file record")
        self.done = True
        self.buffer.clear()
        self.buffered = 0
        self.send_done(now)

    def send_done(self, now):
        if now - self.last_done >= min(0.01, self.ack_interval):
            self.last_done = now
            self.receiver.emit(self, wire.DONE, wire.DONE_BODY.pack(self.count))

    # -- feedback -----------------------------------------------------------
    def missing(self):
        ranges = []
        previous = self.cumulative
        for sequence in sorted(self.buffer):
            if sequence > previous:
                ranges.append((previous, sequence))
                if len(ranges) == wire.MAX_REPORT_RANGES:
                    return ranges
            previous = sequence + 1
        if self.count is not None and previous < self.count:
            ranges.append((previous, self.count))
        return ranges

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
        self.receiver.emit(self, wire.REPORT, wire.encode_report(self.largest_tx, self.cumulative, self.missing()))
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
        self.buffer.clear()
        self.buffered = 0


class Receiver:
    def __init__(self, bind, output, key, *, staging=None, max_buffer_bytes=256 * 1024 * 1024,
                 idle_timeout=300.0):
        """``staging`` holds files until they are published by rename, so it must be on the
        output's filesystem; by default it is ``.sprint-staging`` inside ``output``."""
        self.key = key
        self.max_buffer_bytes = max_buffer_bytes
        self.idle_timeout = idle_timeout
        output = Path(output)
        output.mkdir(parents=True, exist_ok=True)
        self.root_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
        try:
            staging = output / STAGING_DIR_NAME if staging is None else Path(staging)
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
            self.socket.sendto(wire.seal(self.key, kind, session.session, body), session.peer)
        except (BlockingIOError, InterruptedError):
            pass  # Feedback is idempotent; the next report repeats it.

    def _datagram(self, datagram, peer, now):
        try:
            kind, session_id, body = wire.open_datagram(self.key, datagram)
        except wire.WireError:
            return
        if kind not in (wire.SETUP, wire.DATA):
            return
        session = self.sessions.get(session_id)
        if session is None:
            if abs(time.time() - (session_id >> 32)) > SESSION_MAX_AGE_S:
                return
            session = self.sessions[session_id] = _Session(self, peer, session_id, now)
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
        try:
            if kind == wire.DATA:
                session.on_data(body, now)
            else:
                session.on_setup(body, now)
        except (OSError, ValueError, TransferError) as exc:
            print(f"sprint: session {session_id:016x} failed: {exc}", file=sys.stderr, flush=True)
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


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m protocols.sprint.transfer", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser("keygen", help="create a private 256-bit shared authentication key")
    keygen.add_argument("--output", required=True, type=Path)
    receive = commands.add_parser("receive", help="receive sessions into a directory until interrupted")
    receive.add_argument("--bind", required=True)
    receive.add_argument("--output", required=True, type=Path)
    receive.add_argument("--staging", type=Path,
                         help="directory on the output's filesystem for unpublished files "
                              f"(default: OUTPUT/{STAGING_DIR_NAME})")
    receive.add_argument("--key-file", required=True, type=Path)
    receive.add_argument("--max-buffer-bytes", type=int, default=256 * 1024 * 1024,
                         help="out-of-order stream bytes held per session (default: 256 MiB)")
    receive.add_argument("--idle-timeout", type=float, default=300.0)
    send_command = commands.add_parser("send", help="send files and directory trees")
    send_command.add_argument("--to", required=True)
    send_command.add_argument("--key-file", required=True, type=Path)
    send_command.add_argument("--timeout", type=float, default=3600.0)
    defaults = SprintOptions()
    for item in fields(SprintOptions):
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
            receiver = Receiver(parse_address(args.bind, bind=True), args.output, wire.load_key(args.key_file),
                                staging=args.staging, max_buffer_bytes=args.max_buffer_bytes,
                                idle_timeout=args.idle_timeout)
            try:
                host, port = receiver.socket.getsockname()
                print(f"Listening on {host}:{port}", flush=True)
                receiver.serve()
            finally:
                receiver.close()
        else:
            options = SprintOptions.from_mapping({item.name: getattr(args, item.name) for item in fields(SprintOptions)})
            result = send(args.to, wire.load_key(args.key_file), list(walk_sources(args.paths)), options, args.timeout)
            print(json.dumps(result, sort_keys=True), flush=True)
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TransferError, TimeoutError) as exc:
        print(f"sprint: {exc}", file=sys.stderr, flush=True)
        return 1


__all__ = ["Receiver", "STAGING_DIR_NAME", "Sender", "SourceStream", "SprintOptions", "TransferError", "main",
           "parse_address", "send", "walk_sources"]


if __name__ == "__main__":
    raise SystemExit(main())
