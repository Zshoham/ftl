r"""Real authenticated UDP transfer with selectable reliability strategy.

POSIX, managed IPv4 links only: fixed pacing is not Internet congestion control. PSK
packets are authenticated, NOT encrypted. Each handshake derives a fresh key
from a receiver challenge, preventing recorded session traffic from replaying
into a new receiver session. One active sender per receiver; finite session
completion is retried. Stop-and-wait and selective repeat ACK individual DATA;
BSR batches cumulative and positive-range ACKs. COMMITTED means SHA256 verified,
fsynced, and published. COMMITTED/RETIRED reports batch file IDs independently
of DATA acknowledgements. Each send transfers every given file once; the
receiver never replaces an existing file. Keep source, output, and state
directories locally trusted; the receiver's state directory must be outside its
output directory and on the same filesystem.
Set retry_timeout_s above the worst-case RTT plus feedback queuing delay;
shorter timeouts waste forward bandwidth on unnecessary retransmissions.

Example (copy the generated key securely to both endpoints):
    python -m protocols.bsr.transfer keygen --output bsr.key
    python -m protocols.bsr.transfer receive --bind 0.0.0.0:9000 --output received \
        --state-dir receiver-state --key-file bsr.key --feedback-rate-limit 4000
    python -m protocols.bsr.transfer send --to 192.0.2.1:9000 --key-file bsr.key \
        --state-dir sender-state outbox
"""
from collections import deque
from dataclasses import asdict, dataclass
import argparse
import heapq
import hmac
import json
import math
import os
from pathlib import Path
import secrets
import selectors
import socket
import sys
import time
from types import MappingProxyType

from protocols.bsr.storage import STREAM_OVERHEAD_BYTES, CapacityError, ReceiverStore, SourceStore
from protocols.reliable import (
    MODES,
    AckFrame,
    BatchAck,
    DataFrame,
    File,
    Packet,
    ProtocolOptions,
)
from . import wire

# Largest values one UDP datagram and one feedback frame can carry.
UDP_LIMITS = {"payload_bytes": 1200, "ack_max_ranges": 64, "window_packets": 65536}


class TransferError(Exception):
    pass


def _positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be finite and positive")
    return number


def _positive_int(value):
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return number


def _address(text):
    try:
        host, port = text.rsplit(":", 1)
        number = int(port)
        if not 0 <= number <= 65535:
            raise ValueError()
        return socket.gethostbyname(host), number
    except (ValueError, OSError) as exc:
        raise TransferError("address must be an IPv4 HOST:PORT") from exc


def _options(mapping, mode="bsr"):
    if mode not in MODES:
        raise TransferError(f"unsupported reliability mode: {mode}")
    if not isinstance(mapping, dict):
        raise TransferError("reliable transfer options must be a JSON object")
    supplied = dict(mapping)
    schema = supplied.pop("$schema", None)
    if schema is not None and (not isinstance(schema, str) or not schema):
        raise TransferError("$schema must be a nonempty string")
    options = asdict(ProtocolOptions.from_mapping(
        supplied, stop_and_wait=mode == "stop-and-wait"
    ))
    if any(options[key] > limit for key, limit in UDP_LIMITS.items()):
        raise TransferError("UDP limits: " + ", ".join(f"{key}<={limit}" for key, limit in UDP_LIMITS.items()))
    return options


def _session_key(key, session, challenge):
    return hmac.digest(key, b"BSR session key v1\x00" + session + challenge, "sha256")


class _Ids:
    """Compact monotonic receipt history; callers bound the ID span."""
    def __init__(self):
        self.prefix = 0
        self.above = set()
        self.cursor = 0

    def contains(self, value):
        return value < self.prefix or value in self.above

    def mark(self, value):
        if value < self.prefix:
            return
        self.above.add(value)
        while self.prefix in self.above:
            self.above.remove(self.prefix)
            self.prefix += 1

    def report(self):
        ranges = []
        for value in sorted(self.above):
            if ranges and value == ranges[-1][1] + 1:
                ranges[-1] = (ranges[-1][0], value)
            else:
                ranges.append((value, value))
        if len(ranges) > 64:
            start = self.cursor % len(ranges)
            chosen = [ranges[(start + index) % len(ranges)] for index in range(64)]
            self.cursor = (start + 64) % len(ranges)
            ranges = sorted(chosen)
        return BatchAck(self.prefix, tuple(ranges))


def _covered(report, value):
    return value < report.prefix or any(first <= value <= last for first, last in report.ranges)


def _report_bounded(report, end):
    return report.prefix <= end and all(last < end for _, last in report.ranges)


class _Loop:
    """Wall-clock timers plus one bounded actual-wire-byte transmit queue."""
    def __init__(self, bind, rate):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        self.socket.setblocking(False)
        self.socket.bind(bind)
        # epoll's millisecond timeout rounding underutilizes a high-rate link.
        # One socket permits select's microsecond-resolution waits.
        self.selector = selectors.SelectSelector()
        self.selector.register(self.socket, selectors.EVENT_READ)
        self.origin = time.monotonic()
        self.rate = rate
        self.next_wire = 0.0
        self.queue = deque()
        self.queued_bytes = 0
        self.max_queue_bytes = 1024 * 1024
        self.timers = []
        self.order = 0
        self.sent_bytes = self.received_bytes = self.queue_drops = 0

    @property
    def now(self):
        return time.monotonic() - self.origin

    def timer(self, deadline, callback, token):
        if not math.isfinite(deadline):
            raise TransferError("invalid timer deadline")
        self.order += 1
        heapq.heappush(self.timers, (deadline, self.order, callback, token))

    def enqueue(self, session, kind, payload, key, peer, body=b""):
        encoded = wire.encode(session, kind, payload, key, body)
        cost = len(encoded) + wire.IP_UDP_BYTES
        if self.queued_bytes + cost > self.max_queue_bytes:
            self.queue_drops += 1
            return
        self.queue.append((encoded, peer, cost))
        self.queued_bytes += cost

    def flush(self):
        if self.queue and self.now >= self.next_wire:
            encoded, peer, cost = self.queue[0]
            try:
                self.socket.sendto(encoded, peer)
            except (BlockingIOError, InterruptedError):
                self.next_wire = self.now + .001
                return
            self.queue.popleft()
            self.queued_bytes -= cost
            self.sent_bytes += cost
            # Never save idle credit or catch up with an unpaced burst.
            self.next_wire = self.now + cost / self.rate

    def step(self, handler, maximum_wait=.05):
        # Slow disk callbacks must not starve socket reads or actual transmission.
        if self.timers and self.timers[0][0] <= self.now:
            _, _, callback, token = heapq.heappop(self.timers)
            callback(token)
        self.flush()
        wait = maximum_wait
        if self.timers:
            wait = min(wait, max(0, self.timers[0][0] - self.now))
        if self.queue:
            wait = min(wait, max(0, self.next_wire - self.now))
        if self.selector.select(wait):
            for _ in range(256):
                try:
                    data, address = self.socket.recvfrom(wire.MAX_DATAGRAM + 1)
                except BlockingIOError:
                    break
                self.received_bytes += len(data) + wire.IP_UDP_BYTES
                handler(data, address)
        self.flush()

    def reset_session(self):
        self.timers.clear()
        self.queue.clear()
        self.queued_bytes = 0
        self.next_wire = self.now

    def close(self):
        self.selector.close()
        self.socket.close()


class _Context:
    def __init__(self, owner, side, options):
        self.owner = owner
        self.side = side
        self.options = MappingProxyType(options)
        self.endpoint: object | None = None
        self._clock = None

    @property
    def now(self):
        return self.owner.loop.now if self._clock is None else self._clock

    def frame_size(self, payload, nominal_wire_bytes):
        return wire.frame_size(payload, nominal_wire_bytes)

    def invoke(self, event, *args):
        if self.endpoint is None:
            raise TransferError("reliability endpoint is not initialized")
        previous = self._clock
        self._clock = self.owner.loop.now
        try:
            getattr(self.endpoint, event)(*args)
        finally:
            self._clock = previous

    def _timer(self, token):
        self.invoke("on_timer", token)

    def call_later(self, delay, token):
        if not math.isfinite(delay) or delay <= 0:
            raise TransferError("invalid timer delay")
        self.owner.loop.timer(self.now + delay, self._timer, token)

    def send(self, nominal_wire_bytes, payload, category):
        if self.side == "sender":
            if not isinstance(payload, DataFrame):
                raise TransferError("unexpected sender engine frame")
            entry = self.owner.active[payload.file_id]
            entry.first = payload.sequence - payload.offset // self.options["payload_bytes"]
            entry.last = entry.first + (entry.total + self.options["payload_bytes"] - 1) // self.options["payload_bytes"] - 1
            body = self.owner.store.read(payload.file_id, payload.offset, payload.payload_bytes)
            self.owner.payload_bytes[category] = self.owner.payload_bytes.get(category, 0) + payload.payload_bytes
            self.owner.emit(wire.DATA, payload, body)
        else:
            kind = wire.SINGLE_ACK if isinstance(payload, AckFrame) else wire.ACK
            self.owner.emit(kind, payload)

    def commit(self, file_id):
        if self.side != "receiver":
            raise TransferError("sender cannot commit")
        self.owner.store.commit(file_id)
        self.owner.committed.mark(file_id)
        self.owner.unretired.add(file_id)
        self.owner.next_report = min(self.owner.next_report, self.now + self.options["ack_interval_s"])


@dataclass
class _Active:
    total: int
    size: int
    first: int | None = None
    last: int | None = None


def _walk(paths, state_dir):
    excluded = Path(os.path.abspath(state_dir))
    for raw in paths:
        root = Path(os.path.abspath(raw))
        if root.is_symlink():
            raise TransferError(f"symlink source is not supported: {root}")
        if root.is_file():
            if not root.is_relative_to(excluded):
                yield root, root.name
            continue
        if not root.is_dir():
            raise TransferError(f"source does not exist or is not regular: {root}")
        yield from _walk_directory(root, root, excluded)


def _walk_directory(directory, root, excluded):
    if directory.is_relative_to(excluded):
        return
    with os.scandir(directory) as entries:
        for entry in entries:
            path = Path(entry.path)
            if entry.is_symlink():
                raise TransferError(f"symlink source is not supported: {path}")
            if entry.is_dir(follow_symlinks=False):
                yield from _walk_directory(path, root, excluded)
            elif entry.is_file(follow_symlinks=False):
                if not path.is_relative_to(excluded):
                    yield path, path.relative_to(root).as_posix()


class _Sender:
    def __init__(self, args, *, file_queue=None, deadline=None):
        self.args = args
        supplied = json.loads(Path(args.config).read_text()) if args.config else {}
        self.mode = args.mode
        self.options = _options(supplied, self.mode)
        self.base_key = wire.load_key(args.key_file)
        self.key = None
        self.session = secrets.token_bytes(16)
        self.peer = _address(args.to)
        if self.peer[1] == 0:
            raise TransferError("destination port cannot be zero")
        self.loop = _Loop(("0.0.0.0", 0), self.options["send_rate_Bps"])
        try:
            self.store = SourceStore(args.state_dir, args.max_spool_bytes)
        except BaseException:
            self.loop.close()
            raise
        self.context = None
        self.active = {}
        # Payload bytes the strategy sent per engine category (first sends vs repairs).
        self.payload_bytes: dict[str, int] = {}
        self.active_bytes = 0
        self.done = _Ids()
        self.next_id = 0
        self.completed_files = self.completed_bytes = 0
        self.limits = None
        self.last_receive = self.loop.now
        self.last_control = -math.inf
        self.next_ping = 0.0
        self.ping_interval = min(10, args.timeout / 3)
        # CLI scans a finite batch; benchmark queues supply only arrived entries.
        self.file_queue = file_queue
        self.deadline = deadline
        self.pending = deque()
        self.scan = iter(_walk(args.paths, args.state_dir)) if file_queue is None else None
        self.candidate = None
        self.scan_exhausted = False
        self.finishing = self.finished = False

    def emit(self, kind, payload, body=b""):
        self.loop.enqueue(self.session, kind, payload, self.key, self.peer, body)

    def receive(self, data, peer):
        if peer != self.peer:
            return
        try:
            message = wire.decode(data, self.key if self.key is not None else self.base_key)
        except wire.WireError:
            return
        if message.session != self.session:
            return
        self.last_receive = self.loop.now
        if self.key is None:
            if message.kind == wire.ERROR:
                raise TransferError(str(message.payload.get("error", "handshake rejected")))
            if message.kind != wire.WELCOME:
                return
            welcome = message.payload
            if welcome.get("options") != self.options or welcome.get("mode") != self.mode:
                raise TransferError("receiver changed protocol settings")
            try:
                challenge = bytes.fromhex(welcome["challenge"])
                if len(challenge) != 16:
                    raise ValueError()
                limits = {name: welcome[name] for name in ("max_file_bytes", "max_staging_bytes", "max_active_files")}
                if any(isinstance(v, bool) or not isinstance(v, int) or v <= 0 for v in limits.values()):
                    raise ValueError()
                idle = float(welcome["idle_timeout"])
                if not math.isfinite(idle) or idle <= 0:
                    raise ValueError()
                self.ping_interval = min(self.ping_interval, idle / 3)
            except (ValueError, KeyError, TypeError) as exc:
                raise TransferError("invalid receiver handshake") from exc
            self.limits = limits
            self.key = _session_key(self.base_key, self.session, challenge)
            self.context = _Context(self, "sender", self.options)
            self.context.endpoint = MODES[self.mode](self.context)
            self.context.invoke("on_start")
        elif self.context is None:
            raise TransferError("missing established session")
        elif message.kind in (wire.ACK, wire.SINGLE_ACK):
            nominal = 16 if isinstance(message.payload, AckFrame) else 24 + 16 * len(message.payload.ranges)
            self.context.invoke("on_packet", Packet(nominal, message.payload, "control"))
        elif message.kind == wire.COMMITTED:
            report = message.payload
            if not _report_bounded(report, self.next_id):
                raise TransferError("receiver committed unknown file IDs")
            for file_id in list(self.active):
                if not _covered(report, file_id):
                    continue
                entry = self.active[file_id]
                if entry.first is None or entry.last is None:
                    raise TransferError("receiver committed an unsent file")
                if self.mode == "bsr":
                    self.context.invoke("on_packet", Packet(40, BatchAck(0, ((entry.first, entry.last),)), "control"))
                else:
                    for sequence in range(entry.first, entry.last + 1):
                        self.context.invoke("on_packet", Packet(16, AckFrame(sequence), "control"))
                self.store.release(file_id)
                self.completed_files += 1
                self.completed_bytes += entry.size
                self.active_bytes -= entry.total
                del self.active[file_id]
                self.done.mark(file_id)
            self.emit(wire.RETIRED, self.done.report())
        elif message.kind == wire.ERROR:
            raise TransferError(str(message.payload.get("error", "receiver failed")))
        elif message.kind == wire.FIN_ACK and self.finishing:
            if message.payload.get("file_count") == self.next_id:
                self.finished = True

    def admit(self):
        if self.context is None or self.limits is None or self.finishing:
            return False
        if self.next_id - self.done.prefix >= self.limits["max_active_files"]:
            return False
        if self.scan_exhausted:
            return False
        if self.candidate is None:
            if self.file_queue is not None:
                if not self.pending:
                    self.scan_exhausted = self.file_queue.closed
                    return False
                entry = self.pending.popleft()
                self.candidate = entry.path, entry.relative
            else:
                try:
                    self.candidate = next(self.scan)
                except StopIteration:
                    self.scan_exhausted = True
                    return False
        path, name = self.candidate
        size = path.stat(follow_symlinks=False).st_size
        estimate = size + STREAM_OVERHEAD_BYTES
        if size > self.limits["max_file_bytes"] or estimate > self.args.max_spool_bytes or 2 * estimate > self.limits["max_staging_bytes"]:
            raise TransferError(f"file exceeds configured admission limits: {path}")
        if self.active_bytes + estimate > self.args.max_spool_bytes or 2 * (self.active_bytes + estimate) > self.limits["max_staging_bytes"]:
            return False
        total = self.store.snapshot(self.next_id, path, name)
        actual_size = self.store.info(self.next_id)["size"]
        entry = _Active(total, actual_size)
        self.active[self.next_id] = entry
        self.active_bytes += total
        self.context.invoke("on_file", File(self.next_id, total))
        self.next_id += 1
        self.candidate = None
        return True

    def run(self):
        try:
            while not self.finished:
                now = self.loop.now
                if self.deadline is not None and time.monotonic() >= self.deadline:
                    raise TimeoutError("trial deadline exceeded")
                if self.file_queue is not None:
                    self.pending.extend(self.file_queue.poll())
                if now - self.last_receive > self.args.timeout:
                    raise TransferError("receiver timed out; uncommitted source files remain unchanged")
                if self.key is None and now - self.last_control >= 1:
                    self.loop.enqueue(
                        self.session, wire.HELLO,
                        {"options": self.options, "mode": self.mode},
                        self.base_key, self.peer,
                    )
                    self.last_control = now
                if self.key is not None and now >= self.next_ping and not self.finishing:
                    self.emit(wire.PING, {})
                    self.next_ping = now + self.ping_interval
                admitted = self.admit()
                if self.key is not None and self.scan_exhausted and not self.active:
                    self.finishing = True
                    if now - self.last_control >= 1:
                        self.emit(wire.FIN, {"file_count": self.next_id})
                        self.last_control = now
                maximum_wait = 0 if admitted else .02
                if self.deadline is not None:
                    maximum_wait = min(maximum_wait, max(0, self.deadline - time.monotonic()))
                if self.file_queue is not None and self.file_queue.next_arrival_s is not None:
                    maximum_wait = min(maximum_wait, max(
                        0, self.file_queue.started + self.file_queue.next_arrival_s - time.monotonic()))
                self.loop.step(self.receive, maximum_wait=maximum_wait)
            elapsed = self.loop.now
            return {"completed_files": self.completed_files, "committed_bytes": self.completed_bytes,
                    "elapsed_s": elapsed, "goodput_Bps": self.completed_bytes / elapsed,
                    "forward_wire_bytes": self.loop.sent_bytes, "reverse_wire_bytes": self.loop.received_bytes,
                    "local_queue_drops": self.loop.queue_drops,
                    "data_payload_bytes": self.payload_bytes.get("data", 0),
                    "repair_payload_bytes": self.payload_bytes.get("repair", 0),
                    "status": "ok"}
        finally:
            self.store.close()
            self.loop.close()


class _ReceivingSession:
    def __init__(self, server, message, peer):
        self.server = server
        self.loop = server.loop
        self.peer = peer
        self.session = message.session
        self.mode = message.payload.get("mode", "bsr")
        self.options = _options(message.payload.get("options", {}), self.mode)
        if self.options["feedback_rate_Bps"] > server.args.feedback_rate_limit:
            raise TransferError("requested feedback rate exceeds receiver limit")
        self.challenge = secrets.token_bytes(16)
        self.key = _session_key(server.key, self.session, self.challenge)
        args = server.args
        self.store = ReceiverStore(args.output, args.state_dir, max_file_bytes=args.max_file_bytes,
                                   max_staging_bytes=args.max_staging_bytes, max_active_files=args.max_active_files)
        self.committed, self.retired = _Ids(), _Ids()
        self.unretired = set()
        self.context = _Context(self, "receiver", self.options)
        self.context.endpoint = MODES[self.mode](self.context)
        self.context.invoke("on_start")
        self.loop.rate = self.options["feedback_rate_Bps"]
        self.last_receive = self.loop.now
        self.next_report = self.loop.now

    def welcome(self):
        args = self.server.args
        payload = {"options": self.options, "mode": self.mode, "challenge": self.challenge.hex(),
                   "max_file_bytes": args.max_file_bytes, "max_staging_bytes": args.max_staging_bytes,
                   "max_active_files": args.max_active_files, "idle_timeout": args.idle_timeout}
        self.loop.enqueue(self.session, wire.WELCOME, payload, self.server.key, self.peer)

    def emit(self, kind, payload, body=b""):
        self.loop.enqueue(self.session, kind, payload, self.key, self.peer, body)

    def receive(self, message):
        self.last_receive = self.loop.now
        if message.kind == wire.DATA:
            frame = message.payload
            if frame.file_id >= self.retired.prefix + self.server.args.max_active_files:
                return
            if not self.retired.contains(frame.file_id):
                # Align/check before random writes; the shared engine handles sequence dedup.
                expected = min(self.options["payload_bytes"], frame.file_bytes - frame.offset)
                if frame.offset % self.options["payload_bytes"] or frame.payload_bytes != expected:
                    raise TransferError("invalid chunk alignment")
                try:
                    self.store.write(frame.file_id, frame.file_bytes, frame.offset, message.body)
                except CapacityError:
                    return  # Explicit finite staging backpressure; no data ACK is emitted.
            self.context.invoke("on_packet", Packet(40 + frame.payload_bytes, frame, "data"))
        elif message.kind == wire.RETIRED:
            report = message.payload
            for file_id in list(self.unretired):
                if _covered(report, file_id):
                    self.store.forget(file_id)
                    self.unretired.remove(file_id)
                    self.retired.mark(file_id)
        elif message.kind == wire.FIN:
            count = message.payload.get("file_count")
            if isinstance(count, bool) or not isinstance(count, int) or count != self.committed.prefix or self.committed.above:
                raise TransferError("FIN before durable completion")
            self.server.finish(self, count)
        elif message.kind == wire.PING:
            self.emit(wire.PONG, {})

    def tick(self):
        if self.unretired and self.loop.now >= self.next_report:
            self.emit(wire.COMMITTED, self.committed.report())
            self.next_report = self.loop.now + self.options["ack_interval_s"]


class _Receiver:
    def __init__(self, args):
        self.args = args
        self.key = wire.load_key(args.key_file)
        self.loop = _Loop(_address(args.bind), min(4000, args.feedback_rate_limit))
        self.active = None
        self.closed = deque(maxlen=8)

    def finish(self, session, count):
        self.closed.append((session.session, session.peer, session.key, count, self.loop.now + 120))
        session.store.close()
        self.active = None
        self.loop.reset_session()
        self.loop.enqueue(session.session, wire.FIN_ACK, {"file_count": count}, session.key, session.peer)

    def receive(self, data, peer):
        active = self.active
        if active is not None and peer == active.peer:
            try:
                message = wire.decode(data, active.key)
            except wire.WireError:
                message = None
            if message is not None and message.session == active.session:
                try:
                    active.receive(message)
                except (OSError, ValueError, TransferError, KeyError) as exc:
                    self.loop.reset_session()
                    active.emit(wire.ERROR, {"error": str(exc)[:512]})
                    active.store.close()
                    self.active = None
                return
        for session, address, key, count, expiry in self.closed:
            if address != peer or self.loop.now > expiry:
                continue
            try:
                message = wire.decode(data, key)
            except wire.WireError:
                continue
            if message.session == session and message.kind == wire.FIN:
                self.loop.enqueue(session, wire.FIN_ACK, {"file_count": count}, key, peer)
                return
        try:
            message = wire.decode(data, self.key)
        except wire.WireError:
            return
        if message.kind != wire.HELLO:
            return
        if self.active is not None:
            if self.active.session == message.session and self.active.peer == peer:
                self.active.welcome()
            return
        try:
            self.active = _ReceivingSession(self, message, peer)
            self.active.welcome()
        except (OSError, ValueError, TransferError, TypeError) as exc:
            self.loop.enqueue(message.session, wire.ERROR, {"error": str(exc)[:512]}, self.key, peer)

    def run(self):
        address = self.loop.socket.getsockname()
        print(f"Listening on {address[0]}:{address[1]}", flush=True)
        try:
            while True:
                self.loop.step(self.receive)
                if self.active is not None:
                    if self.loop.now - self.active.last_receive > self.args.idle_timeout:
                        self.active.store.close()
                        self.active = None
                        self.loop.reset_session()
                    else:
                        self.active.tick()
        finally:
            if self.active is not None:
                self.active.store.close()
            self.loop.close()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m protocols.bsr.transfer", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser("keygen", help="create a private 256-bit shared authentication key")
    keygen.add_argument("--output", required=True, type=Path)
    receive = commands.add_parser("receive", help="serve one authenticated sender at a time")
    receive.add_argument("--bind", required=True)
    receive.add_argument("--output", required=True, type=Path)
    receive.add_argument("--key-file", required=True, type=Path)
    receive.add_argument("--state-dir", required=True, type=Path,
                         help="private staging directory outside --output, on the same filesystem")
    receive.add_argument("--max-file-bytes", type=_positive_int, default=1024**3)
    receive.add_argument("--max-staging-bytes", type=_positive_int, default=4 * 1024**3)
    receive.add_argument("--max-active-files", type=_positive_int, default=8192)
    receive.add_argument("--idle-timeout", type=_positive, default=300)
    receive.add_argument("--feedback-rate-limit", type=_positive, default=40000,
                         help="maximum accepted reverse wire B/s, including IPv4/UDP (default: 40000)")
    send = commands.add_parser("send", help="send files and directory trees once")
    send.add_argument("--to", required=True)
    send.add_argument("--key-file", required=True, type=Path)
    send.add_argument("--state-dir", required=True, type=Path, help="private spool for the files being sent")
    send.add_argument("--config", type=Path)
    send.add_argument("--mode", choices=tuple(MODES), default="bsr")
    send.add_argument("--timeout", type=_positive, default=300)
    send.add_argument("--max-spool-bytes", type=_positive_int, default=1024**3)
    send.add_argument("paths", nargs="+")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as stream:
                stream.write(secrets.token_hex(32) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
        elif args.command == "receive":
            _Receiver(args).run()
        else:
            print(json.dumps(_Sender(args).run(), sort_keys=True), flush=True)
        return 0
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TransferError, CapacityError, KeyError, TypeError) as exc:
        print(f"bsr: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
