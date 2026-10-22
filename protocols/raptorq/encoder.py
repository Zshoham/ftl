"""The RaptorQ sender's encoder process: repair symbols, computed beside the pacing loop.

The codec holds the GIL and a stalled pacing loop idles the link, so the
sender runs this file as a child process (``Encoder``). It is a standalone
script, so the child starts in the time of a bare interpreter plus the codec:
it gets the stream's records (header, path, size), signals ``READY``, and accepts
incremental record append messages between block requests. It reads each
requested block straight from the source files and answers with that block's
first ``count`` repair packets. Requests are ``REQUEST``; answers are ``ANSWER``
followed by ``count`` packets of ``packet_bytes`` each (RFC 6330 payload ID and
one full symbol). Parent pipe writes are nonblocking so a large append cannot
deadlock behind a child blocked on its repair answer.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import deque
import json
import os
from pathlib import Path
import select
import struct
import subprocess
import sys

REQUEST = struct.Struct("!IQIII")  # block, stream offset, stream bytes, source symbols, repair packets wanted
ANSWER = struct.Struct("!II")      # block, repair packets that follow
READY = b"R"
APPEND = 0xffffffff


class EncoderError(OSError):
    """The encoder process failed or exited."""


def encode(data, packet_bytes, symbols, count):
    """The first ``count`` repair packets (ESI ``symbols`` upwards) of the block ``data``."""
    import raptorq  # The codec is an optional dependency (the ``lab`` extra).

    return raptorq.Encoder.with_defaults(data, packet_bytes).get_encoded_packets(count)[symbols:]


class Encoder:
    """A running encoder process for one transfer's ``records`` (``(header, path, size)``)."""

    def __init__(self, records, packet_bytes):
        self.packet_bytes = packet_bytes
        self.ready = False
        self.process = subprocess.Popen([sys.executable, str(Path(__file__).resolve())],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, close_fds=True)
        stdin, stdout = self.process.stdin, self.process.stdout
        assert stdin is not None and stdout is not None
        self.stdin, self.stdout = stdin, stdout
        os.set_blocking(stdin.fileno(), False)
        self.pending = deque()
        self.output = stdout.fileno()
        os.set_blocking(self.output, False)
        self.buffer = bytearray()
        setup = {"packet_bytes": packet_bytes,
                 "records": [[header.hex(), str(path), size] for header, path, size in records]}
        self._write(json.dumps(setup).encode("utf-8") + b"\n")

    def _write(self, data):
        self.pending.append(memoryview(data))
        self._flush()

    def _flush(self):
        try:
            while self.pending:
                data = self.pending[0]
                count = os.write(self.stdin.fileno(), data)
                if count == len(data):
                    self.pending.popleft()
                else:
                    self.pending[0] = data[count:]
        except BlockingIOError:
            pass
        except BrokenPipeError as exc:
            raise EncoderError("the RaptorQ encoder process exited") from exc

    def fileno(self):
        return self.output

    def append(self, records):
        data = json.dumps([[header.hex(), str(path), size] for header, path, size in records]).encode("utf-8")
        self._write(REQUEST.pack(APPEND, 0, len(data), 0, 0) + data)

    def request(self, block, start, length, symbols, count):
        self._write(REQUEST.pack(block, start, length, symbols, count))

    def answers(self, timeout=0.0):
        """Finished ``(block, packets)`` read within ``timeout`` seconds (zero: do not wait)."""
        self._flush()
        if timeout > 0:
            select.select([self.output], [], [], timeout)
        while True:
            try:
                chunk = os.read(self.output, 1 << 20)
            except BlockingIOError:
                break
            if not chunk:
                raise EncoderError("the RaptorQ encoder process exited")
            self.buffer += chunk
        self._flush()
        if not self.ready and self.buffer[:1] == READY:
            self.ready = True
            del self.buffer[:1]
        found = []
        size = self.packet_bytes
        while self.ready and len(self.buffer) >= ANSWER.size:
            block, count = ANSWER.unpack_from(self.buffer)
            end = ANSWER.size + count * size
            if len(self.buffer) < end:
                break
            data = bytes(self.buffer[ANSWER.size:end])
            del self.buffer[:end]
            found.append((block, [data[offset:offset + size] for offset in range(0, len(data), size)]))
        return found

    def close(self):
        """Stop the process at once: it holds nothing but repair symbols nobody needs any more."""
        self.process.kill()
        self.process.wait()
        for pipe in (self.stdin, self.stdout):
            try:
                pipe.close()
            except BrokenPipeError:
                pass


class _Stream:
    """Reads stream byte ranges from the records' headers and source files."""

    def __init__(self, records):
        self.starts, self.records = [], []
        self.length = 0
        self.append(records)

    def append(self, records):
        for header, path, size in records:
            self.starts.append(self.length)
            self.records.append((bytes.fromhex(header), path, size))
            self.length += len(header) // 2 + size

    def read(self, start, end):
        parts = []
        index = bisect_right(self.starts, start) - 1
        while start < end:
            header, path, size = self.records[index]
            relative = start - self.starts[index]
            if relative < len(header):
                take = min(len(header) - relative, end - start)
                parts.append(header[relative:relative + take])
            else:
                offset = relative - len(header)
                take = min(size - offset, end - start)
                with open(path, "rb") as source:
                    source.seek(offset)
                    data = source.read(take)
                if len(data) != take:
                    raise EncoderError(f"source file changed during transfer: {path}")
                parts.append(data)
            start += take
            if start - self.starts[index] >= len(header) + size:
                index += 1
        return b"".join(parts)


def _serve():
    source, sink = sys.stdin.buffer, sys.stdout.buffer
    setup = json.loads(source.readline())
    packet_bytes = setup["packet_bytes"]
    stream = _Stream(setup["records"])
    encode(b"\0", packet_bytes, 1, 1)  # Load the codec before declaring readiness.
    sink.write(READY)
    sink.flush()
    while True:
        header = source.read(REQUEST.size)
        if len(header) < REQUEST.size:
            return
        block, start, length, symbols, count = REQUEST.unpack(header)
        if block == APPEND:
            stream.append(json.loads(source.read(length)))
            continue
        packets = encode(stream.read(start, start + length), packet_bytes, symbols, count)
        sink.write(ANSWER.pack(block, len(packets)) + b"".join(packets))
        sink.flush()


if __name__ == "__main__":
    try:
        _serve()
    except (BrokenPipeError, KeyboardInterrupt):
        pass
