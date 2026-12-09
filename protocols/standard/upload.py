"""What the standard upload adapters share besides their own transports.

Every adapter uses the whole-upload deadline and the release of a Workload's
files as they arrive; FTP, HTTP and streaming SSH also validate each file's
relative path with :func:`workload_parts`, and the SSH family and Kermit read
a native tool's stderr with :func:`read_stderr`.
"""
from __future__ import annotations

import math
from pathlib import Path
import time
from typing import Any, BinaryIO

from ftlbench.api import FileQueue, Files

_STDERR_LIMIT = 64 * 1024


def deadline(timeout: float, files: Files | None = None) -> float:
    """The monotonic instant the upload must finish by: ``timeout`` from now, or the queue's earlier deadline."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) \
            or timeout <= 0:
        raise ValueError("timeout must be a finite positive number")
    instant = time.monotonic() + timeout
    return min(instant, files.deadline) if isinstance(files, FileQueue) else instant


def remaining(deadline: float) -> float:
    """Seconds left before ``deadline``; ``TimeoutError`` once it has passed."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("upload deadline exceeded")
    return left


def ready_batches(files: FileQueue, deadline: float):
    """Each batch of files the queue releases, waiting idle until the next arrival, until it closes."""
    while not files.closed:
        remaining(deadline)
        ready = files.poll()
        if ready:
            yield ready
        else:
            arrival = files.next_arrival_s
            if arrival is not None:
                time.sleep(max(0, min(deadline, files.started + arrival) - time.monotonic()))


def entries(files: Files, deadline: float):
    """Every offered file in order, each as soon as it has arrived."""
    if isinstance(files, FileQueue):
        for ready in ready_batches(files, deadline):
            yield from ready
    else:
        yield from files


def path_component(value: object, label: str) -> str:
    """``value`` if it is one safe path component; ``ValueError`` naming ``label`` otherwise."""
    if not isinstance(value, str) or not value or value in (".", ".."):
        raise ValueError(f"invalid {label}")
    if "/" in value or "\\" in value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"invalid {label}")
    return value


def workload_parts(relative: str) -> tuple[str, ...]:
    """The components of a workload file's relative path, each a safe path component."""
    if not isinstance(relative, str) or not relative or relative.startswith("/"):
        raise ValueError("invalid workload relative path")
    parts = tuple(relative.split("/"))
    for part in parts:
        path_component(part, "workload relative path")
    return parts


def entry_file(entry: object) -> tuple[BinaryIO, int]:
    """The workload file opened for reading, and its declared size."""
    size = getattr(entry, "size")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise ValueError("invalid workload file size")
    return Path(getattr(entry, "path")).open("rb"), size


def read_stderr(stream: Any) -> str:
    """A native tool's captured stderr from the start, as text, cut at 64 KiB."""
    stream.seek(0)
    data = stream.read(_STDERR_LIMIT + 1)
    truncated = len(data) > _STDERR_LIMIT
    text = data[:_STDERR_LIMIT].decode("utf-8", errors="replace").strip()
    if truncated:
        text += "\n[stderr truncated]"
    return text
