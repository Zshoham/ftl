"""Shared contract for real upload benchmark adapters."""
from dataclasses import dataclass
import math
from pathlib import Path
from typing import Any, Mapping, Sequence
import time


@dataclass(frozen=True)
class FileEntry:
    relative: str
    path: Path
    size: int
    sha256: str


class FileQueue:
    """One-shot arrival queue. Empty means idle; ``closed`` means no future arrivals."""

    def __init__(self, entries: Sequence[FileEntry], arrival_s: Sequence[float],
                 timeout: float, *, started: float | None = None):
        if len(entries) != len(arrival_s):
            raise ValueError("each queued file needs an arrival time")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or \
                not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("queue timeout must be finite and positive")
        previous = 0.0
        for arrival in arrival_s:
            if isinstance(arrival, bool) or not isinstance(arrival, (int, float)) or \
                    not math.isfinite(arrival) or arrival < previous:
                raise ValueError("arrival times must be finite, nonnegative and nondecreasing")
            previous = arrival
        self._entries = entries
        self._arrival_s = arrival_s
        self._index = 0
        self.started = time.monotonic() if started is None else started
        self.deadline = self.started + timeout
        self.total_files = len(entries)
        self.total_bytes = sum(entry.size for entry in entries)

    @property
    def closed(self) -> bool:
        return self._index == len(self._entries)

    @property
    def next_arrival_s(self) -> float | None:
        return None if self.closed else self._arrival_s[self._index]

    def poll(self) -> tuple[FileEntry, ...]:
        now = time.monotonic()
        if now >= self.deadline:
            raise TimeoutError("trial deadline exceeded")
        first = self._index
        while not self.closed and self._arrival_s[self._index] <= now - self.started:
            self._index += 1
        return tuple(self._entries[first:self._index])

    def wait(self) -> tuple[FileEntry, ...]:
        """Wait for ready files without tying the arrival clock to transfer completion."""
        while not self.closed:
            ready = self.poll()
            if ready:
                return ready
            time.sleep(max(0, min(self.deadline, self.started + self._arrival_s[self._index])
                               - time.monotonic()))
        return ()

    def __iter__(self):
        while not self.closed:
            yield from self.wait()


# Batch adapters receive a snapshot; streaming adapters receive a one-shot queue.
# Both upload exactly the offered names and enforce one total wall-clock deadline.
Files = Sequence[FileEntry] | FileQueue
Options = Mapping[str, Any]
