"""Shared contract for real upload benchmark adapters."""
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence


@dataclass(frozen=True)
class FileEntry:
    relative: str
    path: Path
    size: int
    sha256: str


# Each adapter uploads exactly ``files`` under their relative names beneath the
# destination its lab integration names. Raise on any failure. ``timeout`` is a
# total wall-clock deadline, not a per-file timeout.
Files = Sequence[FileEntry]
Options = Mapping[str, Any]
