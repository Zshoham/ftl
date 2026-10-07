"""Deterministic workload files.

Each file is generated with SHAKE-256 from the seed, relative path and
64-KiB block index. It never depends on Python's random implementation, wall
clock, file order or the candidate. Changing that algorithm requires a new
experiment schema version. Saved experiment.json is a complete input, not a patch.
File modes are 0644, directory modes 0755, and modification times are fixed at
2000-01-01 UTC, including empty files and directories.
"""

import hashlib
from itertools import chain
import json
import os
from pathlib import Path

from ftlbench.experiments.document import Experiment
from ftlbench.experiments.types import FileEntry

_BLOCK_BYTES = 65536


def generate_workload(experiment: Experiment, root) -> list[FileEntry]:
    """Create deterministic files in a new directory; never overwrite source data."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=False)
    entries = []
    for entry in experiment.offered_files:
        path = root / entry["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        identity = json.dumps([1, experiment.seed, entry["path"]], ensure_ascii=True,
                              separators=(",", ":")).encode("ascii")
        prefix = hashlib.shake_256(identity + b"\x00")
        digest = hashlib.sha256()
        remaining = entry["size_bytes"]
        block_index = 0
        with path.open("xb") as stream:
            while remaining:
                generator = prefix.copy()
                generator.update(block_index.to_bytes(8, "big"))
                block = generator.digest(min(_BLOCK_BYTES, remaining))
                stream.write(block)
                digest.update(block)
                remaining -= len(block)
                block_index += 1
        entries.append(FileEntry(entry["path"], path, entry["size_bytes"], digest.hexdigest()))
    for path in chain(root.rglob("*"), (root,)):
        path.chmod(0o755 if path.is_dir() else 0o644)
        os.utime(path, (946684800, 946684800))
    return entries
