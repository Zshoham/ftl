"""Invoke one upload adapter under a hard deadline and verify what the receiver holds."""
from __future__ import annotations

import hashlib
import multiprocessing
import os
from pathlib import Path, PurePosixPath
import signal
import stat
import time

from ftlbench.experiments.types import FileEntry, FileQueue, Files
from ftlbench import registry


def _fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _walk_error(error):
    raise error


def inventory(root: Path) -> dict[str, FileEntry]:
    """Read receiver contents without copying or modifying them."""
    if root.is_symlink():
        raise ValueError("destination root must not be a symlink")
    if not root.exists():
        return {}
    if not root.is_dir():
        raise ValueError("destination root must be a directory")
    entries = {}
    for directory, dirs, names in os.walk(root, followlinks=False, onerror=_walk_error):
        for name in dirs:
            if (Path(directory) / name).is_symlink():
                raise ValueError("destination contains a directory symlink")
        for name in names:
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as body:
                info = os.fstat(body.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise ValueError(f"destination is not a regular file: {relative}")
                digest = hashlib.file_digest(body, "sha256").hexdigest()
                if _fingerprint(info) != _fingerprint(os.fstat(body.fileno())):
                    raise ValueError(f"destination mutated while reading: {relative}")
            entries[relative] = FileEntry(relative, path, info.st_size, digest)
    return entries


def _listed(names) -> str:
    names = sorted(names)
    return ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")


def verify(root: Path, files: Files) -> None:
    """Require exactly ``files`` under ``root``, byte for byte, and no other file or directory."""
    actual = inventory(root)
    expected = {entry.relative: entry for entry in files}
    missing, unexpected = expected.keys() - actual.keys(), actual.keys() - expected.keys()
    if missing:
        raise ValueError(f"missing from the destination: {_listed(missing)}")
    if unexpected:
        raise ValueError(f"not part of the offered workload: {_listed(unexpected)}")
    for name, entry in expected.items():
        if (actual[name].size, actual[name].sha256) != (entry.size, entry.sha256):
            raise ValueError(f"destination content mismatch: {name}")
    needed = {parent.as_posix() for name in expected for parent in PurePosixPath(name).parents} - {"."}
    present = {
        (Path(directory) / name).relative_to(root).as_posix()
        for directory, dirs, _ in os.walk(root, followlinks=False, onerror=_walk_error) for name in dirs
    }
    if present - needed:
        raise ValueError(f"directories not part of the offered workload: {_listed(present - needed)}")


def _worker(pipe, source, files, options, timeout, arrival_s, started):
    os.setsid()
    def cancel(signum, frame):
        raise TimeoutError("trial deadline exceeded")
    signal.signal(signal.SIGTERM, cancel)
    try:
        if arrival_s:
            files = FileQueue(files, arrival_s, timeout, started=started)
        metrics = registry.protocol(options["protocol"]).upload(source, files, options, timeout)
        pipe.send({"status": "ok", "candidate_metrics": metrics})
    except Exception as exc:
        pipe.send({"status": "error", "error": f"{type(exc).__name__}: {str(exc)[:4096]}"})
    finally:
        pipe.close()


def invoke(source, files, options, timeout, *, arrival_s=(), started=None):
    """Isolate clients so even DNS or a trickling peer cannot defeat the deadline."""
    context = multiprocessing.get_context("fork")
    incoming, outgoing = context.Pipe(duplex=False)
    started = time.monotonic() if started is None else started
    worker = context.Process(target=_worker,
                             args=(outgoing, source, files, options, timeout, arrival_s, started))
    worker.start()
    outgoing.close()
    try:
        if not incoming.poll(timeout):
            raise TimeoutError("trial deadline exceeded")
        try:
            return incoming.recv()
        except EOFError:
            raise RuntimeError("upload worker exited without a result") from None
    finally:
        incoming.close()
        worker.join(timeout=.1)
        if worker.is_alive():
            worker.terminate()  # Lets SSH/BSR adapters reap their child processes.
            worker.join(timeout=2)
        if worker.is_alive():
            worker.kill()
            worker.join()
        worker.close()


__all__ = ["inventory", "invoke", "verify"]
