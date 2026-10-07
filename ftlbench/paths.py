"""Safe publication paths beneath a receiver's delivery directory.

Optional helpers for protocol receivers written in Python: they turn a relative
workload path received over the wire into directories created and opened
without following symlinks, so a hostile or buggy sender cannot write outside
the delivery directory.
"""
from __future__ import annotations

import os


def relative_parts(name: str) -> list[str]:
    """The components of a relative POSIX path, or ``ValueError`` if it could escape or is not canonical."""
    if not isinstance(name, str) or not name or len(name.encode("utf-8")) > 1024:
        raise ValueError("invalid destination name")
    parts = name.split("/")
    if "\\" in name or "\x00" in name or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"unsafe destination name: {name[:200]!r}")
    return parts


def open_destination(root_fd: int, name: str) -> tuple[int, str]:
    """Create ``name``'s parent directories under ``root_fd`` and return ``(parent_fd, leaf)``.

    Directories are created as needed and opened with ``O_NOFOLLOW``; their
    creation is fsynced. The caller owns and must close ``parent_fd``.
    """
    parts = relative_parts(name)
    parent = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, mode=0o700, dir_fd=parent)
                os.fsync(parent)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        return parent, parts[-1]
    except BaseException:
        os.close(parent)
        raise


__all__ = ["open_destination", "relative_parts"]
