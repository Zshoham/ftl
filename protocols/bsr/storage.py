"""BSR's sender spool and receiver staging.

A sent file travels as one byte stream: a 4-byte length, a JSON manifest
``{"path", "size", "sha256"}`` and the file body. The sender copies each file
into a private spool before sending it, so the bytes it promised cannot change
under it. The receiver assembles chunks in any order in a staging directory,
reserving twice each stream's size (the assembly and the verified body), checks
the SHA-256, fsyncs the body and publishes it into the output tree with a hard
link, refusing to replace an existing file. The staging directory must be
outside the output tree and on its filesystem.
"""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import tempfile

from ftlbench.api import open_destination, relative_parts

_MAX_MANIFEST_BYTES = 4096
# The most a stream adds to its file: the length prefix and the largest manifest.
STREAM_OVERHEAD_BYTES = 4 + _MAX_MANIFEST_BYTES


class CapacityError(Exception):
    """Admission would exceed the configured spool or staging budget."""


def _fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _write_all(fd, data, offset):
    view = memoryview(data)
    while view:
        written = os.pwrite(fd, view, offset)
        if written <= 0:
            raise OSError("short file write")
        view = view[written:]
        offset += written


def _read_exact(fd, length, offset):
    chunks = []
    while length:
        chunk = os.pread(fd, length, offset)
        if not chunk:
            raise OSError("short file read")
        chunks.append(chunk)
        offset += len(chunk)
        length -= len(chunk)
    return b"".join(chunks)


def _private_directory(path):
    path = Path(os.path.abspath(path))
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("state directory must be a real directory")
    return path


@dataclass
class _Source:
    snapshot: Path
    header: bytes
    manifest: dict
    total: int


class SourceStore:
    """Immutable copies of the files being sent, bounded by ``max_bytes``."""

    def __init__(self, state_dir, max_bytes):
        if max_bytes <= 0:
            raise ValueError("source spool budget must be positive")
        self.temp = tempfile.TemporaryDirectory(prefix="send-", dir=_private_directory(state_dir))
        self.max_bytes, self.used = max_bytes, 0
        self.entries = {}

    def snapshot(self, file_id, path, name):
        """Copy ``path`` into the spool as stream ``file_id`` named ``name``; return the stream length."""
        relative_parts(name)
        if file_id in self.entries:
            raise ValueError("duplicate active source ID")
        path = Path(os.path.abspath(path))
        source = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        destination = Path(self.temp.name) / str(file_id)
        try:
            before = os.fstat(source)
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("source must be a regular file")
            if self.used + before.st_size > self.max_bytes:
                raise CapacityError("source spool full")
            digest = hashlib.sha256()
            with destination.open("xb") as output:
                remaining = before.st_size
                while remaining:
                    chunk = os.read(source, min(1024 * 1024, remaining))
                    if not chunk:
                        raise OSError("source changed while snapshotting")
                    output.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
            if (_fingerprint(before) != _fingerprint(os.fstat(source))
                    or _fingerprint(before) != _fingerprint(os.stat(path, follow_symlinks=False))):
                raise OSError("source changed while snapshotting")
            manifest = {"path": name, "size": before.st_size, "sha256": digest.hexdigest()}
            encoded = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode("utf-8")
            if len(encoded) > _MAX_MANIFEST_BYTES:
                raise ValueError("manifest too large")
            header = struct.pack("!I", len(encoded)) + encoded
            total = len(header) + before.st_size
            if self.used + total > self.max_bytes:
                raise CapacityError("source spool full")
            self.entries[file_id] = _Source(destination, header, manifest, total)
            self.used += total
            return total
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
        finally:
            os.close(source)

    def info(self, file_id):
        return dict(self.entries[file_id].manifest)

    def read(self, file_id, offset, length):
        entry = self.entries[file_id]
        if offset < 0 or length <= 0 or offset + length > entry.total:
            raise ValueError("source read out of bounds")
        prefix = entry.header[offset:min(offset + length, len(entry.header))]
        body_count = length - len(prefix)
        if not body_count:
            return prefix
        fd = os.open(entry.snapshot, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            return prefix + _read_exact(fd, body_count, max(0, offset - len(entry.header)))
        finally:
            os.close(fd)

    def release(self, file_id):
        entry = self.entries.pop(file_id)
        entry.snapshot.unlink()
        self.used -= entry.total

    def close(self):
        self.temp.cleanup()
        self.entries.clear()


class ReceiverStore:
    """Out-of-order assembly in ``state_dir`` and verified, durable publication into ``output_dir``."""

    def __init__(self, output_dir, state_dir, *, max_file_bytes, max_staging_bytes, max_active_files):
        if min(max_file_bytes, max_staging_bytes, max_active_files) <= 0:
            raise ValueError("receiver limits must be positive")
        output = Path(os.path.abspath(output_dir))
        missing = []
        parent = output
        while not parent.exists():
            missing.append(parent)
            parent = parent.parent
        output.mkdir(parents=True, exist_ok=True)
        # File publication cannot be durable if a newly created output ancestor
        # can disappear after a crash.
        for directory in reversed(missing):
            fd = os.open(directory.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        self.root_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            state = _private_directory(state_dir)
            if state.is_relative_to(output):
                raise ValueError("receiver state must be outside the output directory")
            if os.stat(state).st_dev != os.fstat(self.root_fd).st_dev:
                raise ValueError("receiver state must be on output filesystem")
            self.temp = tempfile.TemporaryDirectory(prefix="receive-", dir=state)
            self.stage_fd = os.open(self.temp.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except BaseException:
            os.close(self.root_fd)
            raise
        self.max_file = max_file_bytes
        self.max_staging = max_staging_bytes
        self.max_active = max_active_files
        self.used = 0
        self.active = {}
        self.completed = {}

    def write(self, file_id, total_bytes, offset, data):
        if (file_id < 0 or not 4 < total_bytes <= self.max_file + STREAM_OVERHEAD_BYTES or offset < 0 or not data
                or offset + len(data) > total_bytes):
            raise ValueError("received file bounds invalid")
        if file_id in self.completed:
            return
        if file_id not in self.active:
            if len(self.active) + len(self.completed) >= self.max_active or self.used + 2 * total_bytes > self.max_staging:
                raise CapacityError("receiver staging exhausted")
            fd = os.open(str(file_id), os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=self.stage_fd)
            try:
                os.ftruncate(fd, total_bytes)
            finally:
                os.close(fd)
            self.active[file_id] = total_bytes
            self.used += 2 * total_bytes
        elif self.active[file_id] != total_bytes:
            raise ValueError("file size changed inside transfer")
        fd = os.open(str(file_id), os.O_RDWR | os.O_NOFOLLOW, dir_fd=self.stage_fd)
        try:
            _write_all(fd, data, offset)
        finally:
            os.close(fd)

    def _manifest(self, fd, total):
        length = struct.unpack("!I", _read_exact(fd, 4, 0))[0]
        if not 0 < length <= _MAX_MANIFEST_BYTES or length + 4 > total:
            raise ValueError("invalid file manifest size")
        manifest = json.loads(_read_exact(fd, length, 4).decode("utf-8"))
        if not isinstance(manifest, dict) or set(manifest) != {"path", "size", "sha256"}:
            raise ValueError("invalid file manifest")
        relative_parts(manifest["path"])
        size, digest = manifest["size"], manifest["sha256"]
        if isinstance(size, bool) or not isinstance(size, int) or not 0 <= size <= self.max_file or size + length + 4 != total:
            raise ValueError("manifest file size mismatch")
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError("invalid file hash")
        return manifest, length + 4

    def commit(self, file_id):
        """Verify a fully received stream and publish its file; idempotent per ``file_id``."""
        if file_id in self.completed:
            return dict(self.completed[file_id])
        total = self.active[file_id]
        fd = os.open(str(file_id), os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.stage_fd)
        body_name = f"body-{file_id}"
        body_fd = parent = None
        try:
            manifest, position = self._manifest(fd, total)
            body_fd = os.open(body_name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=self.stage_fd)
            digest = hashlib.sha256()
            start = position
            while position < total:
                chunk = _read_exact(fd, min(1024 * 1024, total - position), position)
                _write_all(body_fd, chunk, position - start)
                digest.update(chunk)
                position += len(chunk)
            if digest.hexdigest() != manifest["sha256"]:
                raise ValueError("file SHA256 mismatch")
            os.fsync(body_fd)
            os.close(body_fd)
            body_fd = None
            parent, name = open_destination(self.root_fd, manifest["path"])
            # A hard link publishes the whole file at once and never replaces an existing name.
            os.link(body_name, name, src_dir_fd=self.stage_fd, dst_dir_fd=parent, follow_symlinks=False)
            os.fsync(parent)
            os.unlink(str(file_id), dir_fd=self.stage_fd)
            self.used -= 2 * total
            del self.active[file_id]
            self.completed[file_id] = manifest
            return dict(manifest)
        finally:
            os.close(fd)
            if body_fd is not None:
                os.close(body_fd)
            if parent is not None:
                os.close(parent)
            try:
                os.unlink(body_name, dir_fd=self.stage_fd)
            except FileNotFoundError:
                pass

    def forget(self, file_id):
        self.completed.pop(file_id, None)

    def close(self):
        os.close(self.stage_fd)
        os.close(self.root_fd)
        self.temp.cleanup()
        self.active.clear()
        self.completed.clear()
