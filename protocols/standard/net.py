"""Real FTP and HTTP PUT upload benchmark adapters."""
from __future__ import annotations

import ftplib
import http.client
import math
import os
from pathlib import Path
import time
from typing import BinaryIO
from urllib.parse import quote, urlsplit

from ftlbench.api import FileQueue, Files, Options

_CHUNK_BYTES = 256 * 1024
_MAX_RESPONSE_BYTES = 1024 * 1024


def _deadline(timeout: float) -> float:
    timeout = float(timeout)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be finite and positive")
    return time.monotonic() + timeout


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("upload deadline exceeded")
    return remaining


def _ready_batches(files: FileQueue, deadline: float):
    while not files.closed:
        _remaining(deadline)
        ready = files.poll()
        if ready:
            yield ready
        else:
            arrival = files.next_arrival_s
            if arrival is not None:
                time.sleep(max(0, min(deadline, files.started + arrival) - time.monotonic()))


def _entries(files: Files, deadline: float):
    if isinstance(files, FileQueue):
        for ready in _ready_batches(files, deadline):
            yield from ready
    else:
        yield from files


def _component(value: object, label: str) -> str:
    if not isinstance(value, str) or not value or value in (".", ".."):
        raise ValueError(f"invalid {label}")
    if "/" in value or "\\" in value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"invalid {label}")
    return value


def _relative_parts(relative: str) -> tuple[str, ...]:
    if not isinstance(relative, str) or not relative or relative.startswith("/"):
        raise ValueError("invalid workload relative path")
    parts = tuple(relative.split("/"))
    for part in parts:
        _component(part, "workload relative path")
    return parts


def _entry_file(entry: object) -> tuple[BinaryIO, int]:
    size = getattr(entry, "size")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise ValueError("invalid workload file size")
    return Path(getattr(entry, "path")).open("rb"), size


def _stream_exact(file: BinaryIO, size: int, send, deadline: float) -> None:
    remaining = size
    while remaining:
        _remaining(deadline)
        block = file.read(min(_CHUNK_BYTES, remaining))
        if not block:
            raise OSError("workload file ended during upload")
        send(block)
        remaining -= len(block)
    if file.read(1):
        raise OSError("workload file grew during upload")


def _ftp_path_parts(path: object) -> tuple[bool, tuple[str, ...]]:
    if not isinstance(path, str) or not path or "\x00" in path or "\\" in path:
        raise ValueError("invalid FTP path")
    absolute = path.startswith("/")
    parts = tuple(part for part in path.split("/") if part)
    for part in parts:
        _component(part, "FTP path")
    return absolute, parts


def _ftp_timeout(ftp: ftplib.FTP, deadline: float) -> float:
    remaining = _remaining(deadline)
    ftp.timeout = remaining
    if ftp.sock is not None:
        ftp.sock.settimeout(remaining)
    return remaining


def _ftp_cwd_or_create(ftp: ftplib.FTP, part: str, deadline: float) -> None:
    _ftp_timeout(ftp, deadline)
    try:
        ftp.cwd(part)
        return
    except ftplib.error_perm as original:
        _ftp_timeout(ftp, deadline)
        try:
            ftp.mkd(part)
        except ftplib.error_perm:
            # A concurrent creator may have won; CWD below decides whether the
            # component is usable rather than treating every 550 as "exists".
            pass
        _ftp_timeout(ftp, deadline)
        try:
            ftp.cwd(part)
        except ftplib.Error:
            raise original


def _ftp_make_directory(ftp: ftplib.FTP, path: str, deadline: float) -> None:
    """MKD one directory below the session's working directory; an existing one is fine.

    Any other refusal surfaces as the following STOR's error, so a 550 here is
    never treated as success on its own.
    """
    _ftp_timeout(ftp, deadline)
    try:
        ftp.mkd(path)
    except ftplib.error_perm:
        pass


def _ftp_store(ftp: ftplib.FTP, name: str, source: BinaryIO, size: int, deadline: float) -> None:
    _ftp_timeout(ftp, deadline)
    data = ftp.transfercmd("STOR " + name)
    try:
        def send(block: bytes) -> None:
            data.settimeout(_remaining(deadline))
            data.sendall(block)

        _stream_exact(source, size, send, deadline)
    finally:
        data.close()
    _ftp_timeout(ftp, deadline)
    ftp.voidresp()


def upload_ftp(source: Path, files: Files, options: Options, timeout: float) -> None:
    """Upload via FTP; options: host, port=21, user='anonymous', password_env,
    path='/' (the persistent destination).

    ``password_env`` names an environment variable; its value is never included
    in errors.
    """
    del source
    deadline = _deadline(timeout)
    if isinstance(files, FileQueue):
        deadline = min(deadline, files.deadline)
    host = options.get("host")
    if not isinstance(host, str) or not host or any(c in host for c in "\r\n\x00"):
        raise ValueError("FTP host is required")
    port = options.get("port", 21)
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("invalid FTP port")
    user = options.get("user", "anonymous")
    if not isinstance(user, str) or not user or any(c in user for c in "\r\n\x00"):
        raise ValueError("invalid FTP user")
    password_env = options.get("password_env")
    if password_env is not None and (not isinstance(password_env, str) or not password_env):
        raise ValueError("invalid FTP password environment variable name")
    password = None
    if password_env is not None:
        try:
            password = os.environ[password_env]
        except KeyError as exc:
            raise ValueError(f"FTP password environment variable {password_env!r} is not set") from exc
    absolute, base_parts = _ftp_path_parts(options.get("path", "/"))

    ftp = ftplib.FTP()
    try:
        ftp.connect(host, port, timeout=_remaining(deadline))
        _ftp_timeout(ftp, deadline)
        if password is None:
            ftp.login(user=user)
        else:
            ftp.login(user=user, passwd=password)
        ftp.set_pasv(True)
        if absolute:
            _ftp_timeout(ftp, deadline)
            ftp.cwd("/")
        for part in base_parts:
            _ftp_cwd_or_create(ftp, part, deadline)
        # Every exchange is a round trip, which dominates on a slow link: the
        # session stays in the destination, sets binary mode once, names each
        # file by its relative path, and creates each directory with one MKD.
        _ftp_timeout(ftp, deadline)
        ftp.voidcmd("TYPE I")
        made: set[tuple[str, ...]] = set()
        for entry in _entries(files, deadline):
            parts = _relative_parts(entry.relative)
            for depth in range(1, len(parts)):
                if parts[:depth] not in made:
                    _ftp_make_directory(ftp, "/".join(parts[:depth]), deadline)
                    made.add(parts[:depth])
            with _entry_file(entry)[0] as body:
                _ftp_store(ftp, "/".join(parts), body, entry.size, deadline)
    except ftplib.Error as exc:
        detail = str(exc)
        if password:
            detail = detail.replace(password, "<redacted>")
        raise OSError(f"FTP transfer failed: {detail[:1024]}") from None
    finally:
        try:
            if ftp.sock is not None:
                ftp.close()
        except OSError:
            pass


def _http_target(base_path: str, parts: tuple[str, ...]) -> str:
    prefix = base_path.rstrip("/")
    encoded = "/".join(quote(part, safe="") for part in parts)
    return prefix + "/" + encoded


def _drain_response(response: http.client.HTTPResponse, deadline: float, transport) -> None:
    total = 0
    while True:
        if response.isclosed():
            return
        transport.settimeout(_remaining(deadline))
        block = response.read1(min(_CHUNK_BYTES, _MAX_RESPONSE_BYTES + 1 - total))
        if not block:
            return
        total += len(block)
        if total > _MAX_RESPONSE_BYTES:
            raise OSError("HTTP response body exceeds benchmark limit")


def upload_http(source: Path, files: Files, options: Options, timeout: float) -> None:
    """Upload using PUT over one keep-alive connection; options: fixed base url.
    The base URL must use plain HTTP and contain no credentials, query, or fragment.
    Redirects are rejected rather than followed.
    """
    del source
    deadline = _deadline(timeout)
    if isinstance(files, FileQueue):
        deadline = min(deadline, files.deadline)
    raw_url = options.get("url")
    if not isinstance(raw_url, str) or not raw_url:
        raise ValueError("HTTP url is required")
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("malformed HTTP url") from exc
    if parsed.scheme != "http" or not parsed.hostname:
        raise ValueError("HTTP url must be an http base URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("HTTP url credentials are not allowed")
    if parsed.query or parsed.fragment:
        raise ValueError("HTTP url query and fragment are not allowed")
    if any(c in parsed.path for c in "\r\n\x00"):
        raise ValueError("malformed HTTP url path")
    connection = http.client.HTTPConnection(parsed.hostname, port=port, timeout=_remaining(deadline))
    try:
        connection.connect()
        for entry in _entries(files, deadline):
            if isinstance(files, FileQueue) and connection.sock is None:
                raise ConnectionError("HTTP server closed the persistent upload connection")
            parts = _relative_parts(entry.relative)
            body, size = _entry_file(entry)
            try:
                connection.timeout = _remaining(deadline)
                if connection.sock is not None:
                    connection.sock.settimeout(_remaining(deadline))
                target = _http_target(parsed.path, parts)
                connection.putrequest("PUT", target)
                connection.putheader("Content-Length", str(size))
                connection.putheader("Content-Type", "application/octet-stream")
                connection.endheaders()

                def send(block: bytes) -> None:
                    if connection.sock is None:
                        raise ConnectionError("HTTP connection closed during upload")
                    connection.sock.settimeout(_remaining(deadline))
                    connection.send(block)

                _stream_exact(body, size, send, deadline)
                if connection.sock is not None:
                    connection.sock.settimeout(_remaining(deadline))
                transport = connection.sock
                response = connection.getresponse()
                status = response.status
                _drain_response(response, deadline, transport)
                if not 200 <= status < 300:
                    raise OSError(f"HTTP upload failed with status {status}")
            finally:
                body.close()
    finally:
        connection.close()
