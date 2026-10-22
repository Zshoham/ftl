"""Real rsync-over-SSH and legacy-SCP upload benchmark adapters."""
from __future__ import annotations

from contextlib import contextmanager
import math
import os
import re
import shlex
import subprocess
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any

from ftlbench.api import FileQueue, Files, Options, stop_process
from .net import _ready_batches, _relative_parts

_STDERR_LIMIT = 64 * 1024
_STOP_GRACE_SECONDS = 0.25
_SAFE_USER = re.compile(r"[A-Za-z0-9._-]+\Z")
_SAFE_HOST = re.compile(r"[A-Za-z0-9._:%-]+\Z")


def _required_string(options: Options, name: str) -> str:
    value = options.get(name)
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _endpoint(options: Options) -> tuple[str, str, int, str, str | None, str]:
    host = _required_string(options, "host")
    if host.startswith("-") or not _SAFE_HOST.fullmatch(host):
        raise ValueError("host contains unsupported characters")

    user_value = options.get("user")
    if user_value is not None:
        if not isinstance(user_value, str) or not _SAFE_USER.fullmatch(user_value):
            raise ValueError("user contains unsupported characters")
        if user_value.startswith("-"):
            raise ValueError("user contains unsupported characters")
    user = user_value

    port_value: Any = options.get("port", 22)
    if isinstance(port_value, bool):
        raise ValueError("port must be an integer from 1 to 65535")
    try:
        port = int(port_value)
    except (TypeError, ValueError):
        raise ValueError("port must be an integer from 1 to 65535") from None
    if str(port) != str(port_value) or not 1 <= port <= 65535:
        raise ValueError("port must be an integer from 1 to 65535")

    remote_base = _required_string(options, "path")
    remote_path = PurePosixPath(remote_base)
    if not remote_path.is_absolute():
        raise ValueError("path must be an absolute remote path")
    if any(ord(character) < 32 or ord(character) == 127 for character in remote_base):
        raise ValueError("path contains unsupported control characters")

    known_hosts = _required_string(options, "known_hosts")
    if any(ord(c) < 32 or ord(c) == 127 for c in known_hosts):
        raise ValueError("known_hosts contains unsupported control characters")

    identity_value = options.get("identity_file")
    if identity_value is not None and (
        not isinstance(identity_value, str) or not identity_value or "\x00" in identity_value
    ):
        raise ValueError("identity_file must be a non-empty path string")

    endpoint = f"{user}@{host}" if user else host
    remote_spec_host = f"{user}@[{host}]" if user and ":" in host else endpoint
    if user is None and ":" in host:
        remote_spec_host = f"[{host}]"
    destination = str(remote_path)
    return endpoint, remote_spec_host, port, known_hosts, identity_value, destination


def _deadline(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("timeout must be a finite positive number")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a finite positive number")
    return time.monotonic() + timeout


def _ssh_options(port: int, known_hosts: str, identity_file: str | None) -> list[str]:
    options = [
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={shlex.quote(known_hosts)}",
        "-o",
        "Compression=no",
        "-p",
        str(port),
    ]
    if identity_file is not None:
        options.extend(("-o", "IdentitiesOnly=yes", "-i", identity_file))
    return options


def _read_stderr(stream: Any) -> str:
    stream.seek(0)
    data = stream.read(_STDERR_LIMIT + 1)
    truncated = len(data) > _STDERR_LIMIT
    text = data[:_STDERR_LIMIT].decode("utf-8", errors="replace").strip()
    if truncated:
        text += "\n[stderr truncated]"
    return text


def _run(
    arguments: list[str], deadline: float, stage: str, sensitive_values: tuple[str, ...]
) -> None:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError(f"{stage} timed out")

    with tempfile.TemporaryFile() as stderr:
        try:
            process = subprocess.Popen(
                arguments,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=stderr,
                start_new_session=True,
            )
        except FileNotFoundError:
            raise RuntimeError(f"required executable not found: {arguments[0]}") from None
        except OSError as error:
            raise RuntimeError(f"could not start {arguments[0]}: {error.strerror or error}") from None

        try:
            return_code = process.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            stop_process(process, term_timeout=_STOP_GRACE_SECONDS, group=True)
            raise TimeoutError(f"{stage} timed out") from None
        except BaseException:
            stop_process(process, term_timeout=_STOP_GRACE_SECONDS, group=True)
            raise

        if return_code:
            detail = _read_stderr(stderr)
            for value in sensitive_values:
                if value:
                    detail = detail.replace(value, "<redacted>")
            suffix = f": {detail}" if detail else ""
            raise RuntimeError(f"{stage} failed with exit status {return_code}{suffix}")


def _prepare(
    source: Path, options: Options, timeout: float, *,
    deadline: float | None = None, transport_options: tuple[str, ...] = (),
) -> tuple[float, list[str], str, str, str, tuple[str, ...]]:
    if not isinstance(source, Path) or not source.is_dir():
        raise ValueError("source must be an existing directory")
    if deadline is None:
        deadline = _deadline(timeout)
    endpoint, remote_spec_host, port, known_hosts, identity_file, destination = _endpoint(options)
    ssh_options = _ssh_options(port, known_hosts, identity_file)
    # The isolated comparison lab supplies /dev/null so host SSH configuration
    # cannot change routing, ciphers, or connection sharing between repetitions.
    if "ssh_config" in options:
        ssh_options.extend(("-F", _required_string(options, "ssh_config")))
    ssh_options.extend(transport_options)
    sensitive = tuple(value for value in (identity_file,) if value is not None)
    mkdir_command = f"mkdir -p -- {shlex.quote(destination)}"
    _run(
        ["ssh", *ssh_options, "--", endpoint, mkdir_command],
        deadline,
        "remote directory setup",
        sensitive,
    )
    return deadline, ssh_options, remote_spec_host, destination, identity_file or "", sensitive



@contextmanager
def _stream_transport(source: Path, files: FileQueue, options: Options, timeout: float):
    """One foreground ControlMaster; slaves must never fall back to fresh SSH."""
    if not isinstance(source, Path) or not source.is_dir():
        raise ValueError("source must be an existing directory")
    deadline = min(_deadline(timeout), files.deadline)
    endpoint, _, port, known_hosts, identity, _ = _endpoint(options)
    master_options = _ssh_options(port, known_hosts, identity)
    if "ssh_config" in options:
        master_options.extend(("-F", _required_string(options, "ssh_config")))
    with tempfile.TemporaryDirectory(prefix="ftl-ssh-") as directory, tempfile.TemporaryFile() as stderr:
        control_path = str(Path(directory) / "control")
        try:
            master = subprocess.Popen(
                ["ssh", "-M", "-N", "-o", "ControlPersist=no", "-S", control_path,
                 *master_options, "--", endpoint],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr,
                start_new_session=True,
            )
        except FileNotFoundError:
            raise RuntimeError("required executable not found: ssh") from None
        except OSError as error:
            raise RuntimeError(f"could not start ssh: {error.strerror or error}") from None
        try:
            while not Path(control_path).exists():
                status = master.poll()
                if status is not None:
                    detail = _read_stderr(stderr)
                    if identity:
                        detail = detail.replace(identity, "<redacted>")
                    raise RuntimeError(f"SSH transport failed with exit status {status}: {detail}")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("SSH transport setup timed out")
                time.sleep(min(0.01, remaining))
            transport_options = (
                "-o", f"ControlPath={shlex.quote(control_path)}",
                "-o", "ControlMaster=no", "-o", "ProxyCommand=false",
            )
            yield _prepare(
                source, options, timeout, deadline=deadline, transport_options=transport_options,
            )
        finally:
            stop_process(master, term_timeout=_STOP_GRACE_SECONDS, group=True)


def _upload_stream(source: Path, files: FileQueue, options: Options, timeout: float, *, scp: bool) -> None:
    with _stream_transport(source, files, options, timeout) as prepared:
        deadline, ssh_options, remote_host, destination, _, sensitive = prepared
        leaf = PurePosixPath(destination).name
        if scp and not leaf:
            raise ValueError("SCP requires a dedicated destination directory, not /")
        for ready in _ready_batches(files, deadline):
            for entry in ready:
                _relative_parts(entry.relative)
            # Native tools take fixed inputs. Only stage this released batch;
            # arrivals during a command accumulate for the next invocation.
            # Keep hard-link staging on the workload filesystem, not /tmp.
            with tempfile.TemporaryDirectory(prefix=".ftl-native-source-", dir=source) as container:
                staged = Path(container) / (leaf if scp else "source")
                staged.mkdir()
                for entry in ready:
                    path = staged / entry.relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    os.link(entry.path, path)
                if scp:
                    scp_options = ssh_options.copy()
                    scp_options[scp_options.index("-p")] = "-P"
                    remote_parent = str(PurePosixPath(destination).parent)
                    arguments = [
                        "scp", "-O", "-r", *scp_options, "--", str(staged),
                        f"{remote_host}:{shlex.quote(remote_parent)}/",
                    ]
                else:
                    arguments = [
                        "rsync", "--archive", "--checksum", "--protect-args",
                        "--rsh", shlex.join(["ssh", *ssh_options]), "--",
                        f"{staged}/", f"{remote_host}:{destination}/",
                    ]
                _run(arguments, deadline, "SCP transfer" if scp else "rsync transfer", sensitive)

def upload_rsync(source: Path, files: Files, options: Options, timeout: float) -> None:
    """Upload with rsync over SSH.

    Required options are ``host``, absolute remote ``path``, and ``known_hosts``.
    ``user``, ``identity_file`` and ``ssh_config`` are optional; ``port`` defaults to 22.
    ``--checksum`` compares content, not size and modification time.
    """
    if isinstance(files, FileQueue):
        _upload_stream(source, files, options, timeout, scp=False)
        return
    del files  # The workload directory itself is rsync's authoritative input.
    deadline, ssh_options, remote_host, destination, _, sensitive = _prepare(
        source, options, timeout
    )
    remote_shell = shlex.join(["ssh", *ssh_options])
    source_contents = f"{source.resolve()}/"
    remote_destination = f"{remote_host}:{destination}/"
    _run(
        [
            "rsync",
            "--archive",
            "--checksum",
            "--protect-args",
            "--rsh",
            remote_shell,
            "--",
            source_contents,
            remote_destination,
        ],
        deadline,
        "rsync transfer",
        sensitive,
    )


def upload_scp(source: Path, files: Files, options: Options, timeout: float) -> None:
    """Upload with OpenSSH ``scp -O`` using the legacy SCP wire protocol.

    Required options are ``host``, absolute remote ``path``, and ``known_hosts``.
    ``user``, ``identity_file`` and ``ssh_config`` are optional; ``port`` defaults to 22.
    Legacy SCP cannot safely represent newline-containing names,
    so such workload names are rejected rather than renamed.
    """
    if isinstance(files, FileQueue):
        _upload_stream(source, files, options, timeout, scp=True)
        return
    for entry in files:
        if "\n" in entry.relative or "\r" in entry.relative:
            raise ValueError("legacy SCP does not support newline-containing file names")

    deadline, ssh_options, remote_host, destination, _, sensitive = _prepare(
        source, options, timeout
    )
    leaf = PurePosixPath(destination).name
    if not leaf:
        raise ValueError("SCP requires a dedicated destination directory, not /")
    scp_options = ssh_options.copy()
    port_index = scp_options.index("-p")
    scp_options[port_index] = "-P"
    # Match the fixed destination basename so recursive SCP merges into it,
    # rather than creating a new per-upload subdirectory or sending '.'.
    with tempfile.TemporaryDirectory(prefix="ftl-scp-source-") as container:
        staged = Path(container) / leaf
        staged.mkdir()
        for entry in files:
            path = staged / entry.relative
            path.parent.mkdir(parents=True, exist_ok=True)
            os.link(entry.path, path)
        remote_parent = str(PurePosixPath(destination).parent)
        _run(
            ["scp", "-O", "-r", *scp_options, "--", str(staged),
             f"{remote_host}:{shlex.quote(remote_parent)}/"],
            deadline, "SCP transfer", sensitive,
        )
