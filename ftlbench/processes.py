"""One policy for running and stopping helper processes.

Every benchmark subprocess follows the same rules:

* :func:`run` starts a command in its own session with stdout and stderr merged
  into a temporary file, so a chatty tool can neither block on a full pipe nor
  hold unbounded output in memory; at most :data:`OUTPUT_LIMIT` bytes are kept.
  A timeout or any exception while waiting (including ``KeyboardInterrupt``)
  kills the whole process group before the error propagates.
* :func:`stop` escalates: an optional polite request (for example SIGINT to let
  tcpdump flush, or a ``stop`` line on a control pipe) with a grace period,
  then SIGTERM, then SIGKILL. With ``group=True`` signals go to the process
  group and a final SIGKILL sweeps descendants that outlived the leader.
* :func:`kill` is the immediate, group-wide SIGKILL for processes that must not
  outlive their caller.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import signal
import subprocess
import tempfile
from typing import Callable, Mapping, Sequence

OUTPUT_LIMIT = 64 * 1024
DETAIL_LIMIT = 512


@dataclass(frozen=True)
class Completed:
    returncode: int
    output: str


def _signal(process: subprocess.Popen, signum: int, group: bool) -> None:
    try:
        if group:
            os.killpg(process.pid, signum)
        else:
            process.send_signal(signum)
    except ProcessLookupError:
        pass


def _wait(process: subprocess.Popen, timeout: float | None) -> bool:
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        return False
    return True


def kill(process: subprocess.Popen, *, group: bool = True, reap_timeout: float | None = None) -> None:
    """SIGKILL the process (group) and reap it; a wedged process is left unreaped after ``reap_timeout``."""
    _signal(process, signal.SIGKILL, group)
    _wait(process, reap_timeout)


def stop(
    process: subprocess.Popen,
    *,
    request: Callable[[], None] | None = None,
    grace: float = 0.0,
    term_timeout: float = 5.0,
    group: bool = False,
) -> str:
    """Stop a process politely, then firmly; return ``exited``, ``requested``, ``terminated`` or ``killed``."""
    outcome = "exited"
    if process.poll() is None:
        outcome = "requested"
        if request is not None:
            try:
                request()
            except (OSError, ValueError):
                pass
        if request is None or not _wait(process, grace):
            outcome = "terminated"
            _signal(process, signal.SIGTERM, group)
            if not _wait(process, term_timeout):
                outcome = "killed"
                _signal(process, signal.SIGKILL, group)
                process.wait()
    if group:
        # The leader may exit before its descendants.
        _signal(process, signal.SIGKILL, True)
    return outcome


def _read_bounded(stream) -> str:
    stream.seek(0)
    data = stream.read(OUTPUT_LIMIT + 1)
    text = data[:OUTPUT_LIMIT].decode("utf-8", errors="replace")
    return text + "\n[output truncated]" if len(data) > OUTPUT_LIMIT else text


def run(
    arguments: Sequence[str],
    *,
    stage: str,
    timeout: float,
    cwd: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    check: bool = True,
    error: type[Exception] = RuntimeError,
) -> Completed:
    """Run one command to completion; failures raise ``error`` with ``stage`` and bounded output."""
    arguments = list(arguments)
    with tempfile.TemporaryFile() as output:
        try:
            process = subprocess.Popen(
                arguments, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                cwd=None if cwd is None else str(cwd), env=None if env is None else dict(env),
                start_new_session=True,
            )
        except FileNotFoundError:
            raise error(f"{stage}: executable is not available: {arguments[0]}") from None
        except OSError as failure:
            raise error(f"{stage}: could not run {arguments[0]}: {failure.strerror or failure}") from None
        try:
            returncode = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            kill(process)
            raise error(f"{stage}: {' '.join(arguments)} did not finish within {timeout:g} s") from None
        except BaseException:
            kill(process)
            raise
        completed = Completed(returncode, _read_bounded(output))
    if check and returncode:
        detail = completed.output.strip()[:DETAIL_LIMIT] or "no output"
        raise error(f"{stage} failed with exit status {returncode}: {detail}")
    return completed


__all__ = ["Completed", "OUTPUT_LIMIT", "kill", "run", "stop"]
