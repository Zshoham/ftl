"""Lab receivers for FTP (pyftpdlib) and rsync/SCP (a paramiko SSH server running the real commands).

pyftpdlib and paramiko are imported lazily, so they stay optional until a
candidate uses one of these protocols.
"""
from __future__ import annotations

import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

from ftlbench.api import LAB_USER, RECEIVER_ADDRESS, TERM_TIMEOUT, LabError


class FtpReceiver:
    """pyftpdlib in the receiver namespace, jailed to the trial receiver directory."""

    def __init__(self, password, root: Path, port: int, log):
        self.password = password
        self.root = Path(root)
        self.port = port
        self.log = log
        self.server = None
        self.thread = None

    def start(self, deadline: float) -> str:
        import logging

        from pyftpdlib.authorizers import DummyAuthorizer
        from pyftpdlib.handlers import FTPHandler
        from pyftpdlib.servers import FTPServer

        logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="pyftpdlib %(levelname)s %(message)s", force=True)
        authorizer = DummyAuthorizer()
        authorizer.add_user(LAB_USER, self.password, str(self.root), perm="elradfmwMT")
        handler = FTPHandler
        handler.authorizer = authorizer
        handler.banner = "ftlbench lab"
        self.server = FTPServer((RECEIVER_ADDRESS, self.port), handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"timeout": 0.5, "blocking": True, "handle_exit": False},
            name="ftpd",
            daemon=True,
        )
        self.thread.start()
        detail = f"pyftpdlib FTP server on {RECEIVER_ADDRESS}:{self.port} (user {LAB_USER}, root {self.root})"
        self.log.line(detail)
        return detail

    def stop(self) -> None:
        if self.server is not None:
            try:
                self.server.close_all()
            except Exception as error:  # pragma: no cover - defensive teardown
                self.log.line(f"ftp shutdown: {error}")
        if self.thread is not None:
            self.thread.join(timeout=TERM_TIMEOUT)


def _ssh_server_interface(authorized: bytes, receiver):
    """Build the paramiko ServerInterface lazily so paramiko stays an optional import."""
    import paramiko

    class _Interface(paramiko.ServerInterface):
        def __init__(self):
            super().__init__()
            self.authorized = authorized
            self.receiver = receiver

        def check_auth_publickey(self, username, key):
            if username == LAB_USER and key.asbytes() == self.authorized:
                return paramiko.AUTH_SUCCESSFUL
            return paramiko.AUTH_FAILED

        def get_allowed_auths(self, username):
            return "publickey"

        def check_channel_request(self, kind, chanid):
            if kind == "session":
                return paramiko.OPEN_SUCCEEDED
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_exec_request(self, channel, command):
            self.receiver.exec_channel(channel, command)
            return True

        def check_channel_shell_request(self, channel):
            return False

        def check_channel_pty_request(self, *args, **kwargs):
            return False

    return _Interface()


class SshReceiver:
    """Ephemeral paramiko SSH server that executes the client's real rsync/scp commands."""

    def __init__(self, host_key_file, authorized_key_file, root: Path, port: int, log, shell: str = "/bin/sh"):
        self.host_key_file = Path(host_key_file)
        self.authorized_key_file = Path(authorized_key_file)
        self.root = Path(root)
        self.port = port
        self.log = log
        self.shell = shell
        self.socket = None
        self.host_key = None
        self.authorized = b""
        self.stopping = threading.Event()
        self.thread = None
        self.executions: dict[int, subprocess.Popen] = {}
        self.guard = threading.Lock()

    def start(self, deadline: float) -> str:
        import base64
        import hashlib

        import paramiko

        self.host_key = paramiko.Ed25519Key.from_private_key_file(str(self.host_key_file))
        fields = self.authorized_key_file.read_text(encoding="ascii").split()
        if len(fields) < 2:
            raise LabError("generated client public key is malformed")
        self.authorized = base64.b64decode(fields[1])
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind((RECEIVER_ADDRESS, self.port))
        self.socket.listen(16)
        self.socket.settimeout(0.5)
        fingerprint = base64.b64encode(hashlib.sha256(self.host_key.asbytes()).digest()).decode("ascii").rstrip("=")
        self.thread = threading.Thread(target=self._accept, name="sshd", daemon=True)
        self.thread.start()
        detail = f"paramiko SSH server on {RECEIVER_ADDRESS}:{self.port} (ed25519 host key SHA256:{fingerprint})"
        self.log.line(detail)
        return detail

    def _accept(self) -> None:
        while not self.stopping.is_set():
            try:
                connection, _ = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._session, args=(connection,), name="ssh-session", daemon=True).start()

    def _session(self, connection) -> None:
        import paramiko

        transport = paramiko.Transport(connection)
        transport.add_server_key(self.host_key)
        transport.local_version = "SSH-2.0-ftlbench-lab"
        try:
            transport.start_server(server=_ssh_server_interface(self.authorized, self))
        except Exception as error:
            self.log.line(f"ssh session negotiation failed: {type(error).__name__}: {error}")
            transport.close()
            return
        while transport.is_active() and not self.stopping.is_set():
            time.sleep(0.1)
        transport.close()

    def exec_channel(self, channel, command) -> None:
        """Execute one client command verbatim, as real sshd would."""
        self.log.line(f"ssh exec: {command}")
        threading.Thread(target=self._execute, args=(channel, command), name="ssh-exec", daemon=True).start()

    def _execute(self, channel, command) -> None:
        started = time.monotonic()
        try:
            process = subprocess.Popen(
                [self.shell, "-c", command],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(self.root),
                env=dict(os.environ),
            )
        except OSError as error:
            self.log.line(f"ssh exec failed to start: {error}")
            try:
                channel.send_exit_status(127)
            except Exception:
                pass
            channel.close()
            return
        with self.guard:
            self.executions[id(process)] = process
        input_pump = threading.Thread(
            target=self._channel_to_process, args=(channel, process), name="ssh-input", daemon=True
        )
        output_pumps = [
            threading.Thread(
                target=self._process_to_channel, args=(process.stdout, channel.sendall), name="ssh-output", daemon=True
            ),
            threading.Thread(
                target=self._process_to_channel,
                args=(process.stderr, channel.sendall_stderr),
                name="ssh-error",
                daemon=True,
            ),
        ]
        input_pump.start()
        for pump in output_pumps:
            pump.start()
        try:
            returncode = process.wait()
        finally:
            with self.guard:
                self.executions.pop(id(process), None)
        # The command has exited: the client must not keep feeding a finished
        # command, and a real sshd closes the channel here.  Output is drained
        # first so the client sees everything the command wrote, then the exit
        # status is sent before the channel closes.
        for pump in output_pumps:
            pump.join(timeout=TERM_TIMEOUT)
        try:
            channel.send_exit_status(returncode)
        except Exception:
            pass
        channel.close()
        input_pump.join(timeout=1.0)
        self.log.line(f"ssh exec finished rc={returncode} after {time.monotonic() - started:.3f}s")

    @staticmethod
    def _channel_to_process(channel, process) -> None:
        try:
            while True:
                block = channel.recv(32768)
                if not block:
                    break
                process.stdin.write(block)
                process.stdin.flush()
        except Exception:
            pass
        finally:
            try:
                process.stdin.close()
            except Exception:
                pass

    @staticmethod
    def _process_to_channel(stream, send) -> None:
        try:
            while True:
                block = stream.read1(32768)
                if not block:
                    break
                send(block)
        except Exception:
            pass

    def stop(self) -> None:
        self.stopping.set()
        if self.socket is not None:
            try:
                self.socket.close()
            except OSError:
                pass
        with self.guard:
            running = list(self.executions.values())
        for process in running:
            if process.poll() is None:
                process.terminate()
        for process in running:
            try:
                process.wait(timeout=TERM_TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if self.thread is not None:
            self.thread.join(timeout=TERM_TIMEOUT)
