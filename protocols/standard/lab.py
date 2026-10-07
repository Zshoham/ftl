"""Managed-lab integrations for the standard protocols: HTTP PUT, FTP, and rsync/SCP over SSH."""
from __future__ import annotations

import os
from pathlib import Path
import secrets

from ftlbench.api import (
    LAB_USER,
    RECEIVER_ADDRESS,
    LabIntegration,
    LabSecrets,
    PrepareContext,
    ReceiverContext,
    SenderContext,
    SubprocessReceiver,
    TcpStreams,
)
from protocols.standard.receivers import FtpReceiver, SshReceiver

FTP_PASSWORD_ENV = "FTLBENCH_LAB_FTP_PASSWORD"


class HttpLab(LabIntegration):
    port = 8080
    caveats = ("HTTP is plaintext: the capture contains the uploaded payload.",)

    def describe(self, protocol: str) -> str:
        return "the existing HTTP PUT sink"

    def receiver(self, context: ReceiverContext):
        return SubprocessReceiver(
            [context.tools["python"], "-m", "protocols.standard.http_sink",
             "--bind", f"{RECEIVER_ADDRESS}:{context.port}", "--output", str(context.root),
             "--staging", str(context.scratch)],
            "Listening on", context.log, "http-sink",
        )

    def adapter_options(self, context: SenderContext) -> dict:
        return {"url": f"http://{RECEIVER_ADDRESS}:{context.port}/"}

    def payload_decoder(self, files):
        # One keep-alive connection carries every PUT: bytes cannot be told apart per file.
        return TcpStreams()


class FtpLab(LabIntegration):
    port = 8021
    python_modules = (("pyftpdlib", "the FTP receiver"),)
    caveats = (
        "FTP is plaintext: the capture contains the payload and the ephemeral per-trial lab password, "
        "which authorises only that trial's receiver and expires with it.",
    )

    def describe(self, protocol: str) -> str:
        return "pyftpdlib FTP server"

    def prepare(self, context: PrepareContext) -> LabSecrets:
        password = secrets.token_urlsafe(24)
        return LabSecrets(
            settings={"ftp_password": password},
            redact=(password,),
            environment={FTP_PASSWORD_ENV: password},
        )

    def receiver(self, context: ReceiverContext):
        return FtpReceiver(context.settings["ftp_password"], context.root, context.port, context.log)

    def adapter_options(self, context: SenderContext) -> dict:
        return {"host": RECEIVER_ADDRESS, "port": context.port, "user": LAB_USER,
                "password_env": FTP_PASSWORD_ENV, "path": "/"}

    def payload_decoder(self, files):
        # The control connection carries only commands; the adapter opens one
        # passive data connection per file, in order.
        return TcpStreams(exclude_ports=(self.port,), files=files)


class SshLab(LabIntegration):
    """rsync and SCP clients against a paramiko server running the real server-side commands."""

    port = 8022
    tools = ("ssh", "scp", "rsync", "ssh-keygen")
    python_modules = (("paramiko", "the SSH receiver"),)
    version_commands = (("rsync", ("rsync", "--version")), ("openssh", ("ssh", "-V")))
    caveats = (
        "rsync and SCP run their real clients against a Paramiko SSH server that executes the real "
        "rsync --server and scp -t commands, not an OpenSSH sshd. SSH encrypts the transfer.",
    )

    def describe(self, protocol: str) -> str:
        return f"paramiko SSH server running real {protocol}"

    def prepare(self, context: PrepareContext) -> LabSecrets:
        host_key = context.secrets_dir / "ssh_host_key"
        client_key = context.secrets_dir / "ssh_client_key"
        for path in (host_key, client_key):
            context.run(
                [context.tools["ssh-keygen"], "-q", "-t", "ed25519", "-N", "", "-C", "ftlbench-lab",
                 "-f", str(path)],
                f"generate lab SSH key {path.name}",
            )
        public = Path(str(host_key) + ".pub").read_text(encoding="ascii").split()
        if len(public) < 2:
            raise RuntimeError("ssh-keygen produced an unreadable host public key")
        known_hosts = context.secrets_dir / "known_hosts"
        known_hosts.write_text(f"[{RECEIVER_ADDRESS}]:{context.port} {public[0]} {public[1]}\n",
                               encoding="ascii")
        os.chmod(known_hosts, 0o600)
        return LabSecrets(settings={
            "ssh_host_key": str(host_key),
            "ssh_client_key": str(client_key),
            "ssh_client_key_pub": str(client_key) + ".pub",
            "ssh_known_hosts": str(known_hosts),
        })

    def receiver(self, context: ReceiverContext):
        return SshReceiver(context.settings["ssh_host_key"], context.settings["ssh_client_key_pub"],
                           context.root, context.port, context.log, context.tools["sh"])

    def adapter_options(self, context: SenderContext) -> dict:
        return {
            "host": RECEIVER_ADDRESS,
            "user": LAB_USER,
            "port": context.port,
            "path": str(context.receiver_root),
            "known_hosts": context.settings["ssh_known_hosts"],
            "identity_file": context.settings["ssh_client_key"],
            # No user or system SSH configuration may change the client between
            # trials; the adapter turns this into ``-F``.
            "ssh_config": os.devnull,
        }

    def payload_decoder(self, files):
        # SSH encrypts one stream for every file, so its payload is the goodput and files are unknown.
        return TcpStreams()


__all__ = ["FTP_PASSWORD_ENV", "FtpLab", "HttpLab", "SshLab"]
