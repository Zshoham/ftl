"""Registry entry of a stream protocol: its Lab integration and its upload adapter.

One ``StreamLab`` and one ``upload`` serve every ``StreamProtocol``; what
differs between protocols (name, port, caveats, decoder, options) is read from
the declaration.
"""
from __future__ import annotations

from functools import partial
import os
from pathlib import Path
import secrets
import time

from ftlbench.api import (
    RECEIVER_ADDRESS,
    FileQueue,
    Files,
    LabIntegration,
    LabSecrets,
    Options,
    PrepareContext,
    Protocol,
    ReceiverContext,
    SenderContext,
    SubprocessReceiver,
)
from protocols.bsr.benchmark import TELEMETRY as RELIABLE_TELEMETRY

from . import wire
from .transport import StreamProtocol, send

# Sender-reported counters surfaced as ``proto.*`` result fields; the same
# declarations as the reliable family, so every protocol reports under one key.
TELEMETRY = RELIABLE_TELEMETRY


class StreamLab(LabIntegration):
    """Managed-lab support for a stream protocol: a ``python -m`` receiver and a per-trial key file."""

    def __init__(self, protocol: StreamProtocol):
        self.protocol = protocol
        self.port = protocol.port
        self.python_modules = protocol.python_modules
        self.caveats = (
            f"{protocol.title} authenticates every datagram but does not encrypt it.",
            f"{protocol.title} paces at the configured rate_Bps without congestion control; "
            "its results assume the rate matches the emulated bottleneck.",
            *protocol.caveats,
        )

    def describe(self, protocol: str) -> str:
        return f"the {self.protocol.title} receiver ({self.protocol.summary})"

    def prepare(self, context: PrepareContext) -> LabSecrets:
        key_file = context.secrets_dir / f"{self.protocol.name}.key"
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(secrets.token_hex(32) + "\n")
        return LabSecrets(settings={self.protocol.key_setting: str(key_file)})

    def receiver(self, context: ReceiverContext):
        return SubprocessReceiver(
            [context.tools["python"], "-m", self.protocol.module, "receive",
             "--bind", f"{RECEIVER_ADDRESS}:{context.port}", "--output", str(context.root),
             "--key-file", context.settings[self.protocol.key_setting], "--staging", str(context.scratch)],
            "Listening on", context.log, f"{self.protocol.name}-receiver",
        )

    def adapter_options(self, context: SenderContext) -> dict:
        return {
            "to": f"{RECEIVER_ADDRESS}:{context.port}",
            "key_file": context.settings[self.protocol.key_setting],
            **context.options,
        }

    def payload_decoder(self, files):
        return self.protocol.decoder()


def upload(protocol: StreamProtocol, source: Path, files: Files, options: Options, timeout: float):
    """Send ``files`` (a fixed set or a live queue) in one session; the result carries the sender's counters."""
    del source
    deadline = time.monotonic() + timeout
    if isinstance(files, FileQueue):
        deadline = min(deadline, files.deadline)
    settings = protocol.settings.resolve({key: options[key] for key in protocol.settings.fields if key in options},
                                         f"{protocol.name} settings")
    key = wire.load_key(options["key_file"])
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("trial deadline exceeded during candidate preparation")
    entries = files if isinstance(files, FileQueue) else [(entry.relative, entry.path) for entry in files]
    expected = files.total_files if isinstance(files, FileQueue) else len(files)
    result = send(protocol, options["to"], key, entries, settings, remaining)
    if result.get("status") != "ok" or result.get("completed_files") != expected:
        raise RuntimeError(f"{protocol.title} sender did not complete the expected file set")
    return result


def stream_protocol(protocol: StreamProtocol) -> Protocol:
    """The registry entry of ``protocol``."""
    return Protocol(protocol.name, partial(upload, protocol), StreamLab(protocol), settings=protocol.settings,
                    metrics=TELEMETRY, streaming=True)


__all__ = ["StreamLab", "TELEMETRY", "stream_protocol", "upload"]
