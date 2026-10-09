"""Managed-lab integration for the RaptorQ transfer."""
from __future__ import annotations

import os
import secrets

from ftlbench.api import (
    RECEIVER_ADDRESS,
    LabIntegration,
    LabSecrets,
    PrepareContext,
    ReceiverContext,
    SenderContext,
    SubprocessReceiver,
)
from protocols.raptorq.wire import CapturedFiles


class RaptorQLab(LabIntegration):
    port = 9200
    python_modules = (("raptorq", "the RaptorQ (RFC 6330) codec of both endpoints"),)
    caveats = (
        "RaptorQ authenticates every datagram but does not encrypt it.",
        "RaptorQ paces at the configured rate_Bps without congestion control; "
        "its results assume the rate matches the emulated bottleneck.",
        "RaptorQ goodput counts the n-th distinct symbol of a block as its n-th symbol of stream bytes "
        "while n < K, so it measures decoding progress rather than which bytes a symbol carried.",
    )

    def describe(self, protocol: str) -> str:
        return "the RaptorQ receiver (paced fountain-coded UDP stream with need-report repair)"

    def prepare(self, context: PrepareContext) -> LabSecrets:
        key_file = context.secrets_dir / "raptorq.key"
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(secrets.token_hex(32) + "\n")
        return LabSecrets(settings={"raptorq_key_file": str(key_file)})

    def receiver(self, context: ReceiverContext):
        return SubprocessReceiver(
            [context.tools["python"], "-m", "protocols.raptorq.transfer", "receive",
             "--bind", f"{RECEIVER_ADDRESS}:{context.port}", "--output", str(context.root),
             "--key-file", context.settings["raptorq_key_file"], "--staging", str(context.scratch)],
            "Listening on", context.log, "raptorq-receiver",
        )

    def adapter_options(self, context: SenderContext) -> dict:
        return {
            "to": f"{RECEIVER_ADDRESS}:{context.port}",
            "key_file": context.settings["raptorq_key_file"],
            **context.options,
        }

    def payload_decoder(self, files):
        return CapturedFiles()


RAPTORQ_LAB = RaptorQLab()

__all__ = ["RAPTORQ_LAB", "RaptorQLab"]
