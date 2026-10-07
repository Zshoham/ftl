"""Managed-lab integration for Sprint."""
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
from protocols.sprint.wire import CapturedFiles


class SprintLab(LabIntegration):
    port = 9100
    caveats = (
        "Sprint authenticates every datagram but does not encrypt it.",
        "Sprint paces at the configured rate_Bps without congestion control; "
        "its results assume the rate matches the emulated bottleneck.",
    )

    def describe(self, protocol: str) -> str:
        return "the Sprint receiver (paced UDP stream with loss-report repair)"

    def prepare(self, context: PrepareContext) -> LabSecrets:
        key_file = context.secrets_dir / "sprint.key"
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as stream:
            stream.write(secrets.token_hex(32) + "\n")
        return LabSecrets(settings={"sprint_key_file": str(key_file)})

    def receiver(self, context: ReceiverContext):
        return SubprocessReceiver(
            [context.tools["python"], "-m", "protocols.sprint.transfer", "receive",
             "--bind", f"{RECEIVER_ADDRESS}:{context.port}", "--output", str(context.root),
             "--key-file", context.settings["sprint_key_file"], "--staging", str(context.scratch)],
            "Listening on", context.log, "sprint-receiver",
        )

    def adapter_options(self, context: SenderContext) -> dict:
        return {
            "to": f"{RECEIVER_ADDRESS}:{context.port}",
            "key_file": context.settings["sprint_key_file"],
            **context.options,
        }

    def payload_decoder(self, files):
        return CapturedFiles()


SPRINT_LAB = SprintLab()

__all__ = ["SPRINT_LAB", "SprintLab"]
