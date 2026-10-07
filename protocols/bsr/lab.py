"""Managed-lab integration for the reliable datagram transport (stop-and-wait, selective repeat, BSR)."""
from __future__ import annotations

from ftlbench.api import (
    RECEIVER_ADDRESS,
    LabIntegration,
    LabSecrets,
    PrepareContext,
    ReceiverContext,
    SenderContext,
    SubprocessReceiver,
)
from protocols.bsr.wire import CapturedFiles

_STRATEGIES = {
    "stop-and-wait": "stop-and-wait",
    "selective-repeat": "selective repeat",
    "bsr": "batched selective repeat",
}


class ReliableDatagramLab(LabIntegration):
    """One receiver serves every strategy; the sender selects the strategy per session."""

    port = 9000
    caveats = ("The reliable datagram transport authenticates every datagram but does not encrypt it.",)

    def describe(self, protocol: str) -> str:
        return f"the reliable datagram receiver using {_STRATEGIES.get(protocol, protocol)}"

    def prepare(self, context: PrepareContext) -> LabSecrets:
        key_file = context.secrets_dir / "bsr.key"
        context.run(
            [context.tools["python"], "-m", "protocols.bsr.transfer", "keygen",
             "--output", str(key_file)],
            "generate the BSR shared key",
            env=context.python_environment,
        )
        return LabSecrets(settings={
            "bsr_key_file": str(key_file),
        })

    def receiver(self, context: ReceiverContext):
        return SubprocessReceiver(
            [context.tools["python"], "-m", "protocols.bsr.transfer", "receive",
             "--bind", f"{RECEIVER_ADDRESS}:{context.port}", "--output", str(context.root),
             "--key-file", context.settings["bsr_key_file"],
             "--state-dir", str(context.scratch)],
            "Listening on", context.log, "bsr-receiver",
        )

    def adapter_options(self, context: SenderContext) -> dict:
        return {
            "to": f"{RECEIVER_ADDRESS}:{context.port}",
            "key_file": context.settings["bsr_key_file"],
            "protocol_options": dict(context.options),
        }

    def payload_decoder(self, files):
        return CapturedFiles()


RELIABLE_LAB = ReliableDatagramLab()

__all__ = ["RELIABLE_LAB", "ReliableDatagramLab"]
