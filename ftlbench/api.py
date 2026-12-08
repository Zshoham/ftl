"""Everything a protocol module needs from ftlbench, in one stable import.

A protocol module exports ``PROTOCOLS``, an iterable of :class:`Protocol`
entries; see ``docs/adding-protocols.md``. Import from here rather than from
ftlbench's internal modules.
"""
from ftlbench.experiments.lab_contract import (
    LAB_USER,
    RECEIVER_ADDRESS,
    SENDER_ADDRESS,
    TERM_TIMEOUT,
    LabError,
    LabIntegration,
    LabSecrets,
    PrepareContext,
    Receiver,
    ReceiverContext,
    SenderContext,
    SubprocessReceiver,
)
from ftlbench.experiments.types import FileEntry, FileQueue, Files, Options
from ftlbench.metrics import Metric, telemetry
from ftlbench.paths import open_destination, relative_parts
from ftlbench.processes import stop as stop_process
from ftlbench.registry import Protocol
from ftlbench.reporting.capture import Segment
from ftlbench.reporting.goodput import Decoder, PayloadRange, TcpStreams
from ftlbench.settings import NO_SETTINGS, Field, Settings, boolean, integer, number, option

__all__ = [
    "Decoder", "Field", "FileEntry", "FileQueue", "Files", "LAB_USER", "LabError", "LabIntegration", "LabSecrets", "Metric",
    "NO_SETTINGS", "Options", "PayloadRange", "PrepareContext", "Protocol", "RECEIVER_ADDRESS", "Receiver",
    "ReceiverContext", "SENDER_ADDRESS", "Segment", "SenderContext", "Settings", "SubprocessReceiver", "TERM_TIMEOUT",
    "TcpStreams", "boolean", "integer", "number", "open_destination", "option", "relative_parts", "stop_process",
    "telemetry",
]
