"""Run the RaptorQ transfer through the real-transfer experiment contract."""
from __future__ import annotations

from dataclasses import fields
from pathlib import Path
import time

from ftlbench.api import FileQueue, Files, Options, Settings, boolean, integer, number
from protocols.bsr.benchmark import TELEMETRY as RELIABLE_TELEMETRY
from protocols.raptorq import wire
from protocols.raptorq.transfer import RaptorQOptions, send

_DEFAULTS = RaptorQOptions()
_TUNABLE = {
    "rate_Bps": number(default=_DEFAULTS.rate_Bps, exclusive_minimum=0),
    "symbol_bytes": integer(default=_DEFAULTS.symbol_bytes, minimum=wire.ALIGNMENT, maximum=wire.MAX_SYMBOL),
    "max_block_symbols": integer(default=_DEFAULTS.max_block_symbols, minimum=1, maximum=wire.MAX_BLOCK_SYMBOLS),
    "window_bytes": integer(default=_DEFAULTS.window_bytes, minimum=1, maximum=1 << 40),
    "ack_interval_s": number(default=_DEFAULTS.ack_interval_s, minimum=0.001, maximum=60),
    "fsync": boolean(default=_DEFAULTS.fsync),
}
assert set(_TUNABLE) == {item.name for item in fields(RaptorQOptions)}

# Candidate-tunable options.
OPTION_SETTINGS = Settings("raptorq-options", "RaptorQ protocol options", _TUNABLE)

# Sender-reported counters surfaced as ``proto.*`` result fields; the same
# declarations as the reliable family and Sprint, so all report under one key.
# Here repair payload is every repair symbol, proactive or requested.
TELEMETRY = RELIABLE_TELEMETRY


def upload_raptorq(source: Path, files: Files, options: Options, timeout: float):
    del source
    deadline = time.monotonic() + timeout
    if isinstance(files, FileQueue):
        deadline = min(deadline, files.deadline)
    settings = RaptorQOptions.from_mapping({key: options[key] for key in _TUNABLE if key in options})
    key = wire.load_key(options["key_file"])
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("trial deadline exceeded during candidate preparation")
    entries = files if isinstance(files, FileQueue) else [(entry.relative, entry.path) for entry in files]
    expected = files.total_files if isinstance(files, FileQueue) else len(files)
    result = send(options["to"], key, entries, settings, remaining)
    if result.get("status") != "ok" or result.get("completed_files") != expected:
        raise RuntimeError("RaptorQ sender did not complete the expected file set")
    return result


__all__ = ["OPTION_SETTINGS", "TELEMETRY", "upload_raptorq"]
