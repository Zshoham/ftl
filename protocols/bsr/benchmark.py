"""Run the reliable datagram transport through the real-transfer experiment contract."""

from argparse import Namespace
from dataclasses import fields as dataclass_fields
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from ftlbench.api import FileQueue, Files, Options, Settings, integer, number, open_destination, telemetry
from protocols.bsr.storage import STREAM_OVERHEAD_BYTES
from protocols.bsr.transfer import UDP_LIMITS, _Sender
from protocols.reliable import DEFAULT_OPTIONS, ProtocolOptions


def _option_fields():
    kinds = {item.name: item.type for item in dataclass_fields(ProtocolOptions)}
    fields = {}
    for key, default in DEFAULT_OPTIONS.items():
        if kinds[key] in (int, "int"):
            fields[key] = integer(default=default, minimum=1, maximum=UDP_LIMITS.get(key))
        else:
            fields[key] = number(default=default, exclusive_minimum=0)
    return fields


# Candidate-tunable options of the reliable datagram transports.
OPTION_SETTINGS = Settings("reliable-options", "Reliable datagram protocol options", _option_fields())

# Sender-reported counters surfaced as ``proto.*`` result fields.
TELEMETRY = (
    # Payload bytes the sender transmitted again after a loss or retry timeout. [B]
    telemetry("repair_payload_bytes", "Retransmitted payload"),
    # Datagrams the sender's pacing queue dropped before they reached the network. [frames]
    telemetry("local_queue_drops", "Sender queue drops"),
)


def upload_bsr(source: Path, files: Files, options: Options, timeout: float, *, mode: str = "bsr"):
    del source
    deadline = time.monotonic() + timeout
    if isinstance(files, FileQueue):
        deadline = min(deadline, files.deadline)
        with tempfile.TemporaryDirectory(prefix="bsr-baseline-state-") as state, \
                tempfile.TemporaryDirectory(prefix="bsr-baseline-config-") as config_dir:
            config = None
            if options.get("protocol_options") is not None:
                config = Path(config_dir) / "options.json"
                config.write_text(json.dumps(options["protocol_options"], sort_keys=True), encoding="utf-8")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("trial deadline exceeded during candidate preparation")
            args = Namespace(
                to=options["to"], key_file=options["key_file"], state_dir=state,
                config=config, mode=mode, timeout=remaining, paths=(),
                max_spool_bytes=max(1, files.total_bytes + files.total_files * STREAM_OVERHEAD_BYTES),
            )
            metrics = _Sender(args, file_queue=files, deadline=deadline).run()
            if metrics["status"] != "ok" or metrics["completed_files"] != files.total_files:
                raise RuntimeError("BSR sender did not complete the expected file set")
            return metrics
    # Stage only selected snapshot entries; never upload source siblings.
    with tempfile.TemporaryDirectory(prefix="bsr-baseline-prefix-") as container, \
            tempfile.TemporaryDirectory(prefix="bsr-baseline-state-") as state, \
            tempfile.TemporaryDirectory(prefix="bsr-baseline-config-") as config_dir:
        root_fd = os.open(container, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for entry in files:
                parent, leaf = open_destination(root_fd, entry.relative)
                try:
                    os.link(entry.path, leaf, dst_dir_fd=parent)
                finally:
                    os.close(parent)
        finally:
            os.close(root_fd)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("trial deadline exceeded during candidate preparation")
        command = [sys.executable, "-m", "protocols.bsr.transfer", "send", "--to", options["to"],
                   "--key-file", options["key_file"], "--state-dir", state, "--timeout", str(remaining),
                   "--mode", mode]
        protocol_options = options.get("protocol_options")
        if protocol_options is not None:
            config = Path(config_dir) / "options.json"
            config.write_text(json.dumps(protocol_options, sort_keys=True), encoding="utf-8")
            command.extend(("--config", str(config)))
        command.extend(("--max-spool-bytes", str(sum(f.size + STREAM_OVERHEAD_BYTES for f in files)), container))
        result = subprocess.run(command, capture_output=True, text=True, timeout=remaining)
        if result.returncode:
            raise RuntimeError(result.stderr[:4096].strip() or "BSR sender failed")
        metrics = json.loads(result.stdout)
        if metrics.get("status") != "ok" or metrics.get("completed_files") != len(files):
            raise RuntimeError("BSR sender did not complete the expected file set")
        return metrics
