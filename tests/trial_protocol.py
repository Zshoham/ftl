"""A minimal protocol module for tests.test_trial, built only from ``ftlbench.api``.

One TCP connection carries ``PUT <relative> <size>`` header lines each followed
by the body and acknowledged with ``OK``.  The candidate setting ``mode`` makes
the adapter misbehave on purpose so the Trial lifecycle can be checked against
each failure: ``ok``, ``fail``, ``leak`` (an error carrying a secret setting),
``hang``, ``extra`` (deliver a file that was not offered), ``skip`` (leave
the last offered file out), ``fail-late`` (deliver every file, then fail as
if the last acknowledgement was lost) and ``bad-options`` (the integration
raises while building the adapter's options, naming the token).  The lab setting
``receiver=stop-fails`` or ``stop-hangs`` makes the receiver raise or hang when it
is stopped.  The adapter reports its counters in a
``UserDict``, a Mapping that is not a ``dict``.  The port comes from
``FTLBENCH_TEST_TRIAL_PORT`` because the helper processes of a local host
import this module afresh.

    python -m tests.trial_protocol --port PORT --output ROOT --staging DIR
"""
import argparse
from collections import UserDict
import os
from pathlib import Path
import socket
import time

from ftlbench.api import (
    RECEIVER_ADDRESS,
    LabIntegration,
    LabSecrets,
    Protocol,
    SubprocessReceiver,
    TcpStreams,
    open_destination,
    telemetry,
)

PORT_ENV = "FTLBENCH_TEST_TRIAL_PORT"


def serve(port: int, output: str, staging: str) -> None:
    # The receiver process reads the address itself, as a protocol's own receiver does.
    root_fd = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
    server = socket.create_server((RECEIVER_ADDRESS, port))
    print(f"Listening on {RECEIVER_ADDRESS}:{port}", flush=True)
    while True:
        connection, _ = server.accept()
        with connection, connection.makefile("rwb") as stream:
            while True:
                header = stream.readline()
                if not header:
                    break
                _, name, size = header.decode().split()
                body = stream.read(int(size))
                if len(body) != int(size):
                    break
                parent, leaf = open_destination(root_fd, name)
                staged = os.path.join(staging, f".incoming-{os.getpid()}")
                with open(staged, "wb") as handle:
                    handle.write(body)
                # Published whole by rename, as the lab asks of a receiver.
                os.rename(staged, leaf, dst_dir_fd=parent)
                os.close(parent)
                stream.write(b"OK\n")
                stream.flush()


def upload(source, files, options, timeout):
    mode = options["mode"]
    if mode == "fail":
        raise RuntimeError("the test adapter was told to fail")
    if mode == "leak":
        raise RuntimeError(f"the receiver rejected token {options['token']}")
    if mode == "hang":
        time.sleep(timeout + 60)
    entries = list(files)[:-1] if mode == "skip" else list(files)
    sent = 0
    with socket.create_connection((options["host"], options["port"]), timeout=timeout) as connection:
        stream = connection.makefile("rwb")
        for relative, content in (
            *((entry.relative, entry.path.read_bytes()) for entry in entries),
            *((("extra.bin", b"not offered"),) if mode == "extra" else ()),
        ):
            stream.write(f"PUT {relative} {len(content)}\n".encode() + content)
            stream.flush()
            if stream.readline() != b"OK\n":
                raise ConnectionError("the receiver did not acknowledge a file")
            sent += 1
    if mode == "fail-late":
        raise ConnectionError("the test adapter lost the final acknowledgement")
    return UserDict({"files_sent": sent})


class _StopHangs(SubprocessReceiver):
    def stop(self):
        super().stop()
        time.sleep(300)


class _StopFails(SubprocessReceiver):
    def stop(self):
        super().stop()
        raise RuntimeError("receiver shutdown boom")


class TrialLab(LabIntegration):
    port = int(os.environ.get(PORT_ENV, "0"))

    def prepare(self, context):
        # Records what preparation saw, for the test that checks the lab never prepares for a wrong address.
        record = os.environ.get("FTLBENCH_TEST_PREPARE_LOG")
        if record:
            Path(record).write_text(f"{RECEIVER_ADDRESS} {context.address}")
        return LabSecrets()

    def describe(self, protocol):
        return "the tiny test receiver"

    def receiver(self, context):
        arguments = [context.tools["python"], "-m", "tests.trial_protocol", "--port", str(context.port),
                     "--output", str(context.root), "--staging", str(context.scratch)]
        kind = {"stop-fails": _StopFails, "stop-hangs": _StopHangs}.get(context.settings.get("receiver"),
                                                                          SubprocessReceiver)
        return kind(arguments, "Listening on", context.log, "trial-receiver")

    def adapter_options(self, context):
        if context.options.get("mode") == "bad-options":
            raise ValueError(f"rejected token {context.settings['token']}")
        return {"host": RECEIVER_ADDRESS, "port": context.port, "mode": context.options.get("mode", "ok"),
                "token": context.settings.get("token", "")}

    def payload_decoder(self, files):
        return TcpStreams()


PROTOCOLS = (
    Protocol("trial-test", upload, TrialLab(), metrics=(telemetry("files_sent", "Files sent"),)),
)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--staging", required=True)
    arguments = parser.parse_args()
    serve(arguments.port, arguments.output, arguments.staging)
