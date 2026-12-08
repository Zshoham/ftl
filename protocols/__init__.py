"""The default protocol set shipped with ftlbench.

This package is an ordinary protocol module: it only uses :mod:`ftlbench.api`
and registers through the ``ftlbench.protocols`` entry point, exactly as a
third-party protocol package would.

``standard`` holds the HTTP, FTP, Kermit, rsync and SCP adapters; stop-and-wait,
selective repeat and BSR share authenticated datagram framing and storage
(``bsr``) while varying reliability strategy (``reliable``); ``sprint`` is a
paced UDP stream and ``raptorq`` the same stream fountain-coded with RaptorQ, both
repair adapters of the shared transport in ``stream``.
"""
from functools import partial

from ftlbench.api import Protocol
from protocols.bsr.benchmark import TELEMETRY, upload_bsr
from protocols.bsr.lab import RELIABLE_LAB
from protocols.raptorq.repair import RAPTORQ
from protocols.reliable import MODES, SETTINGS as RELIABLE_SETTINGS
from protocols.sprint.repair import SPRINT
from protocols.standard.kermit import KermitLab, upload_kermit
from protocols.standard.lab import FtpLab, HttpLab, SshLab
from protocols.standard.net import upload_ftp, upload_http
from protocols.standard.ssh import upload_rsync, upload_scp
from protocols.stream.integration import stream_protocol

_SSH_LAB = SshLab()

PROTOCOLS = (
    Protocol("http", upload_http, HttpLab(), streaming=True),
    Protocol("rsync", upload_rsync, _SSH_LAB, streaming=True),
    Protocol("scp", upload_scp, _SSH_LAB, streaming=True),
    Protocol("ftp", upload_ftp, FtpLab(), streaming=True),
    Protocol("kermit", upload_kermit, KermitLab(), streaming=True),
    *(
        Protocol(mode, partial(upload_bsr, mode=mode), RELIABLE_LAB, settings=RELIABLE_SETTINGS,
                 metrics=TELEMETRY, streaming=True)
        for mode in MODES
    ),
    stream_protocol(SPRINT),
    stream_protocol(RAPTORQ),
)
