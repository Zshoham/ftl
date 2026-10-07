"""The default protocol set shipped with ftlbench.

This package is an ordinary protocol module: it only uses :mod:`ftlbench.api`
and registers through the ``ftlbench.protocols`` entry point, exactly as a
third-party protocol package would.

``standard`` holds the HTTP, FTP, rsync and SCP adapters; stop-and-wait,
selective repeat and BSR share authenticated datagram framing and storage
(``bsr``) while varying reliability strategy (``reliable``); ``sprint`` is a
paced UDP stream.
"""
from functools import partial

from ftlbench.api import Protocol
from protocols.bsr.benchmark import OPTION_SETTINGS, TELEMETRY, upload_bsr
from protocols.bsr.lab import RELIABLE_LAB
from protocols.reliable import MODES
from protocols.sprint.benchmark import OPTION_SETTINGS as SPRINT_OPTIONS
from protocols.sprint.benchmark import TELEMETRY as SPRINT_TELEMETRY
from protocols.sprint.benchmark import upload_sprint
from protocols.sprint.lab import SPRINT_LAB
from protocols.standard.lab import FtpLab, HttpLab, SshLab
from protocols.standard.net import upload_ftp, upload_http
from protocols.standard.ssh import upload_rsync, upload_scp

_SSH_LAB = SshLab()

PROTOCOLS = (
    Protocol("http", upload_http, HttpLab()),
    Protocol("rsync", upload_rsync, _SSH_LAB),
    Protocol("scp", upload_scp, _SSH_LAB),
    Protocol("ftp", upload_ftp, FtpLab()),
    *(
        Protocol(mode, partial(upload_bsr, mode=mode), RELIABLE_LAB, settings=OPTION_SETTINGS,
                 metrics=TELEMETRY)
        for mode in MODES
    ),
    Protocol("sprint", upload_sprint, SPRINT_LAB, settings=SPRINT_OPTIONS, metrics=SPRINT_TELEMETRY),
)
