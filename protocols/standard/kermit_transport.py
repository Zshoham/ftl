"""Carry unchanged native Kermit packets in UDP, without transport reliability."""
from __future__ import annotations

import selectors
import socket
import threading

from .kermit_wire import MAX_PACKET, extract_packets


class PacketCarrier:
    """Local descriptor for C-Kermit; one native packet per network datagram.

    Only stream framing happens here. Loss, duplicate packets, and reordered
    packets reach C-Kermit unchanged; this carrier never acknowledges or retries.
    """

    def __init__(self, address: tuple[str, int], *, receiver: bool = False):
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.local, self.native = socket.socketpair()
        self.stopping = threading.Event()
        self.error = None
        self.thread = None
        self.peer = None
        try:
            if receiver:
                self.udp.bind(address)
            else:
                self.udp.connect(address)
                self.peer = self.udp.getpeername()
        except BaseException:
            self.close()
            raise

    def start(self) -> None:
        self.thread = threading.Thread(target=self._relay, name="kermit-packet-carrier", daemon=True)
        self.thread.start()

    def _relay(self) -> None:
        outgoing = bytearray()
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(self.local, selectors.EVENT_READ)
                selector.register(self.udp, selectors.EVENT_READ)
                while not self.stopping.is_set():
                    for key, _ in selector.select(.05):
                        if key.fileobj is self.local:
                            block = self.local.recv(65536)
                            if not block:
                                return
                            outgoing.extend(block)
                            for packet in extract_packets(outgoing):
                                if self.peer is not None:
                                    self.udp.send(packet)
                        else:
                            packet, peer = self.udp.recvfrom(MAX_PACKET + 1)
                            if not packet or len(packet) > MAX_PACKET:
                                continue
                            if self.peer is None:
                                self.udp.connect(peer)
                                self.peer = peer
                            if peer == self.peer:
                                self.local.sendall(packet)
        except (OSError, ValueError) as error:
            if not self.stopping.is_set():
                self.error = error
                self.local.shutdown(socket.SHUT_RDWR)

    def check(self) -> None:
        if self.error is not None:
            raise OSError(f"Kermit packet carrier failed: {self.error}") from self.error

    def close(self) -> None:
        if self.stopping.is_set():
            return
        self.stopping.set()
        # Unblock a local send even if its native process has stopped reading.
        self.local.shutdown(socket.SHUT_RDWR)
        if self.thread is not None:
            self.thread.join(timeout=1)
        self.udp.close()
        self.local.close()
        self.native.close()
