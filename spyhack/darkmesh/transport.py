"""Transports: anything that can broadcast datagrams to whoever is in range.

* :class:`UDPTransport`: real network. UDP broadcast on the local segment (a
  phone hotspot or ad-hoc Wi-Fi needs no internet uplink), plus optional
  explicit unicast peers for networks that filter broadcast.
* :class:`MemoryNetwork`: in-process radio simulation with a mutable link
  graph, used by the demo simulation and the tests.
"""

from __future__ import annotations

import socket
import threading
from collections import deque
from typing import Callable

DEFAULT_PORT = 47474
MAX_DATAGRAM = 60_000


class UDPTransport:
    def __init__(self, port: int = DEFAULT_PORT, peers: list[tuple[str, int]] | None = None,
                 bind: str = "0.0.0.0", broadcast: bool = True):
        self.port, self.bind, self.broadcast = port, bind, broadcast
        self.peers = list(peers or [])
        self.sock: socket.socket | None = None
        self._running = False

    def start(self, on_frame: Callable[[bytes], None]) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind((self.bind, self.port))
        s.settimeout(1.0)
        self.sock, self._running = s, True

        def loop():
            while self._running:
                try:
                    data, _ = s.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:  # e.g. Windows WSAECONNRESET after ICMP unreachable
                    if not self._running:
                        break
                    continue
                try:
                    on_frame(data)
                except Exception as e:  # never let one bad frame kill the receiver
                    print(f"[darkmesh] error handling frame: {e}")

        threading.Thread(target=loop, daemon=True, name="darkmesh-rx").start()

    def send(self, data: bytes) -> None:
        if not self.sock or len(data) > MAX_DATAGRAM:
            return
        targets = ([("255.255.255.255", self.port)] if self.broadcast else []) + self.peers
        for t in targets:
            try:
                self.sock.sendto(data, t)
            except OSError:
                pass

    def stop(self) -> None:
        self._running = False
        if self.sock:
            self.sock.close()


class MemoryNetwork:
    """Simulated radio: frames reach only nodes currently linked to the sender."""

    def __init__(self) -> None:
        self.links: set[frozenset[str]] = set()
        self.endpoints: dict[str, "MemoryTransport"] = {}
        self.queue: deque[tuple[str, str, bytes]] = deque()
        self.frames_sent = 0

    def transport(self, name: str) -> "MemoryTransport":
        t = MemoryTransport(self, name)
        self.endpoints[name] = t
        return t

    def link(self, a: str, b: str) -> None:
        self.links.add(frozenset((a, b)))

    def unlink(self, a: str, b: str) -> None:
        self.links.discard(frozenset((a, b)))

    def neighbours(self, name: str) -> list[str]:
        return [n for n in self.endpoints if n != name and frozenset((name, n)) in self.links]

    def _send(self, src: str, data: bytes) -> None:
        self.frames_sent += 1
        for n in self.neighbours(src):
            self.queue.append((src, n, data))

    def run(self, max_frames: int = 100_000) -> int:
        """Deliver queued frames (and any they trigger) until the network is quiet."""
        delivered = 0
        while self.queue and delivered < max_frames:
            _, dst, data = self.queue.popleft()
            ep = self.endpoints[dst]
            if ep.on_frame:
                ep.on_frame(data)
            delivered += 1
        return delivered


class MemoryTransport:
    def __init__(self, net: MemoryNetwork, name: str):
        self.net, self.name = net, name
        self.on_frame: Callable[[bytes], None] | None = None

    def start(self, on_frame: Callable[[bytes], None]) -> None:
        self.on_frame = on_frame

    def send(self, data: bytes) -> None:
        self.net._send(self.name, data)

    def stop(self) -> None:
        self.on_frame = None
