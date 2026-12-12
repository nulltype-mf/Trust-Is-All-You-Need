"""Transports: anything that can broadcast datagrams to whoever is in range.

* :class:`UDPTransport`: real network. Works on any local link with no router,
  server or internet: a phone hotspot with mobile data off, a laptop hotspot,
  or a single Ethernet cable between two laptops (both get 169.254.x.x
  link-local addresses automatically). Frames go to

  1. the limited broadcast 255.255.255.255,
  2. the *directed* broadcast of every local adapter (Windows sends the limited
     broadcast out of only one adapter, so this is what makes a second adapter
     such as a cable or a hotspot work),
  3. every peer we have heard from recently (learned from incoming frames, so
     if broadcast works in only one direction, unicast replies close the loop),
  4. explicit ``--peer`` addresses, for networks that filter broadcast.

* :class:`MemoryNetwork`: in-process radio simulation with a mutable link
  graph, used by the demo simulation and the tests.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from typing import Callable

DEFAULT_PORT = 47474
MAX_DATAGRAM = 60_000
LEARNED_TTL = 120.0      # seconds a learned peer stays a unicast target after we last heard it
IFACE_REFRESH = 10.0     # seconds between adapter re-scans (a cable or hotspot may appear mid-demo)


def local_interfaces() -> list[dict]:
    """Local IPv4 adapters as ``[{"name", "ip", "prefix", "broadcast"}]`` (loopback excluded).

    On Windows the adapter list (with real prefix lengths, including 169.254.x.x
    link-local addresses that ``getaddrinfo`` omits) comes from PowerShell's
    ``Get-NetIPAddress``. Elsewhere, or if that fails, we fall back to the host's
    resolver and assume /24 (and /16 for link-local).
    """
    out: list[dict] = []
    if sys.platform == "win32":
        try:
            cmd = ("Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,IPAddress,PrefixLength,"
                   "AddressState | ConvertTo-Json -Compress")
            raw = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                                 capture_output=True, text=True, timeout=8,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
            rows = json.loads(raw) if raw.strip() else []
            for r in rows if isinstance(rows, list) else [rows]:
                if str(r.get("AddressState")) not in ("4", "Preferred"):   # skip duplicate/tentative addresses
                    continue
                out.append(_iface(str(r.get("InterfaceAlias", "")), str(r["IPAddress"]), int(r["PrefixLength"])))
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            out = []
    if not out:
        try:
            ips = {i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
        except OSError:
            ips = set()
        out = [_iface("", ip, 16 if ip.startswith("169.254.") else 24) for ip in sorted(ips)]
    return [i for i in out if i and not i["ip"].startswith("127.")]


def _iface(name: str, ip: str, prefix: int) -> dict:
    try:
        net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
    except ValueError:
        return {}
    bcast = str(net.broadcast_address) if prefix < 31 else ""
    return {"name": name, "ip": ip, "prefix": prefix, "broadcast": bcast}


class UDPTransport:
    def __init__(self, port: int = DEFAULT_PORT, peers: list[tuple[str, int]] | None = None,
                 bind: str = "0.0.0.0", broadcast: bool = True, discover: bool | None = None):
        self.port, self.bind, self.broadcast = port, bind, broadcast
        self.peers = list(peers or [])
        # Adapter discovery and peer learning are for real networks; loopback drills/tests skip them.
        self.discover = (bind == "0.0.0.0" and broadcast) if discover is None else discover
        self.sock: socket.socket | None = None
        self._running = False
        self._lock = threading.Lock()
        self.interfaces: list[dict] = []
        self.learned: dict[str, float] = {}          # ip -> last time we heard any frame from it
        self.on_datagram: Callable[[bytes, tuple[str, int]], None] | None = None
        self.frames_in = self.frames_out = 0

    # ------------------------------------------------------------- lifecycle
    def start(self, on_frame: Callable[[bytes], None]) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind((self.bind, self.port))
        s.settimeout(1.0)
        self.sock, self._running = s, True
        if self.discover:
            self.interfaces = local_interfaces()
            threading.Thread(target=self._rescan, daemon=True, name="darkmesh-ifaces").start()

        def loop():
            while self._running:
                try:
                    data, addr = s.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:  # e.g. Windows WSAECONNRESET after ICMP unreachable
                    if not self._running:
                        break
                    continue
                self.frames_in += 1
                if self.discover and addr[0] not in self.own_ips() and addr[1] == self.port:
                    with self._lock:
                        self.learned[addr[0]] = time.time()
                try:
                    if self.on_datagram:
                        self.on_datagram(data, addr)
                    on_frame(data)
                except Exception as e:  # never let one bad frame kill the receiver
                    print(f"[darkmesh] error handling frame: {e}")

        threading.Thread(target=loop, daemon=True, name="darkmesh-rx").start()

    def _rescan(self) -> None:
        while self._running:
            time.sleep(IFACE_REFRESH)
            if self._running:
                found = local_interfaces()
                if found or not self.interfaces:
                    self.interfaces = found

    def stop(self) -> None:
        self._running = False
        if self.sock:
            self.sock.close()

    # -------------------------------------------------------------- addressing
    def own_ips(self) -> set[str]:
        return {i["ip"] for i in self.interfaces} | {"127.0.0.1"}

    def add_peer(self, host: str, port: int | None = None) -> None:
        t = (host, port or self.port)
        if t not in self.peers:
            self.peers.append(t)

    def targets(self) -> list[tuple[str, int]]:
        out: list[tuple[str, int]] = []
        if self.broadcast:
            out.append(("255.255.255.255", self.port))
            if self.discover:
                out += [(i["broadcast"], self.port) for i in self.interfaces if i.get("broadcast")]
        if self.discover:
            now = time.time()
            with self._lock:
                out += [(ip, self.port) for ip, t in self.learned.items() if now - t < LEARNED_TTL]
        out += self.peers
        return list(dict.fromkeys(out))  # de-duplicate, keep order

    def send(self, data: bytes) -> None:
        if not self.sock or len(data) > MAX_DATAGRAM:
            return
        for t in self.targets():
            try:
                self.sock.sendto(data, t)
                self.frames_out += 1
            except OSError:
                pass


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
