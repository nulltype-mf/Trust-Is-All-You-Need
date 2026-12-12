"""Blackout drill: prove DarkMesh works with no Wi-Fi, no internet and a phone that dies.

Unlike the map demo (an in-memory radio), this drill uses the *real* stack:
real UDP sockets, real SQLite files on disk, real keys. Everything is bound to
127.0.0.1, so it runs with Wi-Fi and mobile data switched off. Each node
only knows its neighbour, which gives a line topology::

    alice  <-->  dev  <-->  chloe

Steps, each checked rather than assumed:

1. The three devices find each other (signed hellos, flooded through dev).
2. chloe's phone dies: their node stops and their database is closed.
3. While chloe is gone, alice pins a meeting point and sends chloe an encrypted DM.
   dev stores and carries both, and cannot read the DM.
4. chloe's phone comes back. The node reloads its identity and database from disk and
   catches up through dev by anti-entropy (inventory, then want, then msg).
5. chloe decrypts the DM and gets offline directions to the meeting point.
"""

from __future__ import annotations

import shutil
import socket
import tempfile
import time
from pathlib import Path
from typing import Callable

from . import geo
from . import message as M
from .crypto import Identity
from .node import Node
from .store import Store
from .transport import UDPTransport

HOST = "127.0.0.1"
POSITIONS = {"alice": (53.4668, -2.2339), "dev": (53.4720, -2.2700), "chloe": (53.4750, -2.2900)}
MEET = (53.4740, -2.2860)


def _free_ports(n: int) -> list[int]:
    socks, ports = [], []
    for _ in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((HOST, 0))
        socks.append(s)
        ports.append(s.getsockname()[1])
    for s in socks:
        s.close()
    return ports


def _wait(cond: Callable[[], bool], nodes: list[Node], timeout: float) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        for n in nodes:
            n.tick()
        time.sleep(0.15)
    return cond()


class _Device:
    def __init__(self, name: str, home: Path, port: int, peers: list[int]):
        self.name, self.home, self.port, self.peer_ports = name, home, port, peers
        home.mkdir(parents=True, exist_ok=True)
        Identity.generate(name).save(home / "identity.json")
        self.node: Node | None = None

    def power_on(self) -> Node:
        ident = Identity.load(self.home / "identity.json")
        store = Store(str(self.home / "mesh.db"))
        transport = UDPTransport(port=self.port, peers=[(HOST, p) for p in self.peer_ports],
                                 bind=HOST, broadcast=False)
        self.node = Node(ident, store, transport)
        self.node.position = POSITIONS[self.name]
        self.node.start()
        return self.node

    def power_off(self) -> None:
        if self.node:
            self.node.transport.stop()
            self.node.store.close()
            self.node = None


def run(say: Callable[[str], None] = print, timeout: float = 10.0) -> dict:
    """Run the drill. Returns a dict of checks (all True on success)."""
    work = Path(tempfile.mkdtemp(prefix="darkmesh-drill-"))
    pa, pd, pc = _free_ports(3)
    devs = {"alice": _Device("alice", work / "alice", pa, [pd]),
            "dev": _Device("dev", work / "dev", pd, [pa, pc]),
            "chloe": _Device("chloe", work / "chloe", pc, [pd])}
    checks: dict[str, bool] = {}
    t0 = time.monotonic()

    def ok(key: str, passed: bool, text: str) -> None:
        checks[key] = passed
        say(f"  {'PASS' if passed else 'FAIL'}  {text}")

    try:
        say(f"Blackout drill: 3 devices, real UDP on {HOST} only (no Wi-Fi or internet needed), "
            f"SQLite stores in {work}")
        say("Topology: alice <-> dev <-> chloe  (alice and chloe cannot hear each other)\n")
        a, d, c = (devs[k].power_on() for k in ("alice", "dev", "chloe"))
        nodes = [a, d, c]

        say("1. Devices switch on and discover each other")
        found = _wait(lambda: a.store.find_peer("chloe") is not None and c.store.find_peer("alice") is not None,
                      nodes, timeout)
        ok("discovery", found, "alice and chloe learned each other's keys, relayed through dev")

        say("2. chloe's phone battery dies")
        devs["chloe"].power_off()
        ok("chloe_off", devs["chloe"].node is None, "chloe's node stopped and their database closed")

        say("3. While chloe is offline, alice pins a meeting point and sends chloe an encrypted message")
        pin_id = a.pin(*MEET, "meet", "Meeting point: library side entrance")
        dm_id = a.dm("chloe", "Generator at the library. Meet at the side entrance at 18:00.")
        nodes = [a, d]
        carried = _wait(lambda: d.store.has(pin_id) and d.store.has(dm_id), nodes, timeout)
        ok("dev_carries", carried, "dev stored the pin and the DM to carry them")
        try:
            M.open_dm(d.store.get(dm_id), d.me)
            unreadable = False
        except Exception:
            unreadable = True
        ok("dev_cannot_read", unreadable, "dev cannot decrypt the DM it carries (authenticated decryption fails)")

        say("4. chloe switches back on, reloads their identity and messages from disk, and catches up")
        disk = Store(str(devs["chloe"].home / "mesh.db"))
        remembered = disk.find_peer("alice") is not None
        disk.close()
        ok("persisted", remembered, "before reconnecting, their database on disk still holds alice's key")
        c = devs["chloe"].power_on()
        nodes = [a, d, c]
        caught_up = _wait(lambda: c.store.has(pin_id) and c.store.has(dm_id), nodes, timeout)
        ok("rejoin_sync", caught_up, "anti-entropy delivered what chloe missed while offline")

        say("5. chloe reads the message and gets directions, with no map server")
        texts = [m.get("text") for m in c.inbox() if m["t"] == "dm"]
        ok("dm_read", any(t and "18:00" in t for t in texts), f"decrypted: \"{texts[0] if texts else ''}\"")
        pins = [p for p in c.pins() if p.get("kind") == "meet"]
        if pins:
            directions = geo.describe(*POSITIONS["chloe"], pins[0]["lat"], pins[0]["lon"])
            ok("directions", True, f"meeting point: {directions}")
        else:
            ok("directions", False, "meeting point not found")

        say(f"\n{sum(checks.values())}/{len(checks)} checks passed in {time.monotonic() - t0:.1f}s.")
        return checks
    finally:
        for dv in devs.values():
            dv.power_off()
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    checks = run()
    return 0 if checks and all(checks.values()) else 1
