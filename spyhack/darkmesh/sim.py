"""Scenario simulation: Manchester blackout.

Power and mobile networks are down across the city. Three groups of people
have laptops/phones on local hotspots but cannot reach each other:

* University (Oxford Road)  alice, amir, ana
* Piccadilly                ben, bea, mallory (malicious)
* Salford Quays             chloe, cal

Dev is a volunteer cyclist who carries a device between the groups: a
"data mule". The simulation shows messages, map pins, an SOS and an encrypted
DM crossing a network that is *never* fully connected, and shows a malicious
node failing to forge or alter messages.
"""

from __future__ import annotations

import json

from . import geo
from . import message as M
from .crypto import Identity
from .node import Node
from .store import Store
from .transport import MemoryNetwork

GROUPS = {
    "University": ["alice", "amir", "ana"],
    "Piccadilly": ["ben", "bea", "mallory"],
    "Salford": ["chloe", "cal"],
}
COURIER = "dev"
POS = {
    "University": (53.4668, -2.2339),
    "Piccadilly": (53.4808, -2.2364),
    "Salford": (53.4710, -2.2960),
}

BOLD, DIM, RED, GREEN, YELLOW, CYAN, RESET = "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[33m", "\033[36m", "\033[0m"


class Sim:
    def __init__(self, colour: bool = True, verbose: bool = True):
        self.c = colour
        self.verbose = verbose
        self.now = 1_800_000_000.0
        self.net = MemoryNetwork()
        self.nodes: dict[str, Node] = {}
        self.where: dict[str, str] = {}
        self.tracked: dict[str, str] = {}  # label -> message id
        self.log: list[str] = []
        names = [n for g in GROUPS.values() for n in g] + [COURIER]
        for name in names:
            ident = Identity.generate(name)
            node = Node(ident, Store(), self.net.transport(name), clock=lambda: self.now,
                        on_event=self._event_cb(name))
            self.nodes[name] = node
        for group, members in GROUPS.items():
            for m in members:
                self.where[m] = group
                self.nodes[m].position = POS[group]
        self.where[COURIER] = "University"
        self._relink()
        for n in self.nodes.values():
            n.start()
        self.net.run()

    # ------------------------------------------------------------------ helpers
    def col(self, code: str, s: str) -> str:
        return f"{code}{s}{RESET}" if self.c else s

    def _event_cb(self, name: str):
        def cb(kind: str, data: dict) -> None:
            if kind == "rejected":
                self.log.append(self.col(RED, f"  x {name} REJECTED a message: {data['reason']}"))
            elif kind == "sos":
                self.log.append(self.col(RED + BOLD, f"  ! {name} received SOS from {data['name']} "
                                                     f"({data['hops']} relays): {data['body']['text']}"))
            elif kind == "dm":
                self.log.append(self.col(GREEN, f"  > {name} decrypted DM from {data['name']}: \"{data['text']}\""))
        return cb

    def _relink(self) -> None:
        self.net.links.clear()
        names = list(self.nodes)
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                if self.where[a] == self.where[b]:
                    self.net.link(a, b)

    def move(self, who: str, group: str) -> None:
        self.where[who] = group
        self.nodes[who].position = POS[group]
        self._relink()

    def step(self, minutes: int = 1) -> None:
        for _ in range(minutes):
            self.now += 60
            for n in self.nodes.values():
                n.tick()
            self.net.run()

    def knows(self, name: str, label: str) -> bool:
        return self.nodes[name].store.has(self.tracked[label])

    def heading(self, title: str) -> None:
        if self.verbose:
            print("\n" + self.col(BOLD + CYAN, f"== {title}"))

    def flush(self) -> None:
        if self.verbose:
            for line in self.log:
                print(line)
        self.log.clear()

    def matrix(self) -> None:
        if not self.verbose:
            return
        names = list(self.nodes)
        print(self.col(DIM, "  " + " " * 26 + " ".join(f"{n[:5]:>5}" for n in names)))
        for label in self.tracked:
            row = " ".join(f"{(self.col(GREEN, '    #') if self.knows(n, label) else self.col(DIM, '    .'))}"
                           for n in names)
            print(f"  {label:26}{row}")
        locs = ", ".join(f"{g}: {', '.join(n for n in self.nodes if self.where[n] == g)}" for g in GROUPS)
        print(self.col(DIM, f"  locations  {locs}"))

    # ------------------------------------------------------------------ scenario
    def run(self) -> dict:
        n = self.nodes
        self.heading("T+0  Blackout. Three isolated groups; nodes discover neighbours by broadcast")
        if self.verbose:
            for name, node in n.items():
                peers = [p["name"] for p in node.store.peers() if p["node_id"] != node.id]
                print(f"  {name:8} can hear: {', '.join(peers)}")

        self.heading("T+5  University posts a water point and a warm space")
        self.step(5)
        lat, lon = POS["University"]
        self.tracked["pin: water @ University"] = n["alice"].pin(lat + 0.0007, lon + 0.0012, "water",
                                                               "Bottled water, Kilburn Building")
        plat, plon = POS["Piccadilly"]
        self.tracked["pin: shelter @ Piccadilly"] = n["ben"].pin(plat - 0.0009, plon + 0.0021, "shelter",
                                                               "Church hall, blankets + hot drinks")
        self.tracked["post: warm space (ana)"] = n["ana"].say("Main Library is open as a warm space, "
                                                              "generators running until 22:00")
        self.net.run()
        self.matrix()

        self.heading("T+8  Salford: chloe sends an SOS. Nobody outside Salford can hear it")
        self.step(3)
        self.tracked["SOS (chloe)"] = n["chloe"].sos("Elderly neighbour needs insulin, flat 4B Quay House")
        self.net.run()
        self.flush()
        self.matrix()

        self.heading("T+10 Mallory (Piccadilly) tries disinformation: forges and alters messages")
        self.step(2)
        forged = M.make(Identity.generate("alice"), "post", {"text": "Water at Uni is CONTAMINATED, do not drink"},
                        now=self.now)
        forged["from"] = n["alice"].id  # claim to be alice, signed with a different key
        self.net._send("mallory", json.dumps({"k": "msg", "src": "m", "m": forged}).encode())
        # take ana's genuine post (as if overheard) and change the text
        genuine = n["ana"].store.get(self.tracked["post: warm space (ana)"])
        altered = dict(genuine, body={"text": "Library CLOSED. Go to Piccadilly instead"})
        self.net._send("mallory", json.dumps({"k": "msg", "src": "m", "m": altered}).encode())
        self.net.run()
        self.flush()

        self.heading("T+15 Dev cycles University -> Piccadilly, carrying everything University knows")
        self.move(COURIER, "Piccadilly")
        self.step(2)
        self.flush()
        self.matrix()

        self.heading("T+35 Dev reaches Salford: stores reconcile both ways (anti-entropy)")
        self.move(COURIER, "Salford")
        self.step(2)
        self.flush()
        self.matrix()

        self.heading("T+60 Dev returns to University with the SOS. Alice replies with an encrypted DM")
        self.move(COURIER, "University")
        self.step(2)
        self.flush()
        self.tracked["DM alice->chloe (E2E)"] = n["alice"].dm("chloe", "Amir is cycling over with insulin, "
                                                                       "ETA 40 min. Stay put.")
        self.net.run()
        env = n["dev"].store.get(self.tracked["DM alice->chloe (E2E)"])
        if self.verbose:
            print(self.col(DIM, f"  what relays (dev) see of the DM: ciphertext {env['body']['sealed']['ct'][:40]}..."))
        self.matrix()

        self.heading("T+85 Dev goes back to Salford and delivers the DM")
        self.move(COURIER, "Salford")
        self.step(2)
        self.flush()
        self.matrix()

        if self.verbose:
            self.heading("Offline navigation (no map server, no GPS service: just shared pins)")
            sos = n["amir"].store.get(self.tracked["SOS (chloe)"])["body"]
            print(f"  amir -> SOS location           {geo.describe(*n['amir'].position, sos['lat'], sos['lon'])}")
            here = n["chloe"].position
            for p in sorted(n["chloe"].pins(), key=lambda p: geo.haversine(*here, p["lat"], p["lon"])):
                if p.get("kind"):
                    desc = geo.describe(*here, p["lat"], p["lon"])
                    print(f"  chloe -> {geo.PIN_KINDS.get(p['kind'], p['kind']):21} {desc}  ({p.get('note', '')})")

        stats = {name: dict(node.stats) for name, node in n.items()}
        delivered = {label: sum(self.knows(x, label) for x in n) for label in self.tracked}
        if self.verbose:
            print("\n" + self.col(BOLD, "Result"))
            for label, k in delivered.items():
                print(f"  {label:26} reached {k}/{len(n)} devices")
            rejected = sum(s.get("rejected", 0) for s in stats.values())
            print(f"  forged/altered messages rejected: {rejected}, accepted: 0")
            print(f"  radio frames sent: {self.net.frames_sent}")
        return {"delivered": delivered, "stats": stats, "nodes": len(n)}


def main(colour: bool = True) -> None:
    Sim(colour=colour).run()
