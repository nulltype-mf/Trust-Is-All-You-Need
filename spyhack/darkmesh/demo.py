"""Step-able, map-based DarkMesh scenario for the graphical web demo.

This drives the *real* protocol stack (``Node``, ``Store``, signed envelopes,
X25519/ChaCha20-Poly1305 DMs) over an in-memory radio whose links are computed
from geographic distance: two devices can talk only when they are within
``RANGE_M`` metres. Moving a node on the map changes who can hear whom, exactly
like a person walking across the city with a phone.

Every frame that crosses a link is recorded so the browser can animate it.
Nothing here is mocked: if the UI shows a message arriving, a ``Node`` accepted
a signature-checked envelope; if it shows "cannot decrypt", a real
ChaCha20-Poly1305 open failed with that node's key.
"""

from __future__ import annotations

import base64
import json
import math
import threading

from . import geo
from . import message as M
from .crypto import Identity
from .node import Node
from .store import Store
from .transport import MemoryNetwork

RANGE_M = 500.0  # Wi-Fi hotspot / ad-hoc range in a built-up area (generous)
TICK_S = 120  # simulated seconds per tick
START = 1_800_000_000.0

GROUPS = {  # centre of each isolated group
    "University": (53.4668, -2.2339),
    "Piccadilly": (53.4808, -2.2364),
    "Salford Quays": (53.4710, -2.2960),
}
PEOPLE = [  # name, group, metres north, metres east, role
    ("alice", "University", 150, -130, "civilian"),
    ("amir", "University", -150, -110, "civilian"),
    ("ana", "University", 140, 150, "civilian"),
    ("ben", "Piccadilly", 140, -150, "civilian"),
    ("bea", "Piccadilly", -150, -60, "civilian"),
    ("mallory", "Piccadilly", 60, 180, "malicious"),
    ("chloe", "Salford Quays", 120, -130, "civilian"),
    ("cal", "Salford Quays", -130, 120, "civilian"),
    ("dev", "University", -160, 170, "mule"),
]
MULE = "dev"


def offset(lat: float, lon: float, north_m: float, east_m: float) -> tuple[float, float]:
    dlat = north_m / 111_320.0
    dlon = east_m / (111_320.0 * math.cos(math.radians(lat)))
    return lat + dlat, lon + dlon


class TracingNetwork(MemoryNetwork):
    """MemoryNetwork that records every delivered frame for animation."""

    def __init__(self) -> None:
        super().__init__()
        self.trace: list[dict] = []

    def run(self, max_frames: int = 100_000) -> int:
        delivered = 0
        while self.queue and delivered < max_frames:
            src, dst, data = self.queue.popleft()
            self.trace.append(_summarise(src, dst, data))
            ep = self.endpoints[dst]
            if ep.on_frame:
                ep.on_frame(data)
            delivered += 1
        return delivered


def _summarise(src: str, dst: str, data: bytes) -> dict:
    out = {"src": src, "dst": dst, "bytes": len(data), "k": "?"}
    try:
        f = json.loads(data)
        out["k"] = f.get("k", "?")
        if out["k"] == "msg":
            env = f["m"]
            out.update(t=env.get("t"), mid=M.msg_id(env), hops=env.get("hops"))
        elif out["k"] in ("inv", "want"):
            out["n"] = len(f.get("ids", []))
    except (ValueError, KeyError, TypeError):
        pass
    return out


SCENES = [
    ("Blackout", "Power and mobile networks are down. Three groups have phones on local hotspots but are "
     "out of radio range of each other. Each device announces itself to whoever can hear it."),
    ("Groups share what they know", "University pins a water point and Ana posts that the library is a warm "
     "space; Piccadilly pins a shelter. Messages flood instantly, but only inside each group."),
    ("SOS from Salford", "Chloe needs insulin for a neighbour and sends an SOS. Nobody outside Salford Quays "
     "can hear it: there is no path."),
    ("Mallory attacks", "Mallory (Piccadilly) forges a post in Alice's name and alters Ben's genuine post. "
     "Every receiver checks the Ed25519 signature and rejects both."),
    ("Dev cycles to Piccadilly", "Dev is a volunteer with a phone. As Dev comes into range, the stores "
     "reconcile: each side advertises the IDs it has, and the other asks for what it is missing."),
    ("Dev cycles on to Salford", "Dev carries University's and Piccadilly's messages to Salford, and picks up "
     "Chloe's SOS. Dev is a 'data mule': the network is never connected end to end."),
    ("Dev brings the SOS home, Alice replies privately", "Back at University everyone sees the SOS. Alice "
     "pins a public meeting point and sends Chloe an end-to-end encrypted message. Dev carries both, but can only "
     "read the pin."),
    ("Encrypted reply delivered", "Dev returns to Salford. Cal and Dev relayed the message; only Chloe's key "
     "opens it. Chloe's device shows the way to the meeting point: distance, compass bearing, walking time."),
]


class MeshDemo:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.reset()

    # ------------------------------------------------------------------ setup
    def reset(self) -> None:
        with self.lock:
            self.now = START
            self.net = TracingNetwork()
            self.nodes: dict[str, Node] = {}
            self.role: dict[str, str] = {}
            self.home: dict[str, str] = {}
            self.labels: dict[str, dict] = {}  # mid -> {label, type, from}
            self.events: list[dict] = []
            self.scene = 0
            for name, group, dn, de, role in PEOPLE:
                node = Node(Identity.generate(name), Store(), self.net.transport(name), clock=lambda: self.now,
                            on_event=self._event_cb(name))
                node.position = offset(*GROUPS[group], dn, de)
                self.nodes[name], self.role[name], self.home[name] = node, role, group
            self._relink()
            for n in self.nodes.values():
                n.start()
            self.net.run()
            self.net.trace.clear()

    def _event_cb(self, name: str):
        def cb(kind: str, data: dict) -> None:
            if kind == "rejected":
                self.events.append({"node": name, "kind": "rejected", "text": data["reason"]})
            elif kind == "sos":
                self.events.append({"node": name, "kind": "sos", "text": f"SOS from {data['name']} "
                                    f"after {data['hops']} relay(s)"})
            elif kind == "dm":
                self.events.append({"node": name, "kind": "dm", "text": f"decrypted message from {data['name']}"})
        return cb

    # ---------------------------------------------------------------- physics
    def distance(self, a: str, b: str) -> float:
        return geo.haversine(*self.nodes[a].position, *self.nodes[b].position)

    def _relink(self) -> None:
        self.net.links.clear()
        names = list(self.nodes)
        for i, a in enumerate(names):
            for b in names[i + 1:]:
                if self.distance(a, b) <= RANGE_M:
                    self.net.link(a, b)

    def _tick(self) -> dict:
        """Advance one tick: everyone announces/syncs, frames propagate. Returns the animation frame."""
        self.now += TICK_S
        self._relink()
        for n in self.nodes.values():
            n.tick()
        self.net.run()
        return self._flush()

    def _flush(self) -> dict:
        frames, self.net.trace = self.net.trace, []
        events, self.events = self.events, []
        content = [f for f in frames if f["k"] == "msg" and f.get("t") != "hello"]
        control = len(frames) - len(content)
        return {"now": self.now, "positions": self._positions(), "links": self._links(),
                "frames": content, "control_frames": control,
                "bytes": sum(f["bytes"] for f in frames), "events": events, "known": self._known()}

    def _known(self) -> dict:
        return {mid: [n for n, node in self.nodes.items() if node.store.has(mid)] for mid in self.labels}

    def _move_path(self, name: str, to: tuple[float, float], step_m: float = 260.0) -> list[dict]:
        lat0, lon0 = self.nodes[name].position
        d = geo.haversine(lat0, lon0, *to)
        steps = max(1, math.ceil(d / step_m))
        out = []
        for i in range(1, steps + 1):
            f = i / steps
            self.nodes[name].position = (lat0 + (to[0] - lat0) * f, lon0 + (to[1] - lon0) * f)
            out.append(self._tick())
        return out

    # ---------------------------------------------------------------- actions
    def _publish(self, name: str, label: str, mid: str) -> str:
        env = self.nodes[name].store.get(mid)
        self.labels[mid] = {"label": label, "type": env["t"], "from": name}
        self.net.run()
        return mid

    def post(self, name: str, text: str, label: str | None = None) -> str:
        mid = self.nodes[name].say(text[:500])
        return self._publish(name, label or f"post ({name})", mid)

    def sos(self, name: str, text: str, label: str | None = None) -> str:
        mid = self.nodes[name].sos(text[:500])
        return self._publish(name, label or f"SOS ({name})", mid)

    def pin(self, name: str, kind: str, note: str, north: float, east: float, label: str) -> str:
        lat, lon = offset(*self.nodes[name].position, north, east)
        mid = self.nodes[name].pin(lat, lon, kind, note)
        return self._publish(name, label, mid)

    def dm(self, name: str, to: str, text: str, label: str | None = None) -> str:
        mid = self.nodes[name].dm(to, text[:500])
        return self._publish(name, label or f"private {name} → {to}", mid)

    def attack(self) -> None:
        """Mallory injects a forged post and an altered copy of a genuine one."""
        alice = self.nodes["alice"]
        forged = M.make(Identity.generate("alice"), "post",
                        {"text": "Water at the University is CONTAMINATED, do not drink"}, now=self.now)
        forged["from"] = alice.id  # claims to be Alice, signed with someone else's key
        self.net._send("mallory", json.dumps({"k": "msg", "src": "mallory", "m": forged}).encode())
        heard = [m for m, v in self.labels.items() if v["type"] == "post" and self.nodes["mallory"].store.has(m)]
        if not heard:  # Mallory has not overheard a genuine post yet
            heard = [self.post("ben", "Church hall shelter is open, bring a torch", "post: shelter open (Ben)")]
        genuine = self.nodes["mallory"].store.get(heard[0])
        altered = dict(genuine, body={"text": "Church hall shelter is CLOSED, police say stay away"})
        self.net._send("mallory", json.dumps({"k": "msg", "src": "mallory", "m": altered}).encode())
        self.net.run()
        for f in self.net.trace:
            if f["src"] == "mallory" and f.get("k") == "msg":
                f["malicious"] = True

    def move(self, name: str, lat: float, lon: float) -> dict:
        """Drop a node somewhere on the map; links follow distance."""
        if name not in self.nodes:
            raise KeyError(name)
        lat = min(max(float(lat), 53.44), 53.51)
        lon = min(max(float(lon), -2.33), -2.20)
        with self.lock:
            self.nodes[name].position = (lat, lon)
            return {"timeline": [self._tick()], **self.state()}

    def send(self, sender: str, kind: str, text: str, to: str | None = None) -> dict:
        """Free-play: publish from any node, then let one tick of sync happen."""
        if sender not in self.nodes:
            raise KeyError(sender)
        text = (text or "").strip()[:280] or "(empty)"
        with self.lock:
            if kind == "sos":
                self.sos(sender, text, f"SOS ({sender}): {text[:24]}")
            elif kind == "dm":
                if to not in self.nodes or to == sender:
                    raise KeyError("pick a different recipient")
                self.dm(sender, to, text, f"private: {sender} → {to}")
            elif kind == "attack":
                self.attack()
            else:
                self.post(sender, text, f"post ({sender}): {text[:24]}")
            return {"timeline": [self._flush(), self._tick()], **self.state()}

    # ---------------------------------------------------------------- scenario
    def next_scene(self) -> dict:
        with self.lock:
            if self.scene >= len(SCENES):
                return {"timeline": [], "done": True, **self.state()}
            i = self.scene
            self.scene += 1
            tl: list[dict] = []
            if i == 0:
                tl.append(self._tick())
            elif i == 1:
                self.pin("alice", "water", "Bottled water, Kilburn Building", 80, 140, "pin: water (University)")
                self.pin("ben", "shelter", "Church hall, blankets and hot drinks", -100, 150,
                         "pin: shelter (Piccadilly)")
                self.post("ana", "Main Library is open as a warm space, generators until 22:00",
                          "post: warm space (Ana)")
                self.post("ben", "Church hall shelter is open, bring a torch", "post: shelter open (Ben)")
                tl.append(self._flush())
                tl.append(self._tick())
            elif i == 2:
                self.pin("cal", "medical", "First-aid kit at the Lowry stage door", 120, -80,
                         "pin: first aid (Salford)")
                self.sos("chloe", "Elderly neighbour needs insulin, flat 4B Quay House", "SOS (Chloe)")
                tl.append(self._flush())
                tl.append(self._tick())
            elif i == 3:
                self.attack()
                tl.append(self._flush())
            elif i == 4:
                tl += self._move_path(MULE, offset(*GROUPS["Piccadilly"], -200, 40))
                tl.append(self._tick())
            elif i == 5:
                tl += self._move_path(MULE, offset(*GROUPS["Salford Quays"], -170, -150))
                tl.append(self._tick())
            elif i == 6:
                tl += self._move_path(MULE, offset(*GROUPS["University"], -160, 170))
                tl.append(self._tick())
                lat, lon = offset(*GROUPS["Salford Quays"], -60, 430)
                mid = self.nodes["alice"].pin(lat, lon, "meet", "Meet Amir here: Quay House main entrance")
                self._publish("alice", "pin: meeting point (Alice)", mid)
                self.dm("alice", "chloe", "Amir is cycling over with insulin, ETA 40 min. Meet him at the "
                        "pinned entrance.", "private: Alice → Chloe")
                tl.append(self._flush())
            elif i == 7:
                tl += self._move_path(MULE, offset(*GROUPS["Salford Quays"], -170, -150))
                tl.append(self._tick())
            return {"timeline": tl, "done": self.scene >= len(SCENES), **self.state()}

    # ------------------------------------------------------------------ views
    def _positions(self) -> dict:
        return {n: list(node.position) for n, node in self.nodes.items()}

    def _links(self) -> list[list[str]]:
        return sorted(sorted(link) for link in self.net.links)

    def state(self) -> dict:
        with self.lock:
            msgs = []
            for mid, v in self.labels.items():
                holders = [n for n, node in self.nodes.items() if node.store.has(mid)]
                m = {"mid": mid, **v, "known_by": holders}
                env = self.nodes[v["from"]].store.get(mid)
                if env and env["t"] in ("pin", "sos") and env["body"].get("lat") is not None:
                    m.update(lat=env["body"]["lat"], lon=env["body"]["lon"], kind=env["body"].get("kind", "sos"))
                msgs.append(m)
            scene = SCENES[self.scene - 1] if self.scene else ("Ready", "Press Next to start the scenario.")
            return {
                "scene": self.scene, "scenes": len(SCENES), "title": scene[0], "caption": scene[1],
                "now": self.now, "range_m": RANGE_M, "groups": {g: list(p) for g, p in GROUPS.items()},
                "nodes": [{"name": n, "id": node.id, "role": self.role[n], "home": self.home[n],
                           "lat": node.position[0], "lon": node.position[1],
                           "stats": dict(node.stats), "stored": len(node.store.inventory(self.now))}
                          for n, node in self.nodes.items()],
                "links": self._links(), "messages": msgs, "frames_total": self.net.frames_sent,
            }

    def inspect(self, name: str) -> dict:
        """What one device actually holds, and what it can and cannot read."""
        with self.lock:
            node = self.nodes[name]
            items = []
            for mid, v in self.labels.items():
                env = node.store.get(mid)
                if not env:
                    continue
                item = {"mid": mid, "label": v["label"], "type": env["t"], "from": v["from"], "hops": env["hops"],
                        "signature": "valid" if M.validate(env, self.now) is None else "INVALID",
                        "bytes": len(M.canonical(env))}
                if env["t"] == "dm":
                    item["to"] = next((n for n, x in self.nodes.items() if x.id == env["body"]["to"]), "?")
                    ct_len = len(base64.b64decode(env["body"]["sealed"]["ct"]))
                    item["relay_sees"] = (f"sender {env['from'][:8]}…, recipient {env['body']['to'][:8]}…, "
                                          f"time {int(env['ts'])}, {env['hops']} hop(s), size bucket "
                                          f"{ct_len - 16} bytes (padded; the real length is hidden)")
                    item["ciphertext"] = env["body"]["sealed"]["ct"][:64]
                    if env["from"] == node.id:
                        item["readable"], item["text"] = False, "(sent by this device; only the recipient can open it)"
                    else:
                        try:
                            item["text"], item["readable"] = M.open_dm(env, node.me), True
                        except Exception as e:  # noqa: BLE001: show the real failure
                            item["readable"] = False
                            item["text"] = f"cannot decrypt ({type(e).__name__ or 'error'}): not addressed to this key"
                elif env["t"] == "pin":
                    b = env["body"]
                    item["readable"] = True
                    item["text"] = f"{geo.PIN_KINDS.get(b['kind'], b['kind'])}: {b.get('note', '')}"
                    item["nav"] = geo.describe(*node.position, b["lat"], b["lon"])
                    item["lat"], item["lon"] = b["lat"], b["lon"]
                else:
                    b = env["body"]
                    item["readable"], item["text"] = True, b.get("text", "")
                    if env["t"] == "sos" and b.get("lat") is not None:
                        item["nav"] = geo.describe(*node.position, b["lat"], b["lon"])
                        item["lat"], item["lon"] = b["lat"], b["lon"]
                items.append(item)
            return {"name": name, "id": node.id, "role": self.role[name], "stats": dict(node.stats),
                    "neighbours": self.net.neighbours(name), "items": items}
