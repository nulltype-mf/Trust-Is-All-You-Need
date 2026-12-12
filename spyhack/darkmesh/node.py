"""A DarkMesh node: flood-with-dedupe for live delivery plus anti-entropy sync.

Two complementary mechanisms make delivery robust when the network keeps
fragmenting:

1. **Flooding**: a new, valid message is rebroadcast once by every node
   (hop-limited, de-duplicated by message ID). Fast when nodes are connected.
2. **Anti-entropy (store-and-forward)**: every few seconds a node broadcasts
   an *inventory* of the message IDs it holds. Neighbours reply with a *want*
   list of the IDs they're missing and receive them. So when someone walks
   from one isolated group to another (a "data mule"), the groups' message
   stores reconcile automatically.

Every message is signature-checked before it is stored or relayed, so a
malicious relay can drop messages but cannot forge or alter them.
"""

from __future__ import annotations

import json
import re
import time
from collections import defaultdict, deque
from typing import Callable

from . import message as M
from .crypto import Identity
from .store import Store

HELLO_EVERY = 300  # seconds
RATE_LIMIT = (60, 60.0)  # max messages per sender per window (seconds)
ID_RE = re.compile(r"^[0-9a-f]{32}$")


class Node:
    def __init__(self, identity: Identity, store: Store, transport, clock: Callable[[], float] = time.time,
                 on_event: Callable[[str, dict], None] | None = None):
        self.me, self.store, self.transport, self.clock = identity, store, transport, clock
        self.on_event = on_event or (lambda kind, data: None)
        self.stats = defaultdict(int)
        self._last_hello = -1e18
        self._rate: dict[str, deque] = defaultdict(deque)
        self.position: tuple[float, float] | None = None
        self._rejected: deque[str] = deque(maxlen=512)  # IDs already rejected: the same frame often arrives by
        #                                                 several routes (broadcast + unicast), report it once

    # ---------------------------------------------------------------- lifecycle
    @property
    def id(self) -> str:
        return self.me.node_id

    def start(self) -> None:
        self.store.upsert_peer(self.id, self.me.name, self.me.enc_pub, self.me.sign_pub, self.clock())
        self.transport.start(self.on_frame)
        self.tick()

    def tick(self) -> None:
        """Call periodically: announce ourselves and advertise our inventory."""
        now = self.clock()
        if now - self._last_hello >= HELLO_EVERY:
            self._last_hello = now
            self.publish(M.make(self.me, "hello", {"name": self.me.name, "enc": self.me.enc_pub}, now=now))
        inv = self.store.inventory(now)
        if inv:
            self._send({"k": "inv", "ids": inv})
        self.store.purge_expired(now)

    # ----------------------------------------------------------------- sending
    def _send(self, frame: dict) -> None:
        frame["src"] = self.id
        self.transport.send(json.dumps(frame, separators=(",", ":")).encode())

    def publish(self, env: dict) -> str:
        mid = M.msg_id(env)
        self.store.add(mid, env, self.clock())
        self._send({"k": "msg", "m": env})
        return mid

    def say(self, text: str) -> str:
        return self.publish(M.make(self.me, "post", {"text": text}, now=self.clock()))

    def sos(self, text: str) -> str:
        body = {"text": text, "lat": None, "lon": None}
        if self.position:
            body["lat"], body["lon"] = self.position
        return self.publish(M.make(self.me, "sos", body, now=self.clock()))

    def pin(self, lat: float, lon: float, kind: str, note: str = "") -> str:
        return self.publish(M.make(self.me, "pin", {"lat": lat, "lon": lon, "kind": kind, "note": note},
                                   now=self.clock()))

    def dm(self, who: str, text: str) -> str:
        peer = self.store.find_peer(who)
        if not peer:
            raise LookupError(f"unknown peer '{who}' (wait for their hello, or check /peers)")
        return self.publish(M.make_dm(self.me, peer["node_id"], peer["enc_pub"], text, now=self.clock()))

    # --------------------------------------------------------------- receiving
    def on_frame(self, data: bytes) -> None:
        try:
            frame = json.loads(data)
        except (ValueError, UnicodeDecodeError):
            self.stats["garbage"] += 1
            return
        if not isinstance(frame, dict) or frame.get("src") == self.id:
            return
        k = frame.get("k")
        if k == "msg" and isinstance(frame.get("m"), dict):
            self._receive(frame["m"])
        elif k == "inv" and isinstance(frame.get("ids"), list):
            missing = [i for i in frame["ids"][:500] if isinstance(i, str) and ID_RE.match(i)
                       and not self.store.has(i)]
            if missing:
                self._send({"k": "want", "to": frame.get("src"), "ids": missing[:64]})
        elif k == "want" and frame.get("to") == self.id and isinstance(frame.get("ids"), list):
            for mid in frame["ids"][:64]:
                env = self.store.get(mid) if isinstance(mid, str) else None
                if env:
                    self.stats["synced_out"] += 1
                    self._send({"k": "msg", "m": dict(env, hops=min(env["hops"] + 1, M.MAX_HOPS))})

    def _rate_ok(self, sender: str, now: float) -> bool:
        limit, window = RATE_LIMIT
        q = self._rate[sender]
        while q and q[0] < now - window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True

    def _receive(self, env: dict) -> None:
        now = self.clock()
        try:
            mid = M.msg_id(env)
        except (KeyError, TypeError):
            self.stats["rejected"] += 1
            return
        if self.store.has(mid) or mid in self._rejected:
            self.stats["duplicates"] += 1
            return
        err = M.validate(env, now)
        if err:
            self._rejected.append(mid)
            self.stats["rejected"] += 1
            self.on_event("rejected", {"from": env.get("from"), "reason": err})
            return
        if not self._rate_ok(env["from"], now):
            self.stats["rate_limited"] += 1
            return
        self.store.add(mid, env, now)
        self.stats["accepted"] += 1
        self._deliver(mid, env)
        if env["hops"] < M.MAX_HOPS:
            relay = dict(env, hops=env["hops"] + 1)
            self._send({"k": "msg", "m": relay})

    def _deliver(self, mid: str, env: dict) -> None:
        t, body = env["t"], env["body"]
        if t == "hello":
            self.store.upsert_peer(env["from"], str(body["name"])[:40], body["enc"], env["pk"], self.clock())
            self.on_event("peer", {"id": env["from"], "name": body["name"], "hops": env["hops"]})
            return
        sender = self.store.find_peer(env["from"])
        data = {"id": mid, "from": env["from"], "name": sender["name"] if sender else env["from"][:8],
                "ts": env["ts"], "hops": env["hops"], "body": body}
        if t == "dm":
            if body["to"] != self.id:
                return  # relay only: we can't read it
            try:
                data["text"] = M.open_dm(env, self.me)
            except Exception:
                self.on_event("rejected", {"from": env["from"], "reason": "could not decrypt DM"})
                return
        self.on_event(t, data)

    # ------------------------------------------------------------------ queries
    def inbox(self) -> list[dict]:
        out = []
        for env in self.store.messages(("post", "sos", "dm"), now=self.clock()):
            if env["t"] == "dm":
                if env["body"]["to"] == self.id:
                    try:
                        env = dict(env, text=M.open_dm(env, self.me))
                    except Exception:
                        continue
                elif env["from"] == self.id:
                    env = dict(env, text="(sent, encrypted)")
                else:
                    continue
            out.append(env)
        return out

    def pins(self) -> list[dict]:
        return [dict(e["body"], from_=e["from"], ts=e["ts"]) for e in self.store.messages(("pin", "sos"),
                                                                                         now=self.clock())
                if e["body"].get("lat") is not None]
