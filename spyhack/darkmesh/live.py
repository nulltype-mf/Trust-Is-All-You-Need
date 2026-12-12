"""DarkMesh Live: a real node on this device, driven from the web dashboard.

This is what the on-stage demo uses: two laptops, each running
``spyhack web`` and pressing *Join the mesh*. There's no server and no
internet. The two devices share only a local radio link: a phone hotspot with
mobile data off, or one Ethernet cable. Every message is signed and
signature-checked, direct messages are end-to-end encrypted, and everything is
stored on disk so a device that drops out catches up when it comes back.

The class is a thin wrapper around :class:`~spyhack.darkmesh.node.Node` over
:class:`~spyhack.darkmesh.transport.UDPTransport`. It adds an event log, the
IP address each peer was last heard from, and a JSON snapshot for the UI.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from collections import deque
from pathlib import Path

from . import geo
from .crypto import Identity
from .node import Node
from .store import Store
from .transport import DEFAULT_PORT, UDPTransport

TICK = 2.0          # seconds between inventory beacons (also our "I'm still here" signal)
IN_RANGE_S = 12.0   # a peer heard within this many seconds is shown as in range

FIREWALL_CMD = ('New-NetFirewallRule -DisplayName "DarkMesh UDP {port}" -Direction Inbound -Protocol UDP '
                '-LocalPort {port} -Action Allow -Profile Any')


class LiveMesh:
    def __init__(self, home: Path | None = None, port: int = DEFAULT_PORT):
        self.home = Path(home or Path.home() / ".darkmesh")
        self.port = port
        self.node: Node | None = None
        self.transport: UDPTransport | None = None
        self.events: deque[dict] = deque(maxlen=200)
        self.peer_ip: dict[str, tuple[str, float]] = {}   # node_id -> (ip, last heard)
        self.started_at = 0.0
        self.error = ""
        self._stop = threading.Event()
        self._lock = threading.Lock()

    # ------------------------------------------------------------- lifecycle
    @property
    def running(self) -> bool:
        return self.node is not None

    def identity(self, name: str | None = None) -> Identity:
        path = self.home / "identity.json"
        if path.exists():
            ident = Identity.load(path)
            if not name or name == ident.name:
                return ident
        ident = Identity.generate((name or socket.gethostname() or "device")[:40])
        ident.save(path)
        return ident

    def start(self, name: str | None = None, peers: list[str] | None = None) -> dict:
        with self._lock:
            if self.node:
                return self.state()
            self.home.mkdir(parents=True, exist_ok=True)
            ident = self.identity((name or "").strip() or None)
            store = Store(str(self.home / "live.db"))
            t = UDPTransport(port=self.port, peers=[(p, self.port) for p in (peers or []) if p])
            t.on_datagram = self._heard
            node = Node(ident, store, t, on_event=self._event)
            try:
                node.start()
            except OSError as e:
                store.close()
                self.error = (f"could not open UDP port {self.port}: {e}. Is another DarkMesh node already "
                              "running on this device?")
                raise ValueError(self.error) from e
            self.node, self.transport, self.error = node, t, ""
            self.started_at = time.time()
            self._stop.clear()
            threading.Thread(target=self._ticker, daemon=True, name="darkmesh-live-tick").start()
            self._log("info", f"joined the mesh as {ident.name} ({ident.node_id[:8]}) on UDP {self.port}")
            return self.state()

    def stop(self) -> None:
        with self._lock:
            self._stop.set()
            if self.node:
                self.node.transport.stop()
                self.node.store.close()
            self.node = self.transport = None

    def reset(self) -> dict:
        """Forget all messages and peers on this device (identity is kept)."""
        was = self.node.me.name if self.node else None
        self.stop()
        for suffix in ("", "-journal", "-wal", "-shm"):
            f = self.home / f"live.db{suffix}"
            if f.exists():
                f.unlink()
        self.events.clear()
        self.peer_ip.clear()
        if was:
            self.start(was)
        return self.state()

    def _ticker(self) -> None:
        while not self._stop.wait(TICK):
            n = self.node
            if n:
                try:
                    n.tick()
                except Exception as e:  # keep beaconing whatever happens
                    self._log("error", f"tick failed: {e}")

    # -------------------------------------------------------------- callbacks
    def _heard(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            src = json.loads(data).get("src")
        except (ValueError, AttributeError, UnicodeDecodeError):
            return
        if isinstance(src, str) and self.node and src != self.node.id:
            first = src not in self.peer_ip
            self.peer_ip[src] = (addr[0], time.time())
            if first:
                self._log("link", f"radio link up: a DarkMesh device at {addr[0]}")

    def _event(self, kind: str, d: dict) -> None:
        if kind == "peer":
            self._log("peer", f"{d['name']} ({d['id'][:8]}) identified itself with a signed hello")
        elif kind == "post":
            self._log("post", f"{d['name']}: {d['body'].get('text', '')}")
        elif kind == "dm":
            self._log("dm", f"🔒 {d['name']} → you: {d['text']}")
        elif kind == "sos":
            self._log("sos", f"SOS from {d['name']}: {d['body'].get('text', '')}")
        elif kind == "pin":
            b = d["body"]
            self._log("pin", f"{d['name']} pinned {geo.PIN_KINDS.get(b.get('kind'), b.get('kind'))}: {b.get('note', '')}")
        elif kind == "rejected":
            who = str(d.get("from"))
            node = self.node
            if node and who == node.id:
                who = f"you ({node.me.name})"
            else:
                p = node.store.find_peer(who) if node and len(who) == 32 else None
                who = p["name"] if p else who[:8]
            self._log("rejected", f"✗ REJECTED a message claiming to be from {who}: {d['reason']}")

    def _log(self, kind: str, text: str) -> None:
        self.events.append({"ts": time.time(), "kind": kind, "text": text})

    # ---------------------------------------------------------------- actions
    def _need(self) -> Node:
        if not self.node:
            raise LookupError("join the mesh first")
        return self.node

    def send(self, kind: str, text: str, to: str | None = None) -> dict:
        node = self._need()
        text = text.strip()[:280]
        if not text:
            raise ValueError("type a message first")
        if kind == "post":
            node.say(text)
        elif kind == "sos":
            node.sos(text)
        elif kind == "dm":
            node.dm(str(to or ""), text)
        elif kind == "pin":
            node.pin(53.4808, -2.2426, "meet", text)  # Manchester city centre: the demo meeting point
        else:
            raise ValueError("unknown message kind")
        self._log("sent", f"you ({kind}): {text}" + (f" → {to}" if kind == "dm" else ""))
        return self.state()

    def forge(self) -> dict:
        """Demo an attack: send a message that claims to come from a peer but is signed by us.

        Every receiving device must reject it, which shows on the other laptop's screen.
        """
        from . import message as M

        node = self._need()
        victims = [p for p in node.store.peers() if p["node_id"] != node.id]
        if not victims:
            raise LookupError("no other device yet: wait until the other laptop shows up")
        env = M.make(node.me, "post", {"text": "Evacuate to the stadium now! (forged)"}, now=time.time())
        env["from"] = victims[0]["node_id"]      # impersonate the peer, but the signature is still ours
        node._send({"k": "msg", "m": env})
        self._log("sent", f"you sent a FORGED message pretending to be {victims[0]['name']}; "
                          "the other device should reject it")
        return self.state()

    def add_peer(self, ip: str) -> dict:
        import ipaddress

        ip = str(ipaddress.IPv4Address(ip.strip()))
        if self.transport:
            self.transport.add_peer(ip)
            self._log("info", f"also sending directly to {ip}")
        return self.state()

    # ------------------------------------------------------------------ state
    def state(self) -> dict:
        node, t = self.node, self.transport
        st: dict = {"running": bool(node), "port": self.port, "error": self.error,
                    "firewall": FIREWALL_CMD.format(port=self.port), "events": list(self.events)[-80:]}
        if not node or not t:
            st["suggested_name"] = (Identity.load(self.home / "identity.json").name
                                    if (self.home / "identity.json").exists() else socket.gethostname())
            return st
        now = time.time()
        peers = []
        for p in node.store.peers():
            if p["node_id"] == node.id:
                continue
            ip, heard = self.peer_ip.get(p["node_id"], ("", 0.0))
            peers.append({"name": p["name"], "id": p["node_id"][:8], "ip": ip,
                          "heard_s": round(now - heard, 1) if heard else None,
                          "in_range": bool(heard) and now - heard < IN_RANGE_S})
        names = {p["node_id"]: p["name"] for p in node.store.peers()}
        msgs = []
        for e in node.inbox()[-60:]:
            msgs.append({"t": e["t"], "mine": e["from"] == node.id, "name": names.get(e["from"], e["from"][:8]),
                         "ts": e["ts"], "hops": e.get("hops", 0),
                         "text": e.get("text") or e["body"].get("text", "")})
        st.update({
            "me": {"name": node.me.name, "id": node.id, "short": node.id[:8]},
            "interfaces": [i for i in t.interfaces if not i["name"].startswith("vEthernet")],
            "targets": [a for a, _ in t.targets()],
            "peers": peers, "messages": msgs,
            "stats": {**dict(node.stats), "frames_in": t.frames_in, "frames_out": t.frames_out,
                      "stored": len(node.store.inventory(now, 10_000))},
            "uptime": round(now - self.started_at),
        })
        return st
