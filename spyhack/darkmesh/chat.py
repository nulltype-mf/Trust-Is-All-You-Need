"""Interactive DarkMesh terminal client over real UDP."""

from __future__ import annotations

import threading
import time
from datetime import datetime
from pathlib import Path

from . import geo
from .crypto import Identity
from .node import Node
from .store import Store
from .transport import UDPTransport

HELP = """commands:
  <text>                       broadcast a message to everyone in the mesh
  /dm <name> <text>            end-to-end encrypted direct message
  /here <lat> <lon>            set your position (from a paper map, landmark or GPS)
  /pin <kind> <note...>        pin your current position  (kinds: {kinds})
  /pinat <lat> <lon> <kind> <note...>
  /near [kind]                 pins sorted by distance, with compass directions
  /sos <text>                  emergency broadcast (includes your position if set)
  /peers                       nodes heard so far
  /inbox                       message history
  /stats                       network counters
  /quit"""


def _ts(t: float) -> str:
    return datetime.fromtimestamp(t).strftime("%H:%M")


def run_chat(home: Path, port: int, peers: list[tuple[str, int]], tick: float = 5.0) -> None:
    ident = Identity.load(home / "identity.json")
    store = Store(str(home / "mesh.db"))
    lock = threading.Lock()

    def out(line: str) -> None:
        with lock:
            print(f"\r{line}\n> ", end="", flush=True)

    def on_event(kind: str, d: dict) -> None:
        if kind == "post":
            via = "direct" if d["hops"] == 0 else f"via {d['hops']} relays"
            out(f"[{_ts(d['ts'])}] {d['name']}: {d['body']['text']}  ({via})")
        elif kind == "dm":
            out(f"[{_ts(d['ts'])}] \U0001f512 {d['name']} -> you: {d['text']}")
        elif kind == "sos":
            where = ""
            if d["body"].get("lat") is not None and node.position:
                where = " | " + geo.describe(*node.position, d["body"]["lat"], d["body"]["lon"])
            out(f"\a[{_ts(d['ts'])}] !!! SOS from {d['name']}: {d['body']['text']}{where}")
        elif kind == "pin":
            b = d["body"]
            where = f" | {geo.describe(*node.position, b['lat'], b['lon'])}" if node.position else ""
            out(f"[{_ts(d['ts'])}] pin by {d['name']}: {geo.PIN_KINDS.get(b['kind'], b['kind'])} - "
                f"{b.get('note', '')}{where}")
        elif kind == "peer" and d["hops"] == 0:
            out(f"* {d['name']} ({d['id'][:8]}) is in range")
        elif kind == "rejected":
            out(f"x rejected message from {str(d.get('from'))[:8]}: {d['reason']}")

    node = Node(ident, store, UDPTransport(port=port, peers=peers), on_event=on_event)
    node.start()
    stop = threading.Event()

    def ticker():
        while not stop.wait(tick):
            node.tick()

    threading.Thread(target=ticker, daemon=True).start()
    print(f"DarkMesh node '{ident.name}' id {ident.node_id[:8]} on UDP {port}. /help for commands.")
    try:
        while True:
            try:
                line = input("> ").strip()
            except EOFError:
                break
            if not line:
                continue
            try:
                if not _command(node, line, out):
                    break
            except (ValueError, IndexError):
                out("bad arguments, see /help")
            except LookupError as e:
                out(str(e))
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        node.transport.stop()


def _command(node: Node, line: str, out) -> bool:
    if not line.startswith("/"):
        node.say(line)
        return True
    cmd, *args = line.split()
    if cmd in ("/quit", "/exit"):
        return False
    if cmd == "/help":
        out(HELP.format(kinds=", ".join(geo.PIN_KINDS)))
    elif cmd == "/dm":
        node.dm(args[0], " ".join(args[1:]))
        out(f"(encrypted DM sent to {args[0]})")
    elif cmd == "/here":
        node.position = (float(args[0]), float(args[1]))
        out(f"position set to {node.position}")
    elif cmd == "/pin":
        if not node.position:
            raise LookupError("set /here <lat> <lon> first")
        node.pin(*node.position, args[0], " ".join(args[1:]))
        out("pinned")
    elif cmd == "/pinat":
        node.pin(float(args[0]), float(args[1]), args[2], " ".join(args[3:]))
        out("pinned")
    elif cmd == "/near":
        if not node.position:
            raise LookupError("set /here <lat> <lon> first")
        pins = [p for p in node.pins() if not args or p.get("kind") == args[0]]
        pins.sort(key=lambda p: geo.haversine(*node.position, p["lat"], p["lon"]))
        lines = [f"{geo.PIN_KINDS.get(p.get('kind'), 'SOS: ' + p.get('text', '')):30} "
                 f"{geo.describe(*node.position, p['lat'], p['lon'])}  {p.get('note', '')}" for p in pins[:15]]
        out("\n".join(lines) or "no pins yet")
    elif cmd == "/sos":
        node.sos(" ".join(args))
        out("SOS broadcast")
    elif cmd == "/peers":
        out("\n".join(f"{p['name']:16} {p['node_id'][:8]}  last heard {_ts(p['last_seen'])}"
                      for p in node.store.peers() if p["node_id"] != node.id) or "no peers yet")
    elif cmd == "/inbox":
        names = {p["node_id"]: p["name"] for p in node.store.peers()}
        out("\n".join(f"[{_ts(e['ts'])}] {e['t'].upper():4} {names.get(e['from'], e['from'][:8])}: "
                      f"{e.get('text') or e['body'].get('text', '')}" for e in node.inbox()[-30:]) or "empty")
    elif cmd == "/stats":
        out(str(dict(node.stats)) + f"  stored={len(node.store.inventory(time.time(), 10_000))}")
    else:
        out("unknown command, /help")
    return True
