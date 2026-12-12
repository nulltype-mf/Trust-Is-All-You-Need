import json

import pytest

from spyhack.darkmesh import geo
from spyhack.darkmesh import message as M
from spyhack.darkmesh.crypto import Identity
from spyhack.darkmesh.node import Node
from spyhack.darkmesh.sim import Sim
from spyhack.darkmesh.store import Store
from spyhack.darkmesh.transport import MemoryNetwork

NOW = 1_800_000_000.0


def make_net(names, links):
    net = MemoryNetwork()
    clock = {"t": NOW}
    nodes = {n: Node(Identity.generate(n), Store(), net.transport(n), clock=lambda: clock["t"]) for n in names}
    for a, b in links:
        net.link(a, b)
    for node in nodes.values():
        node.start()
    net.run()
    return net, nodes, clock


def test_message_sign_and_validate():
    a = Identity.generate("a")
    env = M.make(a, "post", {"text": "hello"}, now=NOW)
    assert M.validate(env, NOW) is None
    env2 = dict(env, body={"text": "changed"})
    assert "signature" in M.validate(env2, NOW)
    env3 = dict(env, hops=env["hops"] + 3)  # hop counter is mutable without breaking the signature
    assert M.validate(env3, NOW) is None and M.msg_id(env3) == M.msg_id(env)


def test_spoofed_sender_rejected():
    a, mallory = Identity.generate("a"), Identity.generate("m")
    env = M.make(mallory, "post", {"text": "I am a"}, now=NOW)
    env["from"] = a.node_id
    assert "spoofed" in M.validate(env, NOW)


def test_expired_rejected():
    env = M.make(Identity.generate("a"), "post", {"text": "x"}, ttl=60, now=NOW)
    assert M.validate(env, NOW + 61) == "expired"


def test_dm_end_to_end():
    a, b, c = (Identity.generate(x) for x in "abc")
    env = M.make_dm(a, b.node_id, b.enc_pub, "secret", now=NOW)
    assert M.validate(env, NOW) is None
    assert M.open_dm(env, b) == "secret"
    with pytest.raises(Exception):
        M.open_dm(env, c)
    assert "secret" not in json.dumps(env)


def test_multi_hop_flood_line_topology():
    names = ["n0", "n1", "n2", "n3", "n4"]
    net, nodes, _ = make_net(names, [(names[i], names[i + 1]) for i in range(4)])
    mid = nodes["n0"].say("over the hills")
    net.run()
    assert all(n.store.has(mid) for n in nodes.values())
    assert nodes["n4"].store.get(mid)["hops"] == 3  # relays: n1, n2, n3


def test_store_and_forward_heals_partition():
    net, nodes, clock = make_net(["a", "b", "mule"], [("a", "mule")])
    mid = nodes["a"].say("for b")
    net.run()
    assert not nodes["b"].store.has(mid)
    net.unlink("a", "mule")
    net.link("mule", "b")
    clock["t"] += 60
    for n in nodes.values():
        n.tick()
    net.run()
    assert nodes["b"].store.has(mid)


def test_dm_across_partition_and_peer_discovery():
    net, nodes, clock = make_net(["a", "b", "mule"], [("b", "mule")])
    net.unlink("b", "mule")
    net.link("a", "mule")
    clock["t"] += 60
    for n in nodes.values():
        n.tick()
    net.run()
    assert nodes["a"].store.find_peer("b")  # learned b's key via the mule
    received = []
    nodes["b"].on_event = lambda k, d: received.append(d.get("text")) if k == "dm" else None
    nodes["a"].dm("b", "hi b")
    net.run()
    net.unlink("a", "mule")
    net.link("mule", "b")
    clock["t"] += 60
    for n in nodes.values():
        n.tick()
    net.run()
    assert received == ["hi b"]


def test_garbage_frames_ignored():
    net, nodes, _ = make_net(["a", "b"], [("a", "b")])
    for junk in [b"\x00\x01", b"[]", b'{"k":"msg","m":{"t":"post"}}', b'{"k":"inv","ids":["../../etc"]}',
                 b'{"k":"want","to":"x","ids":[1,2]}']:
        nodes["b"].on_frame(junk)
    assert nodes["b"].stats["rejected"] >= 1


def test_geo():
    d = geo.haversine(53.4808, -2.2426, 51.5074, -0.1278)  # Manchester -> London
    assert 255_000 < d < 265_000
    assert geo.compass(geo.bearing(53.48, -2.24, 51.51, -0.13)) in {"SSE", "SE"}
    assert geo.compass(0) == "N" and geo.compass(359) == "N" and geo.compass(90) == "E"


def test_blackout_simulation():
    result = Sim(colour=False, verbose=False).run()
    d = result["delivered"]
    assert d["pin: water @ University"] == result["nodes"]
    assert d["SOS (chloe)"] >= 6
    assert d["DM alice->chloe (E2E)"] >= 3
    assert sum(s.get("rejected", 0) for s in result["stats"].values()) >= 2
