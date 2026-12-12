"""DarkMesh Live: the real two-device path (UDP, disk, keys) and its adapter discovery."""

import socket
import time

from spyhack.darkmesh.live import LiveMesh
from spyhack.darkmesh.transport import UDPTransport, _iface


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _until(cond, timeout=10.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.1)
    return False


def test_directed_broadcast_uses_real_prefix():
    assert _iface("WiFi", "172.31.250.208", 19)["broadcast"] == "172.31.255.255"
    assert _iface("Ethernet", "169.254.12.34", 16)["broadcast"] == "169.254.255.255"
    assert _iface("Hotspot", "172.20.10.3", 28)["broadcast"] == "172.20.10.15"
    assert _iface("p2p", "10.0.0.1", 31)["broadcast"] == ""


def test_learned_peers_and_targets_deduplicated():
    t = UDPTransport(port=1234, peers=[("10.1.1.1", 1234)])
    t.interfaces = [{"name": "x", "ip": "10.1.1.5", "prefix": 24, "broadcast": "10.1.1.255"}]
    t.learned["10.1.1.1"] = time.time()
    t.learned["10.1.1.9"] = time.time() - 10_000  # stale: not a target any more
    assert t.targets() == [("255.255.255.255", 1234), ("10.1.1.255", 1234), ("10.1.1.1", 1234)]


def test_two_devices_talk(tmp_path):
    pa, pb = _free_port(), _free_port()
    a, b = LiveMesh(tmp_path / "a", pa), LiveMesh(tmp_path / "b", pb)
    a.start("Alpha")
    b.start("Bravo")
    try:
        a.transport.add_peer("127.0.0.1", pb)
        b.transport.add_peer("127.0.0.1", pa)
        assert _until(lambda: a.state()["peers"] and b.state()["peers"])
        assert b.state()["peers"][0]["name"] == "Alpha" and b.state()["peers"][0]["in_range"]
        a.send("post", "hello from Alpha")
        b.send("dm", "for Alpha only", "Alpha")
        assert _until(lambda: any(m["text"] == "for Alpha only" for m in a.state()["messages"]))
        assert _until(lambda: any(m["text"] == "hello from Alpha" for m in b.state()["messages"]))
        b.forge()  # claims to be Alpha, signed by Bravo
        assert _until(lambda: a.node.stats["rejected"] >= 1)
        time.sleep(0.5)
        assert a.node.stats["rejected"] == 1  # reported once even if it arrives by several routes
        assert not any("stadium" in m["text"] for m in a.state()["messages"])
        # the history survives a restart from disk; reset wipes it but keeps the identity
        a.stop()
        a.start()
        assert any(m["text"] == "for Alpha only" for m in a.state()["messages"])
        ident = a.state()["me"]["id"]
        a.reset()
        assert a.state()["messages"] == [] and a.state()["me"]["id"] == ident
    finally:
        a.stop()
        b.stop()
