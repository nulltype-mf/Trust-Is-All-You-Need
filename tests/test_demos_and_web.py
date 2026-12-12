"""Tests for the benchmark maths, provenance chains, the DarkMesh map demo and the web API."""

import hashlib
import http.client
import json
import threading
from http.server import ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from spyhack.darkmesh.demo import RANGE_M, SCENES, MeshDemo
from spyhack.phishguard import analyze_email
from spyhack.phishguard.benchmark import Sample, confusion, evaluate, roc, split_of
from spyhack.truthlens.demo import TruthDemo
from spyhack.truthlens.provenance import TrustStore, sign_bytes, verify_bytes, verify_chain


# --------------------------------------------------------------------- benchmark
def test_confusion_metrics():
    m = confusion([90, 70, 30, 10, 80], [1, 1, 1, 0, 0], threshold=50)
    assert (m.tp, m.fp, m.tn, m.fn) == (2, 1, 1, 1)
    assert m.precision == pytest.approx(2 / 3) and m.recall == pytest.approx(2 / 3) and m.fpr == 0.5


def test_roc_auc_perfect_and_random():
    assert roc([90, 80, 10, 5], [1, 1, 0, 0])[1] == pytest.approx(1.0)
    assert roc([50, 50, 50, 50], [1, 0, 1, 0])[1] == pytest.approx(0.5)


def test_content_only_excludes_auth_checks():
    s = [Sample(1, "x", ["spf", "lang-urgency"], [18, 18]), Sample(0, "y", ["no-auth"], [8])]
    assert s[0].score({"spf"}) == 18
    assert evaluate(s, {"spf", "no-auth"})["metrics"][25]["tp"] == 0


def test_split_is_temporal_for_phishing():
    assert split_of("phish", "phishing-2025", b"\x00") == "test"
    assert split_of("phish", "phishing-2023", b"\x01") == "dev"
    assert {split_of("ham", "h", bytes([i])) for i in range(2)} == {"dev", "test"}


# ------------------------------------------------------------- phishguard rules
def _mail(headers: str, body: str = "Hello") -> bytes:
    return (headers.strip() + "\nContent-Type: text/plain\n\n" + body).encode()


def test_display_name_uses_recipient_domain():
    r = analyze_email(_mail('From: "acme.co.uk IT Desk" <x@random.example>\nTo: s@acme.co.uk\nSubject: hi'))
    assert "display-name-recipient" in [f.check for f in r.findings]


def test_mailing_list_reply_to_not_flagged():
    h = ("From: jo@a.example\nTo: list@lists.b.example\nReply-To: list@lists.b.example\n"
         "List-Id: <list.b.example>\nSubject: ride")
    assert "reply-to" not in [f.check for f in analyze_email(_mail(h)).findings]


def test_meta_has_spans_and_links_but_no_html():
    raw = (b'From: a@b.example\nSubject: x\nContent-Type: text/html\n\n<style>.a{color:red}</style>'
           b'<p>Act now: verify your account</p><a href="https://evil.example/login">Bank</a>')
    r = analyze_email(raw)
    assert "<p>" not in r.meta["body"] and "color:red" not in r.meta["body"]
    assert r.meta["spans"] and r.meta["links"][0]["host"] == "evil.example"


# ------------------------------------------------------------------- truthlens
def _keys():
    return Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()


def test_chain_verified_then_parent_tampered():
    k1, k2 = _keys()
    orig, edit = b"original", b"edited"
    m1 = sign_bytes(orig, k1, "Photo", "a", signed_at=1)
    m2 = sign_bytes(edit, k2, "News", "b", parent=hashlib.sha256(orig).hexdigest(), signed_at=2)
    trust = TrustStore()
    trust.add_key("Photo", m1["manifest"]["public_key"])
    trust.add_key("News", m2["manifest"]["public_key"])
    status, steps = verify_chain([("b", edit, m2), ("a", orig, m1)], trust)
    assert status == "VERIFIED" and [s.verification.status for s in steps] == ["VERIFIED", "VERIFIED"]
    status, steps = verify_chain([("b", edit, m2), ("a", orig + b"!", m1)], trust)
    assert status == "TAMPERED" and steps[1].verification.status == "TAMPERED"


def test_chain_missing_parent_is_broken():
    k1, _ = _keys()
    m = sign_bytes(b"x", k1, "P", "x", parent="00" * 32)
    trust = TrustStore()
    trust.add_key("P", m["manifest"]["public_key"])
    assert verify_chain([("x", b"x", m)], trust)[0] == "BROKEN"


def test_verify_bytes_unsigned_and_edited_claims():
    k1, _ = _keys()
    m = sign_bytes(b"x", k1, "P", "x", {"location": "A"})
    assert verify_bytes(b"x", None).status == "UNSIGNED"
    m["manifest"]["claims"]["location"] = "B"
    assert verify_bytes(b"x", m).status == "INVALID"


def test_truth_demo_scenarios():
    d = TruthDemo()
    expected = {"genuine": "VERIFIED", "altered": "TAMPERED", "impostor": "UNTRUSTED", "claims": "INVALID",
                "broken": "BROKEN", "unsigned": "UNSIGNED"}
    for key, status in expected.items():
        assert d.scenario(key)["status"] == status, key
    imp = d.scenario("impostor")["steps"][0]
    real = {t["name"]: t["fingerprint"] for t in d.scenario("genuine")["trusted"]}
    assert imp["publisher"] in real and imp["fingerprint"] != real[imp["publisher"]]


# -------------------------------------------------------------------- darkmesh
def test_mesh_demo_full_scenario():
    d = MeshDemo()
    assert not any("dev" in link and "chloe" in link for link in d.state()["links"])  # groups out of range
    while not d.next_scene()["done"]:
        pass
    msgs = {m["label"]: set(m["known_by"]) for m in d.state()["messages"]}
    assert msgs["SOS (Chloe)"] >= {"alice", "dev", "cal"}
    assert "chloe" in msgs["private: Alice → Chloe"]
    assert sum(n["stats"].get("rejected", 0) for n in d.state()["nodes"]) >= 2
    # relays carry the DM but cannot read it; only Chloe can
    for name, readable in (("dev", False), ("cal", False), ("chloe", True)):
        dm = next(i for i in d.inspect(name)["items"] if i["type"] == "dm")
        assert dm["readable"] is readable, name
    assert len(SCENES) == d.scene


def test_mesh_links_follow_distance():
    d = MeshDemo()
    lat, lon = d.nodes["chloe"].position
    d.move("dev", lat, lon)
    assert ["chloe", "dev"] in d.state()["links"]
    assert all(d.distance(a, b) <= RANGE_M for a, b in d.state()["links"])


def test_mesh_free_play_dm():
    d = MeshDemo()
    lat, lon = d.nodes["cal"].position
    r = d.send("chloe", "dm", "hello cal", "cal")
    assert any(f.get("t") == "dm" for tick in r["timeline"] for f in tick["frames"])
    assert d.inspect("cal")["items"][-1]["text"] == "hello cal"
    with pytest.raises(KeyError):
        d.send("chloe", "dm", "x", "nobody")
    assert (lat, lon) == d.nodes["cal"].position


# ------------------------------------------------------------------------- web
@pytest.fixture(scope="module")
def server():
    from spyhack.web import Handler
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()


def _req(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    h = {"Content-Type": "application/json", **(headers or {})}
    c.request(method, path, json.dumps(body) if body is not None else None, h)
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read()


def test_web_pages_and_csp(server):
    status, headers, body = _req(server, "GET", "/")
    assert status == 200 and b"DarkMesh" in body
    assert b'id="home" class="tab on' in body and b'data-goto="phish"' in body  # welcome page is the landing tab
    assert "script-src 'self'" in headers["Content-Security-Policy"] and "unsafe-inline" not in headers[
        "Content-Security-Policy"]
    for name in ("app.js", "phish.js", "truth.js", "mesh.js", "live.js", "app.css", "logo.svg"):
        assert _req(server, "GET", "/static/" + name)[0] == 200
    assert _req(server, "GET", "/static/../__init__.py")[0] == 404


def test_web_apis(server):
    s, _, b = _req(server, "POST", "/api/phish", {"raw": _mail("From: a@b.example\nSubject: x").decode()})
    assert s == 200 and "score" in json.loads(b)
    assert json.loads(_req(server, "GET", "/api/truth/demo?s=altered")[2])["status"] == "TAMPERED"
    st = json.loads(_req(server, "POST", "/api/mesh/reset", {})[2])
    assert len(st["nodes"]) == 9
    nxt = json.loads(_req(server, "POST", "/api/mesh/next", {})[2])
    assert nxt["scene"] == 1 and nxt["timeline"]
    live = json.loads(_req(server, "GET", "/api/live/state")[2])
    assert live["running"] is False and "New-NetFirewallRule" in live["firewall"]
    assert _req(server, "POST", "/api/live/send", {"text": "hi"})[0] == 400  # must join first
    assert json.loads(_req(server, "POST", "/api/live/leave", {})[2])["running"] is False


def test_web_rejects_foreign_host_and_non_json(server):
    assert _req(server, "GET", "/", headers={"Host": "evil.example"})[0] == 403
    assert _req(server, "POST", "/api/mesh/next", {}, {"Content-Type": "text/plain"})[0] == 415
    assert _req(server, "GET", "/api/sample?kind=emails&name=../../pyproject.toml")[0] == 404
