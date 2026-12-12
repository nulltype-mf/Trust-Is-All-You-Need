"""Tests for features added against the judging criteria: odd inputs, file evidence, metadata, trust boundary."""

import base64
import glob
import json
import os
import random
from pathlib import Path

import pytest

from spyhack.darkmesh import message as M
from spyhack.darkmesh.crypto import Identity
from spyhack.phishguard import analyze_email
from spyhack.truthlens.benchmark import provenance_experiment
from spyhack.truthlens.credibility import analyze_text
from spyhack.truthlens.media import analyze_upload, html_to_text, inspect_bytes

MEDIA = Path(__file__).resolve().parents[1] / "samples" / "media"


# ------------------------------------------------------------- odd inputs (fuzz)
@pytest.mark.parametrize("seed", range(3))
def test_mutated_emails_never_crash(seed):
    rng = random.Random(seed)
    corpus = [Path(p).read_bytes() for p in sorted(glob.glob(str(MEDIA.parent / "emails" / "*.eml")))]
    for _ in range(150):
        b = bytearray(rng.choice(corpus))
        for _ in range(rng.randrange(1, 40)):
            op = rng.randrange(4)
            pos = rng.randrange(len(b)) if b else 0
            if op == 0 and b:
                b[pos] = rng.randrange(256)
            elif op == 1:
                b[pos:pos] = rng.choice([b"\n", b"=?utf-8?b?", b"<a href=", b"\xff\xfe", b"Content-Type: multipart/mixed; boundary=x\n", b"--x\n"])
            elif op == 2 and b:
                del b[pos:pos + rng.randrange(1, 50)]
            else:
                b += os.urandom(rng.randrange(1, 100))
        r = analyze_email(bytes(b))
        assert 0 <= r.score <= 100


def test_odd_text_inputs():
    for text in ["", " ", "\x00\x01", "🙂" * 5000, "A" * 300_000, "<script>alert(1)</script>", "\n\n\n"]:
        assert 0 <= analyze_text(text).score <= 100


# ------------------------------------------------------------- trust boundary
def test_foreign_authentication_results_ignored():
    raw = (b"Authentication-Results: attacker.example; spf=pass; dkim=pass; dmarc=pass\n"
           b"From: a@bank.example\nTo: b@acme.example\nSubject: hi\n\nhello")
    r = analyze_email(raw, trusted_authserv="mx.acme.example")
    assert r.meta["authentication"] == {} and "foreign-auth-results" in [f.check for f in r.findings]
    assert analyze_email(raw).meta["authentication"]["dmarc"] == "pass"  # default: read as before


# ------------------------------------------------------------- TruthLens files
def test_media_samples():
    ai = inspect_bytes((MEDIA / "ai_generated_flood.png").read_bytes(), "a.png")
    assert {"declared-ai", "generator-settings"} <= {f.check for f in ai.findings}
    photo = inspect_bytes((MEDIA / "edited_street_photo.jpg").read_bytes(), "p.jpg")
    assert photo.meta["exif"]["make"] == "Fictional Optics" and photo.meta["exif"]["gps"]
    assert {"camera", "edited-with", "gps"} <= {f.check for f in photo.findings}
    shot = inspect_bytes((MEDIA / "screenshot_no_metadata.png").read_bytes(), "s.png")
    assert {f.check for f in shot.findings} == {"no-camera", "unsigned"}


@pytest.mark.parametrize("head", [b"\xff\xd8\xff\xe1\xff\xff", b"\x89PNG\r\n\x1a\n\x00\x00\xff\xffeXIf", b"RIFF\0\0\0\0WEBPEXIF", b""])
def test_media_garbage_never_crashes(head):
    for _ in range(50):
        r = inspect_bytes(head + os.urandom(random.randrange(0, 3000)), "x")
        assert r.meta["sha256"]


def test_upload_routes_text_and_html():
    html = b"<html><head><title>You Won't Believe What Happened Next</title><style>p{}</style></head><body><p>Hi</p></body></html>"
    assert html_to_text(html.decode()).startswith("You Won't Believe")
    d = analyze_upload(html, "page.html")
    assert d["mode"] == "text" and "clickbait-headline" in [f["check"] for f in d["findings"]]
    assert analyze_upload(b"plain words", "x.txt")["mode"] == "text"
    assert analyze_upload((MEDIA / "ai_generated_flood.png").read_bytes(), "a.png")["mode"] == "media"


def test_clickbait_cues_only_on_headline():
    assert "clickbait-headline" in {f.check for f in analyze_text("17 Things You Need To Know About Cats").findings}
    assert "clickbait-headline" not in {f.check for f in analyze_text("Council approves new tram line budget").findings}


def test_provenance_experiment_small():
    r = provenance_experiment(trials=120)
    assert r["content_mutations"] == {"TAMPERED": 120}
    assert r["manifest_field_edits"] == {"INVALID": 8} and r["impostor"] == "UNTRUSTED"


# ------------------------------------------------------------- DarkMesh metadata
def test_dm_padding_hides_length():
    a, b = Identity.generate("a"), Identity.generate("b")
    short = M.make_dm(a, b.node_id, b.enc_pub, "hi")
    longer = M.make_dm(a, b.node_id, b.enc_pub, "x" * 200)
    assert len(short["body"]["sealed"]["ct"]) == len(longer["body"]["sealed"]["ct"])
    assert M.open_dm(short, b) == "hi" and M.open_dm(longer, b) == "x" * 200
    assert M.unpad(M.pad(b"")) == b""
    # a long message of multi-byte characters is cut on a character boundary and still opens
    emoji = M.make_dm(a, b.node_id, b.enc_pub, "\U0001f6a8" * 1500)
    opened = M.open_dm(emoji, b)
    assert opened and set(opened) == {"\U0001f6a8"} and len(opened.encode()) <= 4000
    assert M.validate(emoji) is None


def test_web_file_upload(server_port):
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", server_port, timeout=30)
    body = json.dumps({"name": "a.png", "b64": base64.b64encode((MEDIA / "ai_generated_flood.png").read_bytes()).decode()})
    c.request("POST", "/api/truth/file", body, {"Content-Type": "application/json"})
    d = json.loads(c.getresponse().read())
    assert d["mode"] == "media" and d["verdict"] == "DECLARED AS AI-GENERATED"
    c.request("POST", "/api/truth/file", json.dumps({"b64": "!!notbase64"}), {"Content-Type": "application/json"})
    assert c.getresponse().status == 400


@pytest.fixture(scope="module")
def server_port():
    import threading
    from http.server import ThreadingHTTPServer

    from spyhack.web import Handler
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()


def test_offline_drill_real_udp_rejoin():
    """Real sockets on loopback, a node that dies and rejoins from its SQLite file."""
    from spyhack.darkmesh import drill

    lines: list[str] = []
    checks = drill.run(say=lines.append, timeout=15.0)
    assert checks and all(checks.values()), "\n".join(lines)
    assert set(checks) >= {"discovery", "dev_cannot_read", "persisted", "rejoin_sync", "dm_read", "directions"}
