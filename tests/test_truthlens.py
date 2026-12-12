import json
from pathlib import Path

from spyhack.truthlens.credibility import VERDICT_KW, analyze_text
from spyhack.truthlens.provenance import TrustStore, generate_keys, sign_file, verify_file

ARTICLES = Path(__file__).parent.parent / "samples" / "articles"


def test_viral_post_high_risk():
    r = analyze_text((ARTICLES / "viral_post.txt").read_text(encoding="utf-8"))
    checks = {f.check for f in r.findings}
    assert {"source-lookalike", "conspiracy", "share-pressure", "absolute"} <= checks
    assert r.verdict(**VERDICT_KW) == "HIGH RISK OF DISINFORMATION"


def test_sourced_news_is_clean():
    r = analyze_text((ARTICLES / "news_report.txt").read_text(encoding="utf-8"))
    assert r.score < 20, [f.title for f in r.findings]


def test_unsourced_statistics():
    r = analyze_text("Experts say 40% of people are affected.")
    assert {"unsourced-stats", "anonymous-authority"} <= {f.check for f in r.findings}


def _setup(tmp_path):
    f = tmp_path / "photo.jpg"
    f.write_bytes(b"\xff\xd8 pretend jpeg bytes")
    key, pub = generate_keys(tmp_path / "mcr_news", "Manchester News Desk")
    sign_file(f, key, "Manchester News Desk", {"captured": "camera", "ai_generated": "no"})
    return f, key, pub


def test_provenance_verified_when_trusted(tmp_path):
    f, _, pub = _setup(tmp_path)
    trust = TrustStore(tmp_path / "trust.json")
    trust.add(pub)
    v = verify_file(f, trust)
    assert v.status == "VERIFIED" and v.manifest["claims"]["ai_generated"] == "no"


def test_provenance_untrusted_without_trust(tmp_path):
    f, _, _ = _setup(tmp_path)
    assert verify_file(f, TrustStore(tmp_path / "empty.json")).status == "UNTRUSTED"


def test_provenance_detects_tampering(tmp_path):
    f, _, pub = _setup(tmp_path)
    trust = TrustStore(tmp_path / "trust.json")
    trust.add(pub)
    f.write_bytes(b"\xff\xd8 edited bytes")
    assert verify_file(f, trust).status == "TAMPERED"


def test_provenance_detects_forged_manifest(tmp_path):
    f, _, pub = _setup(tmp_path)
    m = tmp_path / "photo.jpg.provenance.json"
    doc = json.loads(m.read_text(encoding="utf-8"))
    doc["manifest"]["publisher"] = "BBC"  # rewrite claim without re-signing
    m.write_text(json.dumps(doc), encoding="utf-8")
    assert verify_file(f, TrustStore(tmp_path / "t.json")).status == "INVALID"


def test_impostor_key_not_trusted(tmp_path):
    """An attacker can sign with their own key and *claim* a trusted name; trust is by key, not name."""
    f, _, pub = _setup(tmp_path)
    trust = TrustStore(tmp_path / "trust.json")
    trust.add(pub)
    evil_key, _ = generate_keys(tmp_path / "evil", "Manchester News Desk")
    fake = tmp_path / "fake.jpg"
    fake.write_bytes(b"deepfake")
    sign_file(fake, evil_key, "Manchester News Desk")
    assert verify_file(fake, trust).status == "UNTRUSTED"


def test_fingerprint_collision_not_trusted(tmp_path):
    """Trust must bind to the full public key, not just the 80-bit display fingerprint."""
    f, _, pub = _setup(tmp_path)
    trust = TrustStore(tmp_path / "trust.json")
    rec = trust.add(pub)
    _, other_pub = generate_keys(tmp_path / "other", "Other")
    # simulate an attacker key whose fingerprint collides with the trusted one
    trust.entries[rec["fingerprint"]]["public_key"] = json.loads(other_pub.read_text())["public_key"]
    assert verify_file(f, trust).status == "UNTRUSTED"


def test_unsigned(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("hi")
    assert verify_file(f).status == "UNSIGNED"
