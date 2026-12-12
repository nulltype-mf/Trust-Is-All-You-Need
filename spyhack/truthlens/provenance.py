"""Content provenance: prove who published a file and that it hasn't been altered.

Detecting fakes after the fact is an arms race that defenders lose as
generative AI improves. Provenance flips the problem: genuine publishers
*sign* what they publish, and anyone can verify the signature offline.

This is a deliberately small, C2PA-inspired scheme:

* A publisher holds an Ed25519 key pair. The public key is published
  (website, social profile, printed QR code...) and added to readers' trust stores.
* ``sign`` writes ``<file>.provenance.json``: SHA-256 of the content, the
  publisher name, timestamp and optional claims (e.g. "captured on camera",
  "AI-generated: no"), all signed with the private key.
* ``verify`` recomputes the hash, checks the signature and looks the key up
  in the trust store. Results: VERIFIED, VALID BUT UNTRUSTED, TAMPERED, INVALID or UNSIGNED.

A manifest can also name a ``parent``: the SHA-256 of the content it was derived
from. That gives an edit-history chain (original photo -> cropped -> captioned)
where every step is signed by whoever made it; :func:`verify_chain` walks it.

Important limit, shown to users: a VERIFIED result proves *who* published the
bytes and that they are unchanged. It does not prove the publisher's claims
are true. Identity and integrity are checked; claims are only attributed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

MANIFEST_SUFFIX = ".provenance.json"
VERSION = "truthlens/1"


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def fingerprint(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    h = hashlib.sha256(raw).hexdigest()[:20]
    return ":".join(h[i:i + 4] for i in range(0, 20, 4))


def generate_keys(out_prefix: str | Path, name: str) -> tuple[Path, Path]:
    """Write ``<prefix>.key`` (private, keep secret) and ``<prefix>.pub.json`` (shareable)."""
    priv = Ed25519PrivateKey.generate()
    out_prefix = Path(out_prefix)
    key_path = out_prefix.with_suffix(".key")
    pub_path = out_prefix.with_suffix(".pub.json")
    key_path.write_bytes(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
    pub = priv.public_key()
    pub_path.write_text(json.dumps({
        "name": name,
        "public_key": _b64(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
        "fingerprint": fingerprint(pub),
    }, indent=2))
    return key_path, pub_path


def load_private(path: str | Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("not an Ed25519 key")
    return key


def pub_from_b64(b: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(base64.b64decode(b))


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def sign_bytes(data: bytes, priv: Ed25519PrivateKey, publisher: str, file_name: str, claims: dict | None = None,
               parent: str | None = None, signed_at: int | None = None) -> dict:
    """Return a signed manifest document for ``data``."""
    pub = priv.public_key()
    body = {
        "version": VERSION,
        "file_name": file_name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "publisher": publisher,
        "signed_at": int(time.time() if signed_at is None else signed_at),
        "claims": claims or {},
        "parent": parent,
        "public_key": _b64(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)),
    }
    return {"manifest": body, "signature": _b64(priv.sign(canonical(body)))}


def sign_file(path: str | Path, key_path: str | Path, publisher: str, claims: dict | None = None,
              parent: str | None = None) -> Path:
    path = Path(path)
    manifest = sign_bytes(path.read_bytes(), load_private(key_path), publisher, path.name, claims, parent)
    out = path.with_name(path.name + MANIFEST_SUFFIX)
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return out


class TrustStore:
    """JSON file mapping fingerprint -> publisher record. Readers decide whom they trust."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.entries: dict[str, dict] = (json.loads(self.path.read_text())
                                         if self.path and self.path.exists() else {})

    def add_key(self, name: str, public_key_b64: str) -> dict:
        fp = fingerprint(pub_from_b64(public_key_b64))
        self.entries[fp] = {"name": name, "public_key": public_key_b64}
        if self.path:
            self.path.write_text(json.dumps(self.entries, indent=2))
        return {"fingerprint": fp, **self.entries[fp]}

    def add(self, pub_json_path: str | Path) -> dict:
        rec = json.loads(Path(pub_json_path).read_text())
        return self.add_key(rec["name"], rec["public_key"])

    def lookup(self, fp: str) -> dict | None:
        return self.entries.get(fp)


@dataclass
class Verification:
    status: str  # VERIFIED | UNTRUSTED | TAMPERED | INVALID | UNSIGNED
    message: str
    manifest: dict | None = None
    fingerprint: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "VERIFIED"


def verify_file(path: str | Path, trust: TrustStore | None = None, manifest_path: str | Path | None = None) -> Verification:
    path = Path(path)
    mpath = Path(manifest_path) if manifest_path else path.with_name(path.name + MANIFEST_SUFFIX)
    if not mpath.exists():
        return Verification("UNSIGNED", "No provenance manifest. Origin unknown: treat with caution.")
    try:
        doc = json.loads(mpath.read_text(encoding="utf-8"))
    except ValueError as e:
        return Verification("INVALID", f"Manifest is malformed: {e}")
    return verify_bytes(path.read_bytes(), doc, trust)


def verify_bytes(data: bytes, doc: dict | None, trust: TrustStore | None = None) -> Verification:
    """Check, in order: manifest present, signature valid, content hash, key trusted."""
    if not doc:
        return Verification("UNSIGNED", "No provenance manifest. Origin unknown: treat with caution.")
    try:
        body, sig = doc["manifest"], base64.b64decode(doc["signature"])
        pub = pub_from_b64(body["public_key"])
    except (KeyError, ValueError, TypeError) as e:
        return Verification("INVALID", f"Manifest is malformed: {e}")
    fp = fingerprint(pub)
    try:
        pub.verify(sig, canonical(body))
    except InvalidSignature:
        return Verification("INVALID", "Signature does not match the manifest. The manifest itself was forged "
                            "or edited.", body, fp)
    actual = hashlib.sha256(data).hexdigest()
    if actual != body["sha256"]:
        return Verification("TAMPERED", f"File content changed after '{body['publisher']}' signed it "
                            f"(expected sha256 {body['sha256'][:16]}..., got {actual[:16]}...).", body, fp)
    when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(body["signed_at"]))
    trusted = trust.lookup(fp) if trust else None
    # The fingerprint is only an 80-bit index for humans; trust requires the full 256-bit key to match.
    if trusted and hmac.compare_digest(trusted["public_key"], body["public_key"]):
        return Verification("VERIFIED", f"Signed by '{trusted['name']}' (trusted, {fp}) on {when}. "
                            "Content unchanged.", body, fp)
    return Verification("UNTRUSTED", f"Intact and validly signed, but key {fp} (claims to be "
                        f"'{body['publisher']}') is not in your trust store. Anyone can make a key: "
                        "check the fingerprint against the publisher's official channels.", body, fp)


RANK = {"VERIFIED": 0, "UNTRUSTED": 1, "UNSIGNED": 2, "TAMPERED": 3, "INVALID": 4, "BROKEN": 5}


@dataclass
class ChainStep:
    name: str
    verification: Verification
    parent_found: bool | None  # None = no parent claimed (an original)


def verify_chain(items: list[tuple[str, bytes, dict | None]], trust: TrustStore | None = None) -> tuple[str, list[ChainStep]]:
    """Verify an edit history, newest item first: ``[(name, data, manifest), ...]``.

    Starting from the first item, follow each manifest's ``parent`` hash to the
    item whose content has that hash (or whose manifest declares it, in which
    case that item will verify as TAMPERED). The chain status is the worst
    step; a parent that is claimed but cannot be found is ``BROKEN``.
    """
    by_hash = {}
    for name, data, doc in items:  # declared hashes first, so a modified parent is still found (and fails)
        declared = (doc or {}).get("manifest", {}).get("sha256") if isinstance(doc, dict) else None
        if isinstance(declared, str):
            by_hash.setdefault(declared, (name, data, doc))
    for name, data, doc in items:
        by_hash[hashlib.sha256(data).hexdigest()] = (name, data, doc)
    steps: list[ChainStep] = []
    name, data, doc = items[0]
    seen = set()
    while True:
        v = verify_bytes(data, doc, trust)
        parent = (v.manifest or {}).get("parent") if v.status != "INVALID" else None
        found = None if not parent else parent in by_hash
        steps.append(ChainStep(name, v, found))
        if not parent or not found or parent in seen:
            break
        seen.add(parent)
        name, data, doc = by_hash[parent]
    worst = max((RANK[s.verification.status] for s in steps), default=RANK["UNSIGNED"])
    if any(s.parent_found is False for s in steps):
        worst = max(worst, RANK["BROKEN"])
    return next(k for k, r in RANK.items() if r == worst), steps
