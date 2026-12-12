"""Identities, signatures and sealed (end-to-end encrypted) direct messages.

* Each node has an Ed25519 signing key and an X25519 key-agreement key.
* A node's ID is derived from its signing key, so IDs cannot be spoofed:
  ``node_id = sha256(ed25519_pub)[:16 bytes]`` (hex).
* Direct messages use an ephemeral X25519 key (forward secrecy for the
  sender), HKDF-SHA256 and ChaCha20-Poly1305. Relaying nodes see only
  ciphertext; the outer envelope is still signed by the sender.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
PRIV_RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption())


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def node_id_for(sign_pub_raw: bytes) -> str:
    return hashlib.sha256(sign_pub_raw).hexdigest()[:32]


@dataclass
class Identity:
    name: str
    sign_key: Ed25519PrivateKey
    enc_key: X25519PrivateKey

    @classmethod
    def generate(cls, name: str) -> "Identity":
        return cls(name, Ed25519PrivateKey.generate(), X25519PrivateKey.generate())

    @property
    def sign_pub(self) -> str:
        return b64e(self.sign_key.public_key().public_bytes(**RAW))

    @property
    def enc_pub(self) -> str:
        return b64e(self.enc_key.public_key().public_bytes(**RAW))

    @property
    def node_id(self) -> str:
        return node_id_for(self.sign_key.public_key().public_bytes(**RAW))

    def sign(self, data: bytes) -> str:
        return b64e(self.sign_key.sign(data))

    def save(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "name": self.name,
            "sign_key": b64e(self.sign_key.private_bytes(**PRIV_RAW)),
            "enc_key": b64e(self.enc_key.private_bytes(**PRIV_RAW)),
        }, indent=2))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    @classmethod
    def load(cls, path: str | Path) -> "Identity":
        d = json.loads(Path(path).read_text())
        return cls(d["name"], Ed25519PrivateKey.from_private_bytes(b64d(d["sign_key"])),
                   X25519PrivateKey.from_private_bytes(b64d(d["enc_key"])))


def verify_sig(sign_pub_b64: str, sig_b64: str, data: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(b64d(sign_pub_b64)).verify(b64d(sig_b64), data)
        return True
    except Exception:  # InvalidSignature, bad lengths, bad base64
        return False


def _kdf(shared: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared)


def seal(plaintext: bytes, recipient_enc_pub_b64: str, aad: bytes) -> dict:
    """Encrypt for a recipient using an ephemeral X25519 key."""
    eph = X25519PrivateKey.generate()
    shared = eph.exchange(X25519PublicKey.from_public_bytes(b64d(recipient_enc_pub_b64)))
    eph_pub = eph.public_key().public_bytes(**RAW)
    key = _kdf(shared, b"darkmesh/1 dm" + eph_pub)
    nonce = os.urandom(12)
    ct = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return {"epk": b64e(eph_pub), "n": b64e(nonce), "ct": b64e(ct)}


def unseal(sealed: dict, identity: Identity, aad: bytes) -> bytes:
    eph_pub = b64d(sealed["epk"])
    shared = identity.enc_key.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    key = _kdf(shared, b"darkmesh/1 dm" + eph_pub)
    return ChaCha20Poly1305(key).decrypt(b64d(sealed["n"]), b64d(sealed["ct"]), aad)
