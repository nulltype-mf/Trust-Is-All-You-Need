"""Signed message envelopes.

Envelope (JSON)::

    {
      "v": 1, "t": "post|dm|pin|sos|hello",
      "from": <node id>, "pk": <ed25519 pub b64>,
      "ts": <unix seconds>, "exp": <unix seconds>,
      "body": {...},
      "sig": <ed25519 signature over all fields above>,
      "hops": <relay counter, NOT signed>
    }

The message ID is a hash of the signed content, so a relay cannot alter a
message without changing its ID and breaking the signature. Only the
``hops`` counter is mutable in transit.
"""

from __future__ import annotations

import hashlib
import json
import time

from .crypto import Identity, node_id_for, b64d, seal, unseal, verify_sig

TYPES = {"hello", "post", "dm", "pin", "sos"}
MAX_HOPS = 12
MAX_BYTES = 8_000
DEFAULT_TTL = {"hello": 3600, "post": 3 * 86400, "dm": 7 * 86400, "pin": 7 * 86400, "sos": 2 * 86400}
CLOCK_SKEW = 86400  # offline devices drift; accept up to a day in the future


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _signed_part(env: dict) -> dict:
    return {k: env[k] for k in ("v", "t", "from", "pk", "ts", "exp", "body")}


def msg_id(env: dict) -> str:
    return hashlib.sha256(canonical(_signed_part(env))).hexdigest()[:32]


def make(identity: Identity, mtype: str, body: dict, ttl: int | None = None, now: float | None = None) -> dict:
    assert mtype in TYPES
    ts = int(now if now is not None else time.time())
    env = {"v": 1, "t": mtype, "from": identity.node_id, "pk": identity.sign_pub, "ts": ts,
           "exp": ts + (ttl or DEFAULT_TTL[mtype]), "body": body}
    env["sig"] = identity.sign(canonical(_signed_part(env)))
    env["hops"] = 0
    return env


PAD_BLOCK = 256  # DM plaintext is padded to a multiple of this, so ciphertext size leaks only a size bucket


def pad(data: bytes) -> bytes:
    """2-byte length prefix + data + zero padding up to the next PAD_BLOCK boundary."""
    total = -(-(len(data) + 2) // PAD_BLOCK) * PAD_BLOCK
    return len(data).to_bytes(2, "big") + data + bytes(total - len(data) - 2)


def unpad(data: bytes) -> bytes:
    n = int.from_bytes(data[:2], "big")
    if n > len(data) - 2:
        raise ValueError("bad padding")
    return data[2:2 + n]


def _clip(text: str, limit: int) -> bytes:
    """UTF-8 encode, cut to ``limit`` bytes without splitting a character."""
    return text.encode()[:limit].decode("utf-8", "ignore").encode()


def make_dm(identity: Identity, to_id: str, to_enc_pub: str, text: str, now: float | None = None) -> dict:
    aad = f"{identity.node_id}>{to_id}".encode()
    return make(identity, "dm", {"to": to_id, "sealed": seal(pad(_clip(text, 4000)), to_enc_pub, aad)}, now=now)


def open_dm(env: dict, identity: Identity) -> str:
    aad = f"{env['from']}>{identity.node_id}".encode()
    return unpad(unseal(env["body"]["sealed"], identity, aad)).decode()


def validate(env: dict, now: float | None = None) -> str | None:
    """Return an error string, or ``None`` if the envelope is acceptable."""
    now = now if now is not None else time.time()
    try:
        if env.get("v") != 1 or env.get("t") not in TYPES:
            return "unknown version/type"
        if len(canonical(env)) > MAX_BYTES:
            return "too large"
        if node_id_for(b64d(env["pk"])) != env["from"]:
            return "sender id does not match public key (spoofed)"
        if not verify_sig(env["pk"], env["sig"], canonical(_signed_part(env))):
            return "bad signature (forged or altered)"
        if env["exp"] < now:
            return "expired"
        if env["ts"] > now + CLOCK_SKEW or env["exp"] - env["ts"] > 30 * 86400:
            return "implausible timestamps"
        if not isinstance(env.get("hops"), int) or env["hops"] < 0 or env["hops"] > MAX_HOPS:
            return "bad hop count"
        _validate_body(env["t"], env["body"])
    except (KeyError, TypeError, ValueError) as e:
        return f"malformed: {e}"
    return None


def _validate_body(t: str, b: dict) -> None:
    if not isinstance(b, dict):
        raise ValueError("body must be an object")
    if t == "hello":
        str(b["name"]), b64d(b["enc"])
    elif t in {"post", "sos"}:
        if not isinstance(b["text"], str):
            raise ValueError("text")
    elif t == "pin":
        lat, lon = float(b["lat"]), float(b["lon"])
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise ValueError("coordinates out of range")
    elif t == "dm":
        b["to"], b["sealed"]["ct"]
    if t == "sos" and b.get("lat") is not None:
        float(b["lat"]), float(b["lon"])
