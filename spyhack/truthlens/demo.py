"""Provenance-chain scenarios for the web demo.

All keys, images and manifests are generated fresh in memory each time the
server starts, and every verdict comes from the real :func:`verify_chain`.
The organisations are fictional.

The story: a freelance photographer captures flooding in Manchester and signs
the original on capture. A news desk crops and captions it, signs the edit and
links it to the original by hash. Then we try what disinformation actors do:
edit the picture, re-sign it under a copied name, rewrite its claims, or strip
the signature.
"""

from __future__ import annotations

import base64
import copy
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .provenance import TrustStore, sign_bytes, verify_chain

SIGNED_AT = 1_781_442_300  # fixed timestamp so the demo is reproducible

PHOTOGRAPHER = "Priya Shah (freelance photographer)"
NEWSROOM = "Manchester Evening Bulletin"


def _scene(caption: bool, shark: bool) -> bytes:
    """A small hand-drawn SVG 'photo' of a flooded street."""
    shark_svg = ('<path d="M300 236 L322 196 L338 236 Z" fill="#4a5560"/>'
                 '<path d="M286 238 Q322 230 352 238" stroke="#2d3740" stroke-width="2" fill="none"/>') if shark else ""
    cap = ('<rect x="0" y="262" width="480" height="38" fill="#000" fill-opacity=".62"/>'
           '<text x="12" y="286" font-family="sans-serif" font-size="15" fill="#fff">'
           'Flooding on Deansgate, 14:05. Photo: P. Shah</text>') if caption else ""
    w, h = (480, 300) if caption else (480, 262)
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">
<defs><linearGradient id="s" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#8fa3b5"/>
<stop offset="1" stop-color="#c9d3db"/></linearGradient>
<linearGradient id="w" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#6b7d72"/>
<stop offset="1" stop-color="#3f4d45"/></linearGradient></defs>
<rect width="480" height="262" fill="url(#s)"/>
<rect x="10" y="70" width="110" height="140" fill="#7a5b4a"/><rect x="128" y="40" width="90" height="170" fill="#8c6c55"/>
<rect x="226" y="90" width="120" height="120" fill="#6e5546"/><rect x="354" y="55" width="116" height="155" fill="#82634f"/>
<g fill="#e8d9a8" fill-opacity=".8"><rect x="25" y="90" width="18" height="24"/><rect x="60" y="90" width="18" height="24"/>
<rect x="145" y="60" width="16" height="22"/><rect x="185" y="60" width="16" height="22"/><rect x="145" y="105" width="16" height="22"/>
<rect x="245" y="110" width="20" height="22"/><rect x="300" y="110" width="20" height="22"/><rect x="372" y="75" width="18" height="24"/>
<rect x="420" y="75" width="18" height="24"/><rect x="372" y="125" width="18" height="24"/></g>
<rect x="0" y="196" width="480" height="66" fill="url(#w)"/>
<g stroke="#a9bab0" stroke-opacity=".5" stroke-width="2"><line x1="20" y1="214" x2="90" y2="214"/>
<line x1="150" y1="226" x2="240" y2="226"/><line x1="300" y1="246" x2="420" y2="246"/><line x1="60" y1="250" x2="130" y2="250"/></g>
<rect x="400" y="176" width="44" height="26" rx="4" fill="#b23a3a"/><rect x="404" y="180" width="36" height="10" fill="#d9e4ea"/>
<rect x="196" y="150" width="6" height="56" fill="#333"/><circle cx="199" cy="146" r="9" fill="#2f6fb0"/>
{shark_svg}{cap}</svg>'''
    return svg.encode()


class TruthDemo:
    def __init__(self) -> None:
        self.keys = {name: Ed25519PrivateKey.generate() for name in (PHOTOGRAPHER, NEWSROOM, "impostor")}
        self.trust = TrustStore()
        for name in (PHOTOGRAPHER, NEWSROOM):
            self.trust.add_key(name, self._pub(name))
        self.original = _scene(caption=False, shark=False)
        self.edited = _scene(caption=True, shark=False)
        self.shark = _scene(caption=True, shark=True)
        self.orig_sha = hashlib.sha256(self.original).hexdigest()
        self.m_original = sign_bytes(self.original, self.keys[PHOTOGRAPHER], PHOTOGRAPHER, "deansgate-original.svg",
                                     {"captured_with": "camera", "location": "Deansgate, Manchester",
                                      "ai_generated": "no"}, None, SIGNED_AT)
        self.m_edited = sign_bytes(self.edited, self.keys[NEWSROOM], NEWSROOM, "deansgate-web.svg",
                                   {"edits": "cropped, caption added", "ai_generated": "no"}, self.orig_sha,
                                   SIGNED_AT + 1500)

    def _pub(self, name: str) -> str:
        raw = self.keys[name].public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return base64.b64encode(raw).decode()

    SCENARIOS = {
        "genuine": ("Genuine photo, genuine edit",
                    "Both steps are signed by trusted keys, each file matches its signed hash, and the newsroom's "
                    "edit links to the photographer's original."),
        "altered": ("Picture altered after publishing",
                    "Someone added a shark to the published image and reposted it with the newsroom's original "
                    "manifest. The content hash no longer matches, so the file is rejected."),
        "impostor": ("Re-signed by an impersonator",
                     "The altered image is re-signed with a new key that also calls itself 'Manchester Evening "
                     "Bulletin'. The signature is valid, but the key is not the one you trust: the names match, "
                     "the fingerprints do not."),
        "claims": ("Claims rewritten",
                   "The image is untouched, but the manifest's claims were edited to say the photo was taken "
                   "somewhere else. Any change to a signed manifest breaks the signature."),
        "broken": ("Fake history",
                   "The impersonator's file claims to be derived from an original that does not exist. The "
                   "chain cannot be followed back to a trusted capture."),
        "unsigned": ("No provenance at all",
                     "The altered image is shared with no manifest. TruthLens cannot say who made it: that is not "
                     "proof it is fake, but nothing vouches for it."),
    }

    def scenario(self, key: str) -> dict:
        if key not in self.SCENARIOS:
            key = "genuine"
        orig = ("deansgate-original.svg", self.original, self.m_original)
        if key == "genuine":
            items = [("deansgate-web.svg", self.edited, self.m_edited), orig]
        elif key == "altered":
            items = [("deansgate-web.svg", self.shark, self.m_edited), orig]
        elif key == "impostor":
            m = sign_bytes(self.shark, self.keys["impostor"], NEWSROOM, "deansgate-web.svg",
                           {"edits": "cropped, caption added", "ai_generated": "no"}, self.orig_sha, SIGNED_AT + 4000)
            items = [("deansgate-web.svg", self.shark, m), orig]
        elif key == "claims":
            m = copy.deepcopy(self.m_original)
            m["manifest"]["claims"]["location"] = "Piccadilly Gardens, Manchester"
            items = [("deansgate-original.svg", self.original, m)]
        elif key == "broken":
            fake_parent = hashlib.sha256(b"an original that was never published").hexdigest()
            m = sign_bytes(self.shark, self.keys["impostor"], NEWSROOM, "deansgate-web.svg",
                           {"edits": "none", "ai_generated": "no"}, fake_parent, SIGNED_AT + 4000)
            items = [("deansgate-web.svg", self.shark, m), orig]
        else:
            items = [("deansgate-web.svg", self.shark, None)]
        status, steps = verify_chain(items, self.trust)
        out_steps = []
        for st in steps:
            v = st.verification
            data = next(d for n, d, doc in items if n == st.name)
            man = v.manifest or {}
            out_steps.append({
                "name": st.name, "status": v.status, "message": v.message, "fingerprint": v.fingerprint,
                "publisher": man.get("publisher"), "claims": man.get("claims", {}), "parent": man.get("parent"),
                "parent_found": st.parent_found, "signed_at": man.get("signed_at"),
                "sha256_signed": man.get("sha256"), "sha256_actual": hashlib.sha256(data).hexdigest(),
                "image": "data:image/svg+xml;base64," + base64.b64encode(data).decode(),
            })
        title, story = self.SCENARIOS[key]
        return {"scenario": key, "title": title, "story": story, "status": status, "steps": out_steps,
                "trusted": [{"name": r["name"], "fingerprint": fp} for fp, r in self.trust.entries.items()],
                "scenarios": {k: v[0] for k, v in self.SCENARIOS.items()}}
