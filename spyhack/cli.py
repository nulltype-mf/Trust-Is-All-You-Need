"""Command-line entry point: ``python -m spyhack <tool> ...``"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    if os.name == "nt":
        os.system("")  # enables ANSI colour codes in the Windows console


def _read(path: str) -> bytes:
    return sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()


# ------------------------------------------------------------------ phishguard
def cmd_phish(a) -> int:
    from .common.findings import render_text
    from .phishguard import analyze_email

    worst = 0
    for path in a.files:
        report = analyze_email(_read(path))
        worst = max(worst, report.score)
        if a.json:
            print(json.dumps({"file": path, **report.to_dict()}, indent=2, ensure_ascii=False))
        else:
            print(render_text(report, colour=not a.no_colour))
            if report.score >= 25:
                print("\n  What to do: don't click links or open attachments. Contact the organisation using "
                      "details you already trust.\n  UK: forward it to report@phishing.gov.uk (NCSC Suspicious "
                      "Email Reporting Service), or a text to 7726.")
            print()
    return 2 if worst >= 60 else (1 if worst >= 25 else 0)


# ------------------------------------------------------------------- truthlens
def cmd_truth_check(a) -> int:
    from .common.findings import render_text
    from .truthlens.credibility import VERDICT_KW, analyze_text

    text = _read(a.file).decode("utf-8", "replace") if a.file else a.text
    report = analyze_text(text or "", source_url=a.url)
    if a.json:
        print(json.dumps(report.to_dict(**VERDICT_KW), indent=2, ensure_ascii=False))
    else:
        print(render_text(report, colour=not a.no_colour, **VERDICT_KW))
        print("\nBefore you share, ask:")
        for q in report.meta["checklist"]:
            print(f"  - {q}")
    return 0


def cmd_truth_keygen(a) -> int:
    from .truthlens.provenance import generate_keys

    key, pub = generate_keys(a.out or a.name.lower().replace(" ", "_"), a.name)
    print(f"private key: {key}  (keep secret)\npublic key:  {pub}  (publish this)")
    print(f"fingerprint: {json.loads(pub.read_text())['fingerprint']}")
    return 0


def cmd_truth_sign(a) -> int:
    from .truthlens.provenance import sign_file

    claims = dict(c.split("=", 1) for c in a.claim)
    out = sign_file(a.file, a.key, a.publisher, claims, a.parent)
    print(f"signed -> {out}")
    return 0


def cmd_truth_trust(a) -> int:
    from .truthlens.provenance import TrustStore

    rec = TrustStore(a.store).add(a.pubkey)
    print(f"now trusting '{rec['name']}' ({rec['fingerprint']}) in {a.store}")
    return 0


def cmd_truth_verify(a) -> int:
    from .truthlens.provenance import TrustStore, verify_file

    v = verify_file(a.file, TrustStore(a.store), a.manifest)
    colour = {"VERIFIED": "\033[32m", "UNTRUSTED": "\033[33m"}.get(v.status, "\033[31m")
    print(f"{colour}{v.status}\033[0m  {v.message}")
    if v.manifest and v.manifest.get("claims"):
        print("claims: " + ", ".join(f"{k}={val}" for k, val in v.manifest["claims"].items()))
    return 0 if v.ok else 1


# --------------------------------------------------------------------- darkmesh
def _home(a) -> Path:
    return Path(a.home or Path.home() / ".darkmesh")


def cmd_mesh_init(a) -> int:
    from .darkmesh.crypto import Identity

    path = _home(a) / "identity.json"
    if path.exists() and not a.force:
        print(f"identity already exists at {path} (use --force to replace)")
        return 1
    ident = Identity.generate(a.name)
    ident.save(path)
    print(f"created identity '{a.name}' id {ident.node_id} at {path}")
    return 0


def cmd_mesh_chat(a) -> int:
    from .darkmesh.chat import run_chat

    peers = []
    for p in a.peer:
        host, _, port = p.rpartition(":")
        peers.append((host, int(port)))
    run_chat(_home(a), a.port, peers)
    return 0


def cmd_mesh_sim(a) -> int:
    from .darkmesh.sim import main

    main(colour=not a.no_colour)
    return 0


def cmd_web(a) -> int:
    from .web import serve

    serve(a.host, a.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="spyhack", description="Spyhack 2026 toolkit")
    sub = p.add_subparsers(dest="tool", required=True)

    ph = sub.add_parser("phish", help="PhishGuard: analyse .eml files for phishing")
    ph.add_argument("files", nargs="+", help=".eml file(s), or - for stdin")
    ph.add_argument("--json", action="store_true")
    ph.add_argument("--no-colour", action="store_true")
    ph.set_defaults(fn=cmd_phish)

    tr = sub.add_parser("truth", help="TruthLens: provenance signing and credibility checks")
    ts = tr.add_subparsers(dest="action", required=True)
    c = ts.add_parser("check", help="credibility check a piece of text")
    c.add_argument("file", nargs="?", help="text file, or - for stdin")
    c.add_argument("--text")
    c.add_argument("--url", help="where the content was found")
    c.add_argument("--json", action="store_true")
    c.add_argument("--no-colour", action="store_true")
    c.set_defaults(fn=cmd_truth_check)
    k = ts.add_parser("keygen", help="create a publisher signing key")
    k.add_argument("name")
    k.add_argument("--out", help="output path prefix")
    k.set_defaults(fn=cmd_truth_keygen)
    s = ts.add_parser("sign", help="sign a file (writes <file>.provenance.json)")
    s.add_argument("file")
    s.add_argument("--key", required=True)
    s.add_argument("--publisher", required=True)
    s.add_argument("--claim", action="append", default=[], help="key=value, repeatable")
    s.add_argument("--parent", help="sha256 of the source this was derived from")
    s.set_defaults(fn=cmd_truth_sign)
    t = ts.add_parser("trust", help="add a publisher public key to your trust store")
    t.add_argument("pubkey")
    t.add_argument("--store", default="trust.json")
    t.set_defaults(fn=cmd_truth_trust)
    v = ts.add_parser("verify", help="verify a file's provenance")
    v.add_argument("file")
    v.add_argument("--store", default="trust.json")
    v.add_argument("--manifest")
    v.set_defaults(fn=cmd_truth_verify)

    me = sub.add_parser("mesh", help="DarkMesh: offline decentralised messaging")
    ms = me.add_subparsers(dest="action", required=True)
    i = ms.add_parser("init", help="create your node identity")
    i.add_argument("name")
    i.add_argument("--home")
    i.add_argument("--force", action="store_true")
    i.set_defaults(fn=cmd_mesh_init)
    ch = ms.add_parser("chat", help="join the mesh (UDP broadcast on the local network)")
    ch.add_argument("--home")
    ch.add_argument("--port", type=int, default=47474)
    ch.add_argument("--peer", action="append", default=[], help="host:port unicast peer, repeatable")
    ch.set_defaults(fn=cmd_mesh_chat)
    sm = ms.add_parser("sim", help="run the Manchester blackout simulation")
    sm.add_argument("--no-colour", action="store_true")
    sm.set_defaults(fn=cmd_mesh_sim)

    w = sub.add_parser("web", help="local web UI for PhishGuard and TruthLens")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8026)
    w.set_defaults(fn=cmd_web)
    return p


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
