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
        report = analyze_email(_read(path), a.authserv)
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


def cmd_truth_chain(a) -> int:
    from .truthlens.provenance import MANIFEST_SUFFIX, TrustStore, verify_chain

    items = []
    for f in a.files:
        path = Path(f)
        m = path.with_name(path.name + MANIFEST_SUFFIX)
        items.append((path.name, path.read_bytes(), json.loads(m.read_text(encoding="utf-8")) if m.exists() else None))
    status, steps = verify_chain(items, TrustStore(a.store))
    colour = {"VERIFIED": "\033[32m", "UNTRUSTED": "\033[33m"}.get(status, "\033[31m")
    print(f"chain: {colour}{status}\033[0m")
    for i, st in enumerate(steps):
        v = st.verification
        link = {None: "original (no parent)", True: "parent found", False: "PARENT MISSING"}[st.parent_found]
        print(f"  {'  ' * i}{'└─ ' if i else ''}{st.name}: {v.status}, {link}\n  {'  ' * i}   {v.message}")
    return 0 if status == "VERIFIED" else 1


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


def cmd_mesh_doctor(a) -> int:
    """Pre-flight check for a two-laptop demo: adapters, firewall, and who answers on the link."""
    import subprocess
    import time

    from .darkmesh.live import FIREWALL_CMD, LiveMesh
    from .darkmesh.transport import local_interfaces

    print("1. Network adapters (the other laptop must share one of these networks):")
    ifs = [i for i in local_interfaces() if not i["name"].startswith("vEthernet")]
    for i in ifs:
        kind = "  <- link-local: cable or ad-hoc link" if i["ip"].startswith("169.254.") else ""
        print(f"     {i['name'] or 'adapter':30} {i['ip']}/{i['prefix']}{kind}")
    if not ifs:
        print("     none! Join the phone hotspot or plug in the Ethernet cable.")
    if sys.platform == "win32":
        print("2. Windows Firewall rule for UDP", a.port)
        r = subprocess.run(["powershell", "-NoProfile", "-Command",
                            f"Get-NetFirewallRule -DisplayName 'DarkMesh UDP {a.port}' -ErrorAction SilentlyContinue "
                            "| Where-Object Enabled -eq 'True' | Measure-Object | Select-Object -ExpandProperty Count"],
                           capture_output=True, text=True)
        if r.stdout.strip() not in ("", "0"):
            print("     OK: inbound UDP is allowed on every network profile")
        else:
            print("     MISSING. Incoming messages will be blocked on a hotspot or cable ('Public' network).")
            print("     Fix: open PowerShell as administrator and run:\n       " + FIREWALL_CMD.format(port=a.port))
    print(f"3. Listening for other DarkMesh devices for {a.seconds} s (start this on the other laptop too)...")
    lm = LiveMesh(_home(a), a.port)
    lm.start(a.name)
    try:
        end = time.time() + a.seconds
        while time.time() < end:
            time.sleep(1)
        st = lm.state()
    finally:
        lm.stop()
    found = [p for p in st["peers"] if p["ip"]]
    for p in found:
        print(f"     FOUND {p['name']} ({p['id']}) at {p['ip']}")
    if found:
        print("Ready: the two devices can talk. Start 'spyhack web' and open the DarkMesh Live tab.")
        return 0
    print("     nobody answered. Check both laptops are on the same hotspot/cable, the firewall rule exists on")
    print("     BOTH, and the other laptop is running 'spyhack mesh doctor' or the DarkMesh Live tab right now.")
    return 1


def cmd_mesh_sim(a) -> int:
    from .darkmesh.sim import main

    main(colour=not a.no_colour)
    return 0


def cmd_mesh_drill(a) -> int:
    from .darkmesh.drill import main

    return main()


# -------------------------------------------------------------------- benchmark
def cmd_bench_fetch(a) -> int:
    from .phishguard.benchmark import fetch
    from .truthlens.benchmark import fetch as fetch_truth

    print("Downloading public corpora (about 47 MB): Nazario phishing (CC BY 4.0), SpamAssassin ham,")
    print("the clickbait headline corpus (Chakraborty et al. 2016) and LIAR (Wang 2017).")
    print("The phishing emails are real. They are parsed in memory only; never open or forward them.")
    fetch(Path(a.out) / "data")
    fetch_truth(Path(a.out) / "data" / "truth")
    return 0


def cmd_bench_run(a) -> int:
    out = Path(a.out)
    if not (out / "data").exists():
        print(f"no corpus in {out / 'data'}; run 'spyhack bench fetch' first")
        return 1
    if a.tool in ("truth", "all"):
        from .truthlens import benchmark as tb

        r = tb.run(out / "data" / "truth")
        tb.write_reports(r, out / "truthlens")
        h = r["headlines"]["test"]["v2"]
        print(f"  TruthLens headlines (held-out): precision {h['precision']:.3f} recall {h['recall']:.3f} "
              f"FPR {h['fpr']:.3f}; LIAR AUC {r['liar']['auc_false_vs_true']:.3f} (chance = 0.5, by design); "
              f"tampering caught {r['provenance']['content_mutations'].get('TAMPERED', 0)}/"
              f"{r['provenance']['trials']}\n  wrote {out / 'truthlens' / 'RESULTS.md'}")
        if a.tool == "truth":
            return 0
    from .phishguard.benchmark import run, write_reports

    results = run(out / "data")
    write_reports(results, out)
    t = results["test"]
    for th in (25, 60):
        m = t["metrics"][th]
        print(f"  held-out test, score >= {th}: precision {m['precision']:.3f}  recall {m['recall']:.3f}  "
              f"FPR {m['fpr']:.3f}")
    print(f"  ROC AUC (test) {t['auc']:.3f}\n  wrote {out / 'RESULTS.md'}, roc.svg, results.json")
    return 0


def cmd_web(a) -> int:
    from .web import serve

    serve(a.host, a.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="spyhack", description="Trust Is All You Need: PhishGuard, TruthLens and DarkMesh")
    sub = p.add_subparsers(dest="tool", required=True)

    ph = sub.add_parser("phish", help="PhishGuard: analyse .eml files for phishing")
    ph.add_argument("files", nargs="+", help=".eml file(s), or - for stdin")
    ph.add_argument("--json", action="store_true")
    ph.add_argument("--authserv", help="trust only Authentication-Results from this authserv-id (your MX), "
                                       "e.g. mx.acme.co.uk; also settable via SPYHACK_AUTHSERV")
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
    cn = ts.add_parser("chain", help="verify an edit history: newest file first, parents found by hash")
    cn.add_argument("files", nargs="+")
    cn.add_argument("--store", default="trust.json")
    cn.set_defaults(fn=cmd_truth_chain)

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
    dc = ms.add_parser("doctor", help="pre-flight check for a two-laptop demo: adapters, firewall, peers")
    dc.add_argument("--home")
    dc.add_argument("--name", help="device name (default: saved identity or computer name)")
    dc.add_argument("--port", type=int, default=47474)
    dc.add_argument("--seconds", type=int, default=12)
    dc.set_defaults(fn=cmd_mesh_doctor)
    sm = ms.add_parser("sim", help="run the Manchester blackout simulation")
    sm.add_argument("--no-colour", action="store_true")
    sm.set_defaults(fn=cmd_mesh_sim)
    dr = ms.add_parser("drill", help="offline drill: real UDP on loopback, a node dies and rejoins")
    dr.set_defaults(fn=cmd_mesh_drill)

    be = sub.add_parser("bench", help="PhishGuard benchmark on public labelled corpora")
    bs = be.add_subparsers(dest="action", required=True)
    for name, fn, hlp in (("fetch", cmd_bench_fetch, "download the corpora into <out>/data (gitignored)"),
                          ("run", cmd_bench_run, "score every email; write RESULTS.md, roc.svg, results.json")):
        b = bs.add_parser(name, help=hlp)
        b.add_argument("--out", default="benchmarks")
        if name == "run":
            b.add_argument("--tool", choices=("phish", "truth", "all"), default="all")
        b.set_defaults(fn=fn)

    w = sub.add_parser("web", help="local web dashboard: PhishGuard, TruthLens and the DarkMesh live map")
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
