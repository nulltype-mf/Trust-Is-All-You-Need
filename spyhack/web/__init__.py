"""Zero-dependency local web dashboard (runs fully offline, binds to localhost).

Tabs:

* **PhishGuard**: paste or pick an email; see the email as plain text with the
  suspicious phrases highlighted, where every link really goes, a score
  breakdown, and the NCSC reporting workflow.
* **TruthLens**: a visual provenance chain (original -> edit) with tampering,
  impersonation and forged-claim scenarios, plus a manipulation-technique
  highlighter for text.
* **DarkMesh**: a live map of the Manchester blackout scenario driven by the real
  protocol stack. Step through it, drag nodes, send messages, inspect what each
  device can and cannot read.
* **DarkMesh Live**: a *real* node on this device (UDP on the local link). Run
  the dashboard on two laptops joined only by a phone hotspot with data off, or
  by one Ethernet cable, and they message each other with no internet.

Security: the email's HTML is never rendered (only extracted text); all
dynamic text is inserted with ``textContent``; a strict Content-Security-Policy
forbids inline scripts; state-changing requests require a JSON content type and a
localhost ``Host`` header (defeats DNS-rebinding and simple cross-site POSTs).
"""

from __future__ import annotations

import base64
import binascii
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from ..darkmesh.demo import MeshDemo
from ..darkmesh.live import LiveMesh
from ..phishguard import analyze_email
from ..truthlens.credibility import VERDICT_KW, analyze_text
from ..truthlens.demo import TruthDemo
from ..truthlens.media import analyze_upload

MAX_BODY = 40 * 1024 * 1024  # base64 of a ~30 MB file: images and short clips from judges
STATIC = {"app.css": "text/css", "app.js": "text/javascript", "phish.js": "text/javascript",
          "truth.js": "text/javascript", "mesh.js": "text/javascript", "live.js": "text/javascript", "logo.svg": "image/svg+xml"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
SAMPLES = Path(__file__).resolve().parents[2] / "samples"  # present in a source checkout
SAMPLE_KINDS = {"emails": ".eml", "articles": ".txt", "media": ""}

_mesh: MeshDemo | None = None
_truth: TruthDemo | None = None
_live: LiveMesh | None = None


def live() -> LiveMesh:
    global _live
    if _live is None:
        _live = LiveMesh()
    return _live


def mesh() -> MeshDemo:
    global _mesh
    if _mesh is None:
        _mesh = MeshDemo()
    return _mesh


def truth_demo() -> TruthDemo:
    global _truth
    if _truth is None:
        _truth = TruthDemo()
    return _truth


def _static(name: str) -> bytes:
    return resources.files(__package__).joinpath("static", name).read_bytes()


def list_samples() -> dict:
    out = {}
    for kind, ext in SAMPLE_KINDS.items():
        d = SAMPLES / kind
        out[kind] = sorted(p.name for p in d.glob("*" + ext) if p.is_file()) if d.is_dir() else []
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = "spyhack"
    protocol_version = "HTTP/1.1"  # persistent connections; every response sets Content-Length
    timeout = 30  # idle keep-alive connections are closed

    # ----------------------------------------------------------------- output
    def _send(self, data: bytes, ctype: str, code: int = 200) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj, code: int = 200) -> None:
        self._send(json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8", code)

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]").lower()
        return host in {"localhost", "127.0.0.1", "::1"} or host == self.server.server_address[0]

    # ------------------------------------------------------------------- GET
    def do_GET(self) -> None:
        if not self._host_ok():
            self._json({"error": "bad host"}, 403)
            return
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        path = url.path
        if path in ("/", "/index.html"):
            self._send(_static("index.html"), "text/html; charset=utf-8")
        elif path.startswith("/static/") and path[8:] in STATIC:
            self._send(_static(path[8:]), STATIC[path[8:]] + "; charset=utf-8")
        elif path == "/api/samples":
            self._json(list_samples())
        elif path == "/api/sample":
            kind, name = q.get("kind", ""), q.get("name", "")
            if kind not in SAMPLE_KINDS or name not in list_samples().get(kind, []):
                self._json({"error": "unknown sample"}, 404)
                return
            raw = (SAMPLES / kind / name).read_bytes()
            if kind == "media":
                self._json({"name": name, "b64": base64.b64encode(raw).decode()})
            else:
                self._json({"name": name, "text": raw.decode("utf-8", errors="replace")})
        elif path == "/api/truth/demo":
            self._json(truth_demo().scenario(q.get("s", "genuine")))
        elif path == "/api/mesh/state":
            self._json(mesh().state())
        elif path == "/api/live/state":
            self._json(live().state())
        elif path == "/api/mesh/inspect":
            try:
                self._json(mesh().inspect(q.get("name", "")))
            except KeyError:
                self._json({"error": "unknown node"}, 404)
        else:
            self._json({"error": "not found"}, 404)

    # ------------------------------------------------------------------ POST
    def do_POST(self) -> None:
        if not self._host_ok():
            self.close_connection = True  # body left unread: never reuse this connection
            self._json({"error": "bad host"}, 403)
            return
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            self.close_connection = True
            self._json({"error": "JSON required"}, 415)
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            self.close_connection = True  # unread body: don't reuse this connection
            self._json({"error": "input too large"}, 413)
            return
        try:
            if length < 0:
                raise ValueError
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            self._json({"error": "invalid JSON"}, 400)
            return
        try:
            self._route(body)
        except (KeyError, LookupError, ValueError, TypeError, binascii.Error) as e:
            self._json({"error": str(e).strip("'\"") or "bad request"}, 400)

    def _route(self, body: dict) -> None:
        path = urlsplit(self.path).path
        if path == "/api/phish":
            raw = str(body.get("raw", ""))
            if not raw.strip():
                self._json({"error": "Paste an email first."})
                return
            self._json(analyze_email(raw).to_dict())
        elif path == "/api/truth":
            report = analyze_text(str(body.get("text", "")), source_url=body.get("url") or None)
            self._json({**report.to_dict(**VERDICT_KW), "text": str(body.get("text", ""))})
        elif path == "/api/truth/file":
            data = base64.b64decode(str(body.get("b64", "")), validate=True)
            if not data:
                raise ValueError("empty file")
            manifest = body.get("manifest")
            if isinstance(manifest, str) and manifest.strip():
                manifest = json.loads(manifest)
            self._json(analyze_upload(data, str(body.get("name", "file"))[:120],
                                      manifest if isinstance(manifest, dict) else None, truth_demo().trust))
        elif path == "/api/mesh/reset":
            mesh().reset()
            self._json(mesh().state())
        elif path == "/api/mesh/next":
            self._json(mesh().next_scene())
        elif path == "/api/mesh/move":
            self._json(mesh().move(str(body["name"]), float(body["lat"]), float(body["lon"])))
        elif path == "/api/mesh/send":
            self._json(mesh().send(str(body["from"]), str(body.get("kind", "post")), str(body.get("text", "")),
                                   body.get("to")))
        elif path == "/api/live/start":
            self._json(live().start(str(body.get("name", ""))[:40], [str(body["peer"])] if body.get("peer") else []))
        elif path == "/api/live/send":
            self._json(live().send(str(body.get("kind", "post")), str(body.get("text", "")), body.get("to")))
        elif path == "/api/live/peer":
            self._json(live().add_peer(str(body.get("ip", ""))))
        elif path == "/api/live/forge":
            self._json(live().forge())
        elif path == "/api/live/leave":
            live().stop()
            self._json(live().state())
        elif path == "/api/live/reset":
            self._json(live().reset())
        else:
            self._json({"error": "not found"}, 404)

    def log_message(self, fmt, *args) -> None:
        pass


def serve(host: str = "127.0.0.1", port: int = 8026) -> None:
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"Spyhack dashboard on http://{host}:{port}  (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
