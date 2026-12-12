"""Zero-dependency local web UI for PhishGuard and TruthLens (runs fully offline)."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .phishguard import analyze_email
from .truthlens.credibility import VERDICT_KW, analyze_text

MAX_BODY = 2 * 1024 * 1024

PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Spyhack 2026</title>
<style>
:root{--bg:#0f1419;--card:#171e26;--fg:#e6edf3;--mute:#8b98a5;--acc:#4ea1ff;--crit:#ff4d4f;--high:#ff7a45;--med:#faad14;--low:#40a9ff;--ok:#52c41a}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:18px 24px;border-bottom:1px solid #222c36}h1{margin:0;font-size:20px}h1 span{color:var(--mute);font-weight:400}
main{max-width:980px;margin:auto;padding:20px}.tabs button{background:none;border:0;color:var(--mute);font-size:15px;padding:8px 14px;cursor:pointer;border-bottom:2px solid transparent}
.tabs button.on{color:var(--fg);border-color:var(--acc)}textarea,input{width:100%;background:var(--card);color:var(--fg);border:1px solid #2a3642;border-radius:8px;padding:12px;font:13px/1.4 ui-monospace,Consolas,monospace}
textarea{height:260px}.row{display:flex;gap:10px;margin:10px 0}.go{background:var(--acc);color:#fff;border:0;border-radius:8px;padding:10px 20px;font-weight:600;cursor:pointer}
.verdict{margin:20px 0 10px;padding:16px;border-radius:10px;background:var(--card);display:flex;align-items:center;gap:16px}
.score{font-size:34px;font-weight:700;min-width:80px;text-align:center}.f{background:var(--card);border-left:4px solid;border-radius:6px;padding:10px 14px;margin:8px 0}
.f b{display:block}.f small{color:var(--mute);word-break:break-all}.critical{border-color:var(--crit)}.high{border-color:var(--high)}.medium{border-color:var(--med)}.low{border-color:var(--low)}
.sev{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--mute)}ul{color:var(--mute)}.hidden{display:none}
</style></head><body>
<header><h1>Spyhack 2026 <span>&middot; PhishGuard &middot; TruthLens</span></h1></header>
<main>
<div class="tabs"><button class="on" data-t="phish">PhishGuard: is this email phishing?</button><button data-t="truth">TruthLens: is this real?</button></div>
<section id="phish"><p>Paste the <b>raw source</b> of an email (Outlook: File &rarr; Properties; Gmail: &#8942; &rarr; Show original). Nothing leaves your machine.</p>
<textarea id="raw" placeholder="Return-Path: ...&#10;From: ...&#10;Subject: ..."></textarea>
<div class="row"><button class="go" onclick="run('phish')">Analyse email</button></div></section>
<section id="truth" class="hidden"><p>Paste a post, article or forwarded message.</p>
<textarea id="text" placeholder="SHOCKING: what they don't want you to know..."></textarea>
<div class="row"><input id="url" placeholder="Where did you see it? (optional URL)"><button class="go" onclick="run('truth')">Check</button></div></section>
<div id="out"></div>
</main>
<script>
const $=s=>document.querySelector(s);
document.querySelectorAll('.tabs button').forEach(b=>b.onclick=()=>{
 document.querySelectorAll('.tabs button').forEach(x=>x.classList.toggle('on',x===b));
 ['phish','truth'].forEach(t=>$('#'+t).classList.toggle('hidden',t!==b.dataset.t));$('#out').innerHTML='';});
function el(tag,cls,text){const e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e}
async function run(kind){
 const body=kind==='phish'?{raw:$('#raw').value}:{text:$('#text').value,url:$('#url').value};
 const r=await fetch('/api/'+kind,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 const d=await r.json();const out=$('#out');out.innerHTML='';
 if(d.error){out.append(el('p',null,d.error));return}
 const v=el('div','verdict');const col=d.score>=60?'var(--crit)':d.score>=25?'var(--med)':'var(--ok)';
 const s=el('div','score',d.score);s.style.color=col;const t=el('div');t.append(el('b',null,d.verdict));
 t.append(el('div','sev','risk score out of 100 · '+d.findings.length+' finding(s)'));v.append(s,t);out.append(v);
 for(const f of d.findings){const c=el('div','f '+f.severity);c.append(el('span','sev',f.severity),el('b',null,f.title),el('div',null,f.explanation));
  if(f.evidence)c.append(el('small',null,'evidence: '+f.evidence));out.append(c)}
 if(kind==='phish'&&d.score>=25){out.append(el('p',null,'Don’t click or reply. UK: forward to report@phishing.gov.uk (NCSC SERS).'))}
 if(d.meta&&d.meta.checklist){out.append(el('h3',null,'Before you share, ask:'));const ul=el('ul');d.meta.checklist.forEach(q=>ul.append(el('li',null,q)));out.append(ul)}
}
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "spyhack"

    def _json(self, obj: dict, code: int = 200) -> None:
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        if self.path not in ("/", "/index.html"):
            self.send_error(404)
            return
        data = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; "
                                                    "style-src 'unsafe-inline'")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            self._json({"error": "input too large"}, 413)
            return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._json({"error": "invalid JSON"}, 400)
            return
        if self.path == "/api/phish":
            raw = body.get("raw", "")
            if not raw.strip():
                self._json({"error": "Paste an email first."})
                return
            self._json(analyze_email(raw).to_dict())
        elif self.path == "/api/truth":
            report = analyze_text(body.get("text", ""), source_url=body.get("url") or None)
            self._json(report.to_dict(**VERDICT_KW))
        else:
            self._json({"error": "not found"}, 404)

    def log_message(self, fmt, *args) -> None:
        pass


def serve(host: str = "127.0.0.1", port: int = 8026) -> None:
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"Spyhack web UI on http://{host}:{port}  (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
