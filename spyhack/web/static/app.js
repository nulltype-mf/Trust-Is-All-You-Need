"use strict";
// Shared helpers. All untrusted text is inserted with textContent, never innerHTML.
const $ = (s, root = document) => root.querySelector(s);
const SEV_STATUS = { critical: "critical", high: "serious", medium: "warning", low: "info", info: "info" };
const SEV_COLOUR = { critical: "#dc3c3d", high: "#f18a59", medium: "#fbb315", low: "#338ced", info: "#5a5a5a" };

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
function add(parent, ...kids) { for (const k of kids) if (k) parent.append(k); return parent; }
function svg(tag, attrs = {}, text) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (text !== undefined) e.textContent = String(text);
  return e;
}
function badge(status, label) {
  const icon = { good: "✓", warning: "!", serious: "!", critical: "✗", info: "i" }[status] || "";
  return el("span", "badge " + status, `${icon} ${label}`);
}
async function api(path, body) {
  const opts = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  };
  let r;
  try { r = await fetch(path, opts); }
  catch (e) { if (body !== undefined) throw e; r = await fetch(path, opts); } // retry idempotent GETs once
  const d = await r.json();
  if (d && d.error && !r.ok) throw new Error(d.error);
  return d;
}

// Highlight character spans of `text` (spans: [{start,end,severity,check}]) into container.
function highlight(container, text, spans, titles = {}) {
  container.textContent = "";
  let pos = 0;
  const sorted = [...spans].sort((a, b) => a.start - b.start);
  for (const s of sorted) {
    if (s.start < pos || s.end > text.length) continue; // skip overlaps
    container.append(document.createTextNode(text.slice(pos, s.start)));
    const m = el("mark", s.severity, text.slice(s.start, s.end));
    m.title = titles[s.check] || s.check;
    container.append(m);
    pos = s.end;
  }
  container.append(document.createTextNode(text.slice(pos)));
}

// Tabs
document.querySelectorAll(".tabs button").forEach(b => b.addEventListener("click", () => {
  document.querySelectorAll(".tabs button").forEach(x => x.classList.toggle("on", x === b));
  document.querySelectorAll(".tab").forEach(t => t.classList.toggle("on", t.id === b.dataset.tab));
  location.hash = b.dataset.tab;
  window.dispatchEvent(new CustomEvent("tab", { detail: b.dataset.tab }));
}));
// Welcome page buttons and the brand jump to a tab.
document.querySelectorAll("[data-goto]").forEach(b => b.addEventListener("click", () => {
  const t = document.querySelector(`.tabs button[data-tab="${b.dataset.goto}"]`);
  if (t) { t.click(); scrollTo(0, 0); }
}));
window.addEventListener("load", () => {
  const h = location.hash.slice(1);
  const b = document.querySelector(`.tabs button[data-tab="${h}"]`);
  if (b) b.click();
});
