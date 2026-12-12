"use strict";
// DarkMesh live map. Every movement, packet and verdict shown here comes from the real protocol code
// running in the server (spyhack/darkmesh/demo.py): this file only draws what it is told.
(() => {
  const W = 1000, H = 620;
  const B = { latMin: 53.455, latMax: 53.492, lonMin: -2.315, lonMax: -2.215 };
  const PX_PER_M = W / ((B.lonMax - B.lonMin) * 111320 * Math.cos((53.4735 * Math.PI) / 180));
  const COL = { post: "#338ced", pin: "#338ced", sos: "#dc3c3d", dm: "#9887ef", bad: "#e76624" };
  const ROLE = { civilian: "#e6e6e6", mule: "#00a888", malicious: "#e76624" };
  const map = $("#mx-map");

  let S = null;            // last full state from the server
  let pos = {};            // name -> [lat, lon] currently drawn
  let links = [];
  let known = {};          // mid -> [names]
  let selected = null;
  let busy = false;
  let route = null;        // {lat, lon, label, nav} drawn from the selected node
  const PIN = { water: "💧", shelter: "⛺", medical: "✚", meet: "⚑", food: "🍞", power: "⚡", comms: "📻",
    danger: "⚠", info: "i", sos: "SOS" };
  let started = false;

  const xy = ([lat, lon]) => [(lon - B.lonMin) / (B.lonMax - B.lonMin) * W, (B.latMax - lat) / (B.latMax - B.latMin) * H];
  const ll = (x, y) => [B.latMax - (y / H) * (B.latMax - B.latMin), B.lonMin + (x / W) * (B.lonMax - B.lonMin)];
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  // Animation loop that always finishes: requestAnimationFrame when the tab is visible, timers otherwise
  // (browsers pause rAF in background tabs, which would freeze a demo mid-scene).
  function animate(dur, step) {
    return new Promise(res => {
      const t0 = performance.now();
      let done = false;
      const finish = () => { if (!done) { done = true; step(1); res(); } };
      const frame = () => {
        if (done) return;
        const k = Math.min(1, (performance.now() - t0) / dur);
        if (k >= 1) return finish();
        step(k);
        if (document.hidden) setTimeout(frame, 40); else requestAnimationFrame(frame);
      };
      frame();
      setTimeout(finish, dur + 120); // hard guarantee
    });
  }

  // ------------------------------------------------------------------ layers
  const L = {};
  function buildMap() {
    map.textContent = "";
    for (const name of ["bg", "range", "links", "pins", "route", "packets", "nodes", "fx"]) L[name] = map.appendChild(svg("g"));
    // 500 m grid
    const step = 500 * PX_PER_M;
    for (let x = 0; x <= W; x += step) L.bg.append(svg("line", { x1: x, y1: 0, x2: x, y2: H, stroke: "#22282d" }));
    for (let y = 0; y <= H; y += step) L.bg.append(svg("line", { x1: 0, y1: y, x2: W, y2: y, stroke: "#22282d" }));
    for (const [g, p] of Object.entries(S.groups)) {
      const [x, y] = xy(p);
      L.bg.append(svg("circle", { cx: x, cy: y, r: 62, fill: "#20262b" }));
      L.bg.append(svg("text", { x, y: y - 74, "text-anchor": "middle", fill: "#8d9aa5", "font-size": 15, "font-weight": 600 }, g));
    }
    // scale bar + north arrow + note
    const km = 1000 * PX_PER_M;
    L.bg.append(svg("rect", { x: 24, y: H - 34, width: km, height: 5, fill: "#9c9c9c" }));
    L.bg.append(svg("text", { x: 24, y: H - 42, fill: "#9c9c9c", "font-size": 12 }, "1 km"));
    L.bg.append(svg("path", { d: `M ${W - 36} 46 l 10 -26 l 10 26 l -10 -7 z`, fill: "#9c9c9c" }));
    L.bg.append(svg("text", { x: W - 26, y: 64, fill: "#9c9c9c", "font-size": 12, "text-anchor": "middle" }, "N"));
    L.bg.append(svg("text", { x: W - 16, y: H - 14, fill: "#666", "font-size": 11, "text-anchor": "end" },
      "Manchester, schematic. No map tiles: works offline. Positions are real coordinates."));
  }

  function drawPins() {
    L.pins.textContent = ""; L.route.textContent = "";
    // Pins shown are those known to the selected device (what that person's map would show), or to anyone.
    for (const m of S.messages) {
      if (m.lat === undefined) continue;
      const holders = known[m.mid] || m.known_by;
      if (selected ? !holders.includes(selected) : !holders.length) continue;
      const [x, y] = xy([m.lat, m.lon]);
      const g = svg("g", { transform: `translate(${x},${y})` });
      const sos = m.type === "sos";
      g.append(svg("rect", { x: -11, y: -11, width: 22, height: 22, rx: 5, fill: sos ? "#dc3c3d" : "#1d2a3a",
        stroke: sos ? "#fff" : "#338ced", "stroke-width": 1.5 }));
      g.append(svg("text", { y: 4, "text-anchor": "middle", "font-size": sos ? 8 : 12, "font-weight": 700, fill: "#fff" },
        PIN[m.kind] || "•"));
      g.append(svg("title", {}, m.label));
      L.pins.append(g);
    }
    if (route && selected && pos[selected]) {
      const [x1, y1] = xy(pos[selected]), [x2, y2] = xy([route.lat, route.lon]);
      L.route.append(svg("line", { x1, y1, x2, y2, stroke: "#fbb315", "stroke-width": 2.5, "stroke-dasharray": "7 5" }));
      L.route.append(svg("text", { x: (x1 + x2) / 2, y: (y1 + y2) / 2 - 8, "text-anchor": "middle", "font-size": 12,
        "font-weight": 700, fill: "#fbb315", stroke: "#161a1d", "stroke-width": 3, "paint-order": "stroke" }, route.nav));
    }
  }

  function drawStatic() {
    drawPins();
    L.range.textContent = ""; L.links.textContent = ""; L.nodes.textContent = "";
    const r = S.range_m * PX_PER_M;
    for (const n of S.nodes) {
      const [x, y] = xy(pos[n.name]);
      if (n.role === "mule" || n.name === selected) {
        L.range.append(svg("circle", { cx: x, cy: y, r, fill: n.role === "mule" ? "#00a888" : "#338ced",
          "fill-opacity": 0.07, stroke: n.role === "mule" ? "#00a888" : "#338ced", "stroke-opacity": 0.4, "stroke-dasharray": "4 4" }));
      }
    }
    for (const [a, b] of links) {
      const [x1, y1] = xy(pos[a]), [x2, y2] = xy(pos[b]);
      L.links.append(svg("line", { x1, y1, x2, y2, stroke: "#4b5862", "stroke-width": 1.5 }));
    }
    for (const n of S.nodes) {
      const [x, y] = xy(pos[n.name]);
      const g = svg("g", { class: "node", transform: `translate(${x},${y})`, tabindex: 0, role: "button",
        "aria-label": `${n.name}, ${roleLabel(n.role)}` });
      g.dataset.name = n.name;
      if (n.name === selected) g.append(svg("circle", { r: 17, fill: "none", stroke: "#338ced", "stroke-width": 2 }));
      g.append(svg("circle", { r: 11, fill: ROLE[n.role], stroke: "#121212", "stroke-width": 2 }));
      g.append(svg("text", { y: 4, "text-anchor": "middle", "font-size": 11, "font-weight": 700, fill: "#121212" },
        n.role === "mule" ? "🚲" : n.role === "malicious" ? "!" : n.name[0].toUpperCase()));
      const count = Object.values(known).filter(k => k.includes(n.name)).length;
      g.append(svg("text", { y: 27, "text-anchor": "middle", "font-size": 12, fill: "#efefef" }, n.name + (count ? ` ✉${count}` : "")));
      L.nodes.append(g);
    }
  }
  const roleLabel = r => ({ mule: "data mule (volunteer with a phone)", malicious: "malicious node", civilian: "resident" })[r];

  function legend() {
    const lg = $("#mx-legend");
    lg.textContent = "";
    const item = (c, t, sq) => { const i = el("i"); i.style.background = c; if (sq) i.style.borderRadius = "2px"; return add(el("span"), i, document.createTextNode(t)); };
    add(lg, item(ROLE.civilian, "resident"), item(ROLE.mule, "data mule"), item(ROLE.malicious, "Mallory (attacker)"),
      item(COL.post, "public post / map pin", 1), item(COL.sos, "SOS", 1), item(COL.dm, "encrypted private message", 1),
      item(COL.bad, "forged / altered (rejected)", 1));
  }

  // --------------------------------------------------------------- animation
  function packet(f, dur) {
    if (!pos[f.src] || !pos[f.dst]) return;
    const [x1, y1] = xy(pos[f.src]), [x2, y2] = xy(pos[f.dst]);
    const c = f.malicious ? COL.bad : COL[f.t] || COL.post;
    const dot = svg("circle", { r: f.t === "sos" ? 6 : 5, fill: c, stroke: "#121212", "stroke-width": 1.5 });
    L.packets.append(dot);
    animate(dur, k => {
      const e = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
      dot.setAttribute("cx", x1 + (x2 - x1) * e);
      dot.setAttribute("cy", y1 + (y2 - y1) * e);
    }).then(() => dot.remove());
  }

  function effect(ev) {
    const p = pos[ev.node];
    if (!p) return;
    const [x, y] = xy(p);
    const colour = ev.kind === "rejected" ? COL.bad : ev.kind === "sos" ? COL.sos : COL.dm;
    const ring = svg("circle", { cx: x, cy: y, r: 12, fill: "none", stroke: colour, "stroke-width": 3 });
    const txt = svg("text", { x, y: y - 22, "text-anchor": "middle", "font-size": 12, "font-weight": 700, fill: colour },
      ev.kind === "rejected" ? "✗ rejected" : ev.kind === "sos" ? "SOS received" : "🔓 decrypted");
    L.fx.append(ring, txt);
    animate(1400, k => {
      ring.setAttribute("r", 12 + 26 * k);
      ring.setAttribute("stroke-opacity", 1 - k);
      if (k > 0.6) txt.setAttribute("opacity", (1 - k) / 0.4);
    }).then(() => { ring.remove(); txt.remove(); });
    log(ev.kind, `${ev.node}: ${ev.text}`);
  }

  function log(kind, text) {
    const li = el("li", kind, `${clock()}  ${text}`);
    $("#mx-log").prepend(li);
  }
  const clock = () => {
    if (!S) return "";
    const mins = Math.round((S.now - 1_800_000_000) / 60);
    return `T+${String(Math.floor(mins / 60)).padStart(1, "0")}:${String(mins % 60).padStart(2, "0")}`;
  };

  async function moveTo(target, dur) {
    const from = { ...pos };
    await animate(dur, k => {
      for (const n of Object.keys(target)) {
        const a = from[n] || target[n], b = target[n];
        pos[n] = [a[0] + (b[0] - a[0]) * k, a[1] + (b[1] - a[1]) * k];
      }
      drawStatic();
    });
  }

  async function play(timeline) {
    for (const tick of timeline) {
      const moving = Object.keys(tick.positions).some(n => {
        const a = pos[n], b = tick.positions[n];
        return !a || Math.abs(a[0] - b[0]) + Math.abs(a[1] - b[1]) > 1e-7;
      });
      if (moving) await moveTo(tick.positions, 260);
      links = tick.links;
      S.now = tick.now;
      $("#mx-clock").textContent = `${clock()} · ${tick.control_frames} sync frames, ${(tick.bytes / 1024).toFixed(1)} kB on air`;
      drawStatic();
      const seen = new Set();
      const frames = tick.frames.filter(f => { const k = f.src + f.dst + f.mid; if (seen.has(k)) return false; seen.add(k); return true; });
      const dur = 650;
      frames.forEach(f => packet(f, dur));
      if (frames.length) await sleep(dur * 0.85);
      known = tick.known;
      tick.events.forEach(effect);
      drawStatic();
      matrix();
      if (frames.length || tick.events.length) await sleep(180);
    }
  }

  // ------------------------------------------------------------------ panels
  function matrix() {
    const box = $("#mx-matrix");
    box.textContent = "";
    if (!S.messages.length) { box.append(el("p", "mute", "No messages yet.")); return; }
    const t = el("table");
    const hr = add(el("tr"), el("th"));
    for (const n of S.nodes) hr.append(el("th", "rot", n.name));
    t.append(hr);
    for (const m of S.messages) {
      const tr = add(el("tr"), el("td", "lbl", m.label));
      tr.firstChild.title = m.label;
      const has = known[m.mid] || m.known_by;
      for (const n of S.nodes) {
        const cell = el("span", has.includes(n.name) ? "has" : "not");
        if (has.includes(n.name)) cell.style.background = COL[m.type] || COL.post;
        cell.title = `${n.name} ${has.includes(n.name) ? "has" : "does not have"} “${m.label}”`;
        tr.append(add(el("td"), cell));
      }
      t.append(tr);
    }
    box.append(t);
    const total = S.messages.length * S.nodes.length;
    const got = S.messages.reduce((a, m) => a + (known[m.mid] || m.known_by).length, 0);
    box.append(el("small", null, `${got}/${total} deliveries · ${S.frames_total} radio frames so far`));
  }

  async function inspect(name) {
    if (selected !== name) route = null;
    selected = name;
    drawStatic();
    const d = await api("/api/mesh/inspect?name=" + encodeURIComponent(name));
    const box = $("#mx-inspect");
    box.textContent = "";
    add(box, el("h3", null, `${name}'s device`), el("small", null, `${roleLabel(d.role)} · id ${d.id.slice(0, 12)}… · can hear: ${d.neighbours.join(", ") || "nobody"}`));
    const st = d.stats;
    box.append(el("div", "mute", `accepted ${st.accepted || 0} · duplicates ignored ${st.duplicates || 0} · rejected ${st.rejected || 0}`));
    if (!d.items.length) box.append(el("p", "mute", "Holds no messages yet."));
    for (const it of d.items) {
      const c = el("div", "item " + it.type);
      add(c, el("b", null, it.label), el("small", null, ` · from ${it.from} · ${it.hops} relay(s) · signature ${it.signature} · ${it.bytes} bytes`));
      if (it.type === "dm") {
        const mine = it.to === name;
        c.append(el("div", "lock " + (it.readable ? "yes" : "no"),
          it.readable ? `🔓 Decrypted with ${name}'s private key` : mine ? "🔒" : `🔒 Carrying it for ${it.to}, cannot read it`));
        c.append(el("div", it.readable ? null : "mute", it.text));
        c.append(el("div", "ct", "ciphertext: " + it.ciphertext + "…"));
        if (it.relay_sees) c.append(el("div", "mute", "What any relay learns: " + it.relay_sees));
      } else {
        c.append(el("div", null, it.text));
        if (it.nav) {
          const b = el("button", "nav", "🧭 " + it.nav + "  · show route");
          b.addEventListener("click", () => { route = { lat: it.lat, lon: it.lon, nav: it.nav.split(",")[0] }; drawStatic(); });
          c.append(b);
        }
      }
      box.append(c);
    }
  }

  function fillSelects() {
    const from = $("#mx-from"), to = $("#mx-to");
    from.textContent = ""; to.textContent = "";
    for (const n of S.nodes) {
      from.append(el("option", null, n.name)); from.lastChild.value = n.name;
      to.append(el("option", null, n.name)); to.lastChild.value = n.name;
    }
    to.value = "chloe";
  }

  // ---------------------------------------------------------------- controls
  async function run(fn) {
    if (busy) return;
    busy = true;
    document.querySelectorAll("#mesh .controls button, #mx-send").forEach(b => b.disabled = true);
    try { await fn(); } catch (e) { log("rejected", "error: " + e.message); }
    busy = false;
    document.querySelectorAll("#mesh .controls button, #mx-send").forEach(b => b.disabled = false);
    if (S && S.scene >= S.scenes) $("#mx-next").disabled = true;
  }

  function setScene() {
    $("#mx-no").textContent = `${S.scene}/${S.scenes}`;
    $("#mx-title").textContent = S.title;
    $("#mx-caption").textContent = S.caption;
  }

  // A transient network error must never strand a live demo: ask the server where it is, then either
  // retry the step (it never ran) or redraw from the server's state (it ran, but the reply was lost).
  async function postNext() {
    try { return await api("/api/mesh/next", {}); }
    catch (e) {
      if (!(e instanceof TypeError)) throw e; // server-side errors are real; only retry network failures
      await sleep(300);
      const st = await api("/api/mesh/state");
      if (st.scene === S.scene) return await api("/api/mesh/next", {});
      const tick = { now: st.now, positions: Object.fromEntries(st.nodes.map(n => [n.name, [n.lat, n.lon]])),
        links: st.links, frames: [], control_frames: 0, bytes: 0, events: [],
        known: Object.fromEntries(st.messages.map(m => [m.mid, m.known_by])) };
      return { ...st, timeline: [tick], done: st.scene >= st.scenes };
    }
  }

  async function next() {
    const d = await postNext();
    S = { ...d, now: S.now };
    setScene();
    if (d.scene === 4) log("rejected", "Mallory injects a forged post (claims to be Alice) and an altered copy of Ben's post");
    await play(d.timeline);
    S = d;
    matrix();
    if (d.scene === 3) await inspect("cal");
    if (d.scene === 8) {
      await inspect("dev");          // the relay: carried the message, cannot read it
      log("dm", "dev carried the private message but cannot decrypt it; chloe can");
      await sleep(4500);
      await inspect("chloe");        // the recipient: plaintext + route to the meeting point
      const meet = S.messages.find(m => m.kind === "meet");
      const it = meet && (await api("/api/mesh/inspect?name=chloe")).items.find(i => i.mid === meet.mid);
      if (it) { route = { lat: it.lat, lon: it.lon, nav: it.nav.split(",")[0] }; drawStatic(); }
    }
    else if (selected) await inspect(selected);
  }

  async function reset() {
    S = await api("/api/mesh/reset", {});
    pos = Object.fromEntries(S.nodes.map(n => [n.name, [n.lat, n.lon]]));
    links = S.links; known = {}; selected = null; route = null;
    $("#mx-log").textContent = "";
    $("#mx-inspect").textContent = "";
    add($("#mx-inspect"), el("h3", null, "Inspect a device"), el("p", "mute", "Click a person on the map."));
    buildMap(); drawStatic(); matrix(); setScene(); fillSelects(); legend();
    $("#mx-clock").textContent = "";
    $("#mx-next").disabled = false;
  }

  $("#mx-next").addEventListener("click", () => run(next));
  $("#mx-play").addEventListener("click", () => run(async () => {
    while (S.scene < S.scenes) { await next(); await sleep(1400); }
  }));
  $("#mx-reset").addEventListener("click", () => run(reset));
  $("#mx-attack").addEventListener("click", () => run(async () => {
    log("rejected", "Mallory injects a forged post and an altered copy of a genuine one");
    const d = await api("/api/mesh/send", { from: "mallory", kind: "attack" });
    await play(d.timeline); S = d; matrix();
  }));
  $("#mx-kind").addEventListener("change", e => $("#mx-to").classList.toggle("hidden", e.target.value !== "dm"));
  $("#mx-send").addEventListener("click", () => run(async () => {
    const body = { from: $("#mx-from").value, kind: $("#mx-kind").value, text: $("#mx-text").value, to: $("#mx-to").value };
    const d = await api("/api/mesh/send", body);
    log(body.kind === "sos" ? "sos" : body.kind === "dm" ? "dm" : "", `${body.from} sent a ${body.kind === "dm" ? "private message to " + body.to : body.kind}`);
    await play(d.timeline); S = d; matrix();
    $("#mx-text").value = "";
  }));

  // drag to move (pointer events: mouse, pen and touch)
  let drag = null;
  const toSvg = e => { const r = map.getBoundingClientRect(); return [(e.clientX - r.left) / r.width * W, (e.clientY - r.top) / r.height * H]; };
  map.addEventListener("pointerdown", e => {
    const g = e.target.closest(".node");
    if (!g || busy) return;
    drag = { name: g.dataset.name, moved: false };
    map.setPointerCapture(e.pointerId);
  });
  map.addEventListener("pointermove", e => {
    if (!drag) return;
    const [x, y] = toSvg(e);
    pos[drag.name] = ll(Math.max(10, Math.min(W - 10, x)), Math.max(10, Math.min(H - 10, y)));
    drag.moved = true;
    drawStatic();
  });
  map.addEventListener("pointerup", () => {
    if (!drag) return;
    const { name, moved } = drag;
    drag = null;
    if (!moved) { inspect(name); return; }
    run(async () => {
      const [lat, lon] = pos[name];
      const d = await api("/api/mesh/move", { name, lat, lon });
      log("", `${name} moved; now in range of ${d.links.filter(l => l.includes(name)).length} device(s)`);
      await play(d.timeline); S = d; matrix();
      if (selected) await inspect(selected);
    });
  });
  map.addEventListener("keydown", e => {
    const g = e.target.closest && e.target.closest(".node");
    if (g && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); inspect(g.dataset.name); }
  });

  window.addEventListener("tab", e => { if (e.detail === "mesh" && !started) { started = true; run(reset); } });
  if (location.hash === "#mesh") { started = true; run(reset); }
})();
