"use strict";
// DarkMesh Live: drives a real node on this device (spyhack/darkmesh/live.py). The server does all networking and
// crypto; this file polls its state once a second and draws it. All text goes in with textContent.
(() => {
  let S = null, timer = null, busy = false, lastChat = "", noPeerSince = null;
  const KIND_ICON = { post: "", dm: "🔒 ", sos: "🆘 " };
  const time = t => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

  async function call(path, body) {
    if (busy) return false;
    busy = true;
    try { draw(await api(path, body)); return true; }
    catch (e) { flash(e.message); return false; }
    finally { busy = false; }
  }
  function flash(msg) {
    const m = S && S.running ? $("#lv-status") : $("#lv-joinmsg");
    const e = el("div", "lv-err", msg);
    m.prepend(e);
    setTimeout(() => e.remove(), 6000);
  }

  function draw(st) {
    S = st;
    $("#lv-join").classList.toggle("hidden", st.running);
    $("#lv-main").classList.toggle("hidden", !st.running);
    $("#lv-fw").textContent = st.firewall;
    if (!st.running) {
      if (!$("#lv-name").value && st.suggested_name) $("#lv-name").value = st.suggested_name;
      return;
    }
    // status banner
    const live = st.peers.filter(p => p.in_range);
    const s = $("#lv-status");
    s.textContent = "";
    s.className = "lv-status " + (live.length ? "ok" : "wait");
    add(s, el("div", "lv-me", `You are ${st.me.name}`), el("small", "", `device ID ${st.me.short}… · UDP ${st.port}`));
    add(s, el("div", "lv-link", live.length
      ? `● Linked directly to ${live.map(p => `${p.name}${p.ip ? " (" + p.ip + ")" : ""}`).join(", ")}. No internet, no server.`
      : "○ Looking for other devices on the local link…"));
    if (live.length) noPeerSince = null; else if (noPeerSince === null) noPeerSince = Date.now();
    $("#lv-help").classList.toggle("hidden", !(noPeerSince && Date.now() - noPeerSince > 15000));

    // peers
    const pe = $("#lv-peers");
    pe.textContent = "";
    if (!st.peers.length) pe.append(el("p", "mute", "None yet. Join from the other laptop too."));
    for (const p of st.peers) {
      const r = add(el("div", "lv-peer " + (p.in_range ? "on" : "off")),
        el("b", "", p.name), el("span", "mute", ` ${p.id}…`),
        el("div", "mute", p.in_range ? `in range · ${p.ip} · heard ${p.heard_s}s ago`
          : p.heard_s === null ? "known (message relayed or stored)" : `out of range · last heard ${Math.round(p.heard_s)}s ago`));
      pe.append(r);
    }
    // DM recipients
    const to = $("#lv-to"), keep = to.value;
    to.textContent = "";
    for (const p of st.peers) to.append(add(el("option", "", p.name), null));
    if ([...to.options].some(o => o.value === keep)) to.value = keep;

    // chat (only redraw if it changed, so text selection isn't lost)
    const sig = JSON.stringify(st.messages);
    if (sig !== lastChat) {
      lastChat = sig;
      const c = $("#lv-chat");
      c.textContent = "";
      if (!st.messages.length) c.append(el("li", "mute", "No messages yet. Say hello!"));
      for (const m of st.messages) {
        const li = el("li", `${m.mine ? "mine" : "theirs"} ${m.t}`);
        add(li, el("div", "who", `${m.mine ? "You" : m.name} · ${time(m.ts)}${m.mine ? "" : m.hops ? ` · via ${m.hops} relay(s)` : " · direct"}`),
          el("div", "txt", (KIND_ICON[m.t] || "") + m.text));
        c.append(li);
      }
      c.scrollTop = c.scrollHeight;
    }
    // network
    const n = $("#lv-net");
    n.textContent = "";
    const ifs = st.interfaces.length ? st.interfaces : [];
    const tbl = el("table", "lv-ifs");
    for (const i of ifs) {
      tbl.append(add(el("tr"), el("td", "", i.name || "adapter"), el("td", "mono", `${i.ip}/${i.prefix}`)));
    }
    if (ifs.length) n.append(tbl); else n.append(el("p", "mute", "No network adapter is up. Join the hotspot or plug in the cable."));
    n.append(el("p", "mute", `Sending to: ${st.targets.join(", ")}`));
    // stats
    const k = st.stats, sx = $("#lv-stats");
    sx.textContent = "";
    for (const [label, v] of [["frames received", k.frames_in], ["frames sent", k.frames_out], ["messages accepted", k.accepted || 0],
      ["rejected (bad signature)", k.rejected || 0], ["duplicates dropped", k.duplicates || 0], ["stored for others", k.stored]]) {
      sx.append(add(el("div"), el("b", "", v ?? 0), el("small", "", label)));
    }
    // log
    const lg = $("#lv-log");
    lg.textContent = "";
    for (const e of [...st.events].reverse()) lg.append(el("li", e.kind, `${time(e.ts)}  ${e.text}`));
  }

  function poll() {
    clearTimeout(timer);
    if (!$("#live").classList.contains("on")) return;
    (busy ? Promise.resolve() : api("/api/live/state").then(draw).catch(() => {}))
      .finally(() => { timer = setTimeout(poll, 1000); });
  }

  const send = () => {
    const text = $("#lv-text").value;
    const kind = $("#lv-kind").value;
    call("/api/live/send", { kind, text, to: $("#lv-to").value }).then(ok => { if (ok) $("#lv-text").value = ""; });
  };
  $("#lv-start").addEventListener("click", () => {
    $("#lv-start").textContent = "Joining…";
    call("/api/live/start", { name: $("#lv-name").value }).finally(() => { $("#lv-start").textContent = "Join the mesh"; });
  });
  $("#lv-name").addEventListener("keydown", e => { if (e.key === "Enter") $("#lv-start").click(); });
  $("#lv-send").addEventListener("click", send);
  $("#lv-text").addEventListener("keydown", e => { if (e.key === "Enter") send(); });
  $("#lv-kind").addEventListener("change", e => $("#lv-to").classList.toggle("hidden", e.target.value !== "dm"));
  $("#lv-addpeer").addEventListener("click", () => call("/api/live/peer", { ip: $("#lv-peerip").value }));
  $("#lv-forge").addEventListener("click", () => call("/api/live/forge", {}));
  $("#lv-reset").addEventListener("click", () => {
    if (confirm("Delete the message history on this device? (Do it on both laptops before presenting.)")) call("/api/live/reset", {});
  });
  $("#lv-leave").addEventListener("click", () => {
    call("/api/live/leave", {}).then(ok => { if (ok) { $("#lv-name").value = ""; $("#lv-name").focus(); } });
  });
  window.addEventListener("tab", e => { if (e.detail === "live") poll(); });
})();
