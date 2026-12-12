"use strict";
// TruthLens: visual provenance chain + plain-language manipulation highlighter.
(() => {
  const STATUS = {
    VERIFIED: ["good", "Verified"], UNTRUSTED: ["warning", "Unknown signer"], UNSIGNED: ["warning", "Unsigned"],
    TAMPERED: ["critical", "Altered"], INVALID: ["critical", "Forged manifest"], BROKEN: ["critical", "Broken history"],
  };
  const HEADLINE = {
    VERIFIED: "You can trust where this came from.",
    UNTRUSTED: "Signed, but not by anyone you trust.",
    UNSIGNED: "Nobody vouches for this file.",
    TAMPERED: "This picture was changed after it was signed.",
    INVALID: "The signed information was rewritten.",
    BROKEN: "Its claimed history leads nowhere.",
  };
  const ORDER = ["UNSIGNED", "INVALID", "TAMPERED", "UNTRUSTED"]; // the order checks are applied

  let trusted = [];

  async function loadScenarios() {
    const d = await api("/api/truth/demo?s=genuine");
    const box = $("#tl-scenarios");
    for (const [k, title] of Object.entries(d.scenarios)) {
      const b = el("button", null, title);
      b.dataset.s = k;
      b.addEventListener("click", () => show(k));
      box.append(b);
    }
    render(d);
  }

  async function show(k) { render(await api("/api/truth/demo?s=" + encodeURIComponent(k))); }

  function checksFor(step) {
    // Which of the four checks passed, derived from where verification stopped.
    const failedAt = ORDER.indexOf(step.status); // -1 = VERIFIED
    const names = ["Has a provenance manifest", "Signature matches the manifest", "Picture matches its signed fingerprint",
      "Signer is a key you trust"];
    return names.map((n, i) => {
      if (failedAt === -1) return [n, "ok"];
      if (i < failedAt) return [n, "ok"];
      if (i === failedAt) return [n, "no"];
      return [n, "na"];
    });
  }

  function render(d) {
    document.querySelectorAll("#tl-scenarios button").forEach(b => b.classList.toggle("on", b.dataset.s === d.scenario));
    trusted = d.trusted;
    const root = $("#tl-chain");
    root.textContent = "";
    const [st, label] = STATUS[d.status];
    const head = el("section", "card");
    add(head, add(el("div", "chain-head"), badge(st, label), el("b", null, HEADLINE[d.status])), el("p", null, d.story));
    root.append(head);

    const chain = el("div", "chain");
    d.steps.forEach((s, i) => {
      if (i > 0) chain.append(add(el("div", "arrow"), el("b", null, "←"), el("span", null, "derived from")));
      chain.append(stepCard(s, i === d.steps.length - 1));
    });
    if (d.steps.length && d.steps[d.steps.length - 1].parent_found === false) {
      chain.append(add(el("div", "arrow"), el("b", null, "←"), el("span", null, "derived from")));
      const ghost = el("div", "step BROKEN");
      add(ghost, badge("critical", "Missing"), el("p", null, "The manifest says this was made from a file with "
        + "fingerprint " + d.steps[d.steps.length - 1].parent.slice(0, 16) + "…, but no such original exists. "
        + "The history was invented."));
      chain.append(ghost);
    }
    root.append(chain);

    // identity vs facts
    const p = el("section", "card proves");
    const yes = add(el("div"), el("h3", null, "What a signature proves"));
    const ul1 = el("ul");
    ["WHO published it: the holder of a specific key.", "That the file is byte-for-byte what they signed.",
      "WHICH earlier file it was made from."].forEach(t => ul1.append(el("li", null, t)));
    const no = add(el("div"), el("h3", null, "What it does not prove"));
    const ul2 = el("ul");
    ["That the claims are true: “location” or “not AI-generated” are the signer's word, now on record and attributable.",
      "That a familiar name is the real organisation: compare the fingerprint with one you got from them directly."]
      .forEach(t => ul2.append(el("li", null, t)));
    add(p, add(yes, ul1), add(no, ul2));
    root.append(p);

    const tk = el("section", "card");
    tk.append(el("h3", null, "Keys you trust (your trust store)"));
    for (const t of trusted) tk.append(add(el("div", "kv"), el("span", null, t.name), el("span", "fp", t.fingerprint)));
    root.append(tk);
  }

  function stepCard(s, isOriginal) {
    const [st, label] = STATUS[s.status];
    const c = el("div", "step " + s.status);
    add(c, add(el("div", "chain-head"), badge(st, label), el("b", null, s.name)));
    const img = el("img");
    img.src = s.image; // data: URL of an SVG we generated; <img> never runs scripts
    img.alt = s.name;
    c.append(img);
    const ul = el("ul", "checks");
    for (const [n, r] of checksFor(s)) ul.append(el("li", r, n));
    if (s.parent) ul.append(el("li", s.parent_found ? "ok" : "no",
      s.parent_found ? "Links to the file it was edited from" : "Claimed source file not found"));
    else if (s.status !== "UNSIGNED") ul.append(el("li", "na", isOriginal ? "Original capture (no earlier file)" : "No source declared"));
    c.append(ul);
    if (s.status !== "UNSIGNED") {
      const trustedFp = trusted.find(t => t.name === s.publisher);
      const impostor = trustedFp && s.fingerprint !== trustedFp.fingerprint;
      const kv = el("div", "kv");
      add(kv, el("span", null, "Signed as"), el("span", null, s.publisher || "?"),
        el("span", null, "Key fingerprint"), el("span", "fp" + (impostor ? " bad" : ""), s.fingerprint || "?"));
      if (impostor) add(kv, el("span", null, "Real key"), el("span", "fp", trustedFp.fingerprint));
      if (s.sha256_signed && s.sha256_signed !== s.sha256_actual) {
        add(kv, el("span", null, "Signed hash"), el("span", "fp", s.sha256_signed.slice(0, 24) + "…"),
          el("span", null, "Actual hash"), el("span", "fp bad", s.sha256_actual.slice(0, 24) + "…"));
      }
      c.append(kv);
      if (impostor) c.append(el("p", "err", "Same name, different key: this is an impersonator."));
      const cl = el("div", "claims");
      cl.append(el("small", null, "Claims (the signer's word, not checked facts)"));
      for (const [k, v] of Object.entries(s.claims || {})) cl.append(add(el("div"), el("b", null, k.replace(/_/g, " ") + ": "), document.createTextNode(v)));
      c.append(cl);
    }
    c.append(el("p", "mute", s.message));
    return c;
  }

  // ------------------------------------------------------------------ text check
  const TECHNIQUE = {
    sensational: "Clickbait words grab attention so you share before you think.",
    conspiracy: "“They don't want you to know” can never be disproved: missing evidence becomes “proof”.",
    "share-pressure": "Rushing you to share stops you checking. Real news is not deleted in an hour.",
    absolute: "Real evidence is rarely “100%”. Over-certainty is a sales tactic.",
    "anonymous-authority": "“Experts say” or “a friend who works at…” cannot be checked. Who, exactly?",
    "clickbait-headline": "The headline is written to make you click, not to tell you what happened.",
    fear: "Fear and anger switch off careful thinking, and make people share.",
  };

  async function loadArticles() {
    const g = $("#tl-gallery");
    const { articles } = await api("/api/samples");
    for (const name of articles) {
      const b = el("button", null, name.replace(/_/g, " ").replace(".txt", ""));
      b.addEventListener("click", async () => {
        g.querySelectorAll("button").forEach(x => x.classList.toggle("on", x === b));
        $("#tl-text").value = (await api(`/api/sample?kind=articles&name=${encodeURIComponent(name)}`)).text;
        check();
      });
      g.append(b);
    }
  }

  async function check() {
    const d = await api("/api/truth", { text: $("#tl-text").value, url: $("#tl-url").value });
    renderText(d);
  }

  // ------------------------------------------------------------- any file
  const MEDIA_INFO = {
    "ai_generated_flood.png": "AI image with its labels intact",
    "edited_street_photo.jpg": "edited camera photo",
    "screenshot_no_metadata.png": "screenshot, metadata stripped",
  };
  async function loadMedia() {
    const g = $("#tl-media");
    const { media } = await api("/api/samples");
    for (const name of media || []) {
      const b = add(el("button"), el("b", null, MEDIA_INFO[name] || name), el("small", null, name));
      b.addEventListener("click", async () => {
        const s = await api(`/api/sample?kind=media&name=${encodeURIComponent(name)}`);
        checkFile(name, s.b64);
      });
      g.append(b);
    }
  }
  function readFile(f) {
    if (f.size > 30 * 1024 * 1024) { $("#tl-out").textContent = "File too large for the demo (30 MB max)."; return; }
    const r = new FileReader();
    r.onload = () => checkFile(f.name, String(r.result).split(",", 2)[1] || "");
    r.readAsDataURL(f);
  }
  async function checkFile(name, b64) {
    const out = $("#tl-out");
    out.textContent = "";
    out.append(el("p", "mute", "Checking " + name + "…"));
    let d;
    try { d = await api("/api/truth/file", { name, b64 }); } catch (e) { out.textContent = ""; out.append(el("p", "err", e.message)); return; }
    if (d.mode === "text") { $("#tl-text").value = d.text; renderText(d); out.scrollIntoView({ behavior: "smooth" }); return; }
    renderMedia(d, name, b64);
  }
  function renderMedia(d, name, b64) {
    const out = $("#tl-out");
    out.textContent = "";
    const st = d.score >= 35 ? "critical" : d.score >= 18 ? "warning" : "good";
    const card = el("section", "card");
    add(card, add(el("div", "chain-head"), badge(st, d.verdict), el("b", null, name), el("small", null, d.meta.kind)));
    const grid = el("div", "media-grid");
    const left = el("div");
    if (/image/.test(d.meta.kind) && !/SVG/.test(d.meta.kind)) {
      const img = el("img", "preview");
      img.src = `data:image/${d.meta.kind.split(" ")[0].toLowerCase()};base64,${b64}`;
      img.alt = name;
      left.append(img);
    } else left.append(el("p", "mute", "(no preview for this file type; nothing is decoded or played)"));
    const kv = el("div", "kv");
    add(kv, el("span", null, "Size"), el("span", null, `${(d.meta.size / 1024).toFixed(1)} kB`),
      el("span", null, "SHA-256"), el("span", "fp small", d.meta.sha256));
    for (const [k, v] of Object.entries(d.meta.exif || {})) add(kv, el("span", null, k), el("span", null, String(v)));
    left.append(kv);
    const right = el("div");
    right.append(el("h3", null, "What the file says about itself"));
    for (const f of d.findings) {
      const r = el("div", "finding " + f.severity);
      add(r, el("div", "t", f.title), el("div", null, f.explanation));
      if (f.evidence) r.append(el("small", null, "Evidence: " + f.evidence));
      right.append(r);
    }
    right.append(el("h3", null, "What to do next"));
    const ol = el("ol", "steps");
    for (const q of d.meta.next_steps) ol.append(el("li", null, q));
    right.append(ol);
    add(grid, left, right);
    card.append(grid);
    card.append(el("p", "conf", "Confidence: an AI label or generator settings in the file are strong evidence, "
      + "but every clue here can be removed or forged. A file with no clues is not thereby genuine: social networks "
      + "strip metadata. Only a signature from a publisher you trust (below) proves origin."));
    out.append(card);
    out.scrollIntoView({ behavior: "smooth", block: "start" });
  }
  const drop = $("#tl-drop");
  $("#tl-file").addEventListener("change", e => e.target.files[0] && readFile(e.target.files[0]));
  drop.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("#tl-file").click(); } });
  ["dragenter", "dragover"].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach(t => drop.addEventListener(t, e => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", e => e.dataTransfer.files[0] && readFile(e.dataTransfer.files[0]));
  // dropping anywhere else on the tab should not navigate away
  window.addEventListener("dragover", e => e.preventDefault());
  window.addEventListener("drop", e => e.preventDefault());

  function renderText(d) {
    const out = $("#tl-out");
    out.textContent = "";
    const st = d.score >= 50 ? "critical" : d.score >= 20 ? "warning" : "good";
    const card = el("section", "card");
    add(card, add(el("div", "chain-head"), badge(st, d.verdict), el("small", null, `manipulation score ${d.score}/100`)));
    card.append(el("p", "conf", "Confidence: on 15,883 held-out news and clickbait headlines this detector is right 94% of the "
      + "times it flags something and catches 77% of clickbait (benchmarks/truthlens). It measures persuasion "
      + "technique, not truth: on fact-checked political claims its score is no better than chance, so a clean result "
      + "does not mean true."));
    const body = el("div", "mail-body");
    const titles = Object.fromEntries(d.findings.map(f => [f.check, f.title]));
    highlight(body, d.text || $("#tl-text").value, d.meta.spans || [], titles);
    card.append(body);
    out.append(card);
    const two = el("div", "two");
    const why = add(el("section", "card"), el("h3", null, "Tricks found, in plain words"));
    if (!d.findings.length) why.append(el("p", null, "No common manipulation techniques found. That does not make it true: check the source."));
    for (const f of d.findings) {
      const r = el("div", "finding " + f.severity);
      add(r, el("div", "t", f.title), el("div", null, TECHNIQUE[f.check] || f.explanation));
      if (f.evidence) r.append(el("small", null, "Found: " + f.evidence));
      why.append(r);
    }
    const ask = add(el("section", "card"), el("h3", null, "Before you share, ask:"));
    const ol = el("ol", "steps");
    for (const q of d.meta.checklist) ol.append(el("li", null, q));
    ask.append(ol);
    add(two, why, ask);
    out.append(two);
  }

  $("#tl-go").addEventListener("click", check);
  loadScenarios();
  loadArticles();
  loadMedia();
})();
