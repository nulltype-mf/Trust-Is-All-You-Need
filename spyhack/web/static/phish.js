"use strict";
// PhishGuard dashboard: the email (as plain text) with evidence highlighted, where links really go,
// a score breakdown that adds up to the verdict, and the NCSC reporting workflow.
(() => {
  const SAMPLE_INFO = {
    "01_paypal_lookalike.eml": ["Lookalike PayPal", "paypa1.com, fake login link"],
    "02_hmrc_refund_attachment.eml": ["HMRC tax refund", "dangerous attachment"],
    "03_ceo_gift_cards.eml": ["Boss wants gift cards", "no links at all"],
    "04_legit_gov_uk.eml": ["GOV.UK passport update", "legitimate"],
    "05_microsoft_idn.eml": ["Microsoft 365", "foreign-letter domain"],
    "06_it_admin_password.eml": ["“Your IT desk”", "pretends to be your own company"],
    "07_legit_mailing_list.eml": ["Cycling club list", "legitimate"],
  };
  const FAMILY = {
    sender: "Who sent it", links: "Where the links go", attachments: "Attachments",
    language: "What it says", context: "Context",
  };
  const familyOf = c => c.startsWith("lang-") ? "language"
    : ["risky-attachment", "macro-attachment", "archive-attachment", "double-extension", "rtlo"].includes(c) ? "attachments"
    : ["ip-link", "userinfo-link", "shortener", "risky-tld", "punycode-link", "link-lookalike", "link-mismatch",
       "http-login", "script-link", "embedded-form"].includes(c) ? "links"
    : c === "brand-context" ? "context" : "sender";

  const out = $("#ph-out");

  async function loadGallery() {
    const g = $("#ph-gallery");
    const { emails } = await api("/api/samples");
    for (const name of emails) {
      const [title, sub] = SAMPLE_INFO[name] || [name, ""];
      const b = add(el("button"), el("b", null, title), el("small", null, sub));
      b.addEventListener("click", async () => {
        g.querySelectorAll("button").forEach(x => x.classList.toggle("on", x === b));
        const s = await api(`/api/sample?kind=emails&name=${encodeURIComponent(name)}`);
        $("#ph-raw").value = s.text;
        analyse(s.text);
      });
      g.append(b);
    }
    if (g.firstChild) g.firstChild.click();
  }

  async function analyse(raw) {
    out.textContent = "";
    let d;
    try { d = await api("/api/phish", { raw }); } catch (e) { out.append(el("p", "err", e.message)); return; }
    if (d.error) { out.append(el("p", "err", d.error)); return; }
    render(d);
  }

  function render(d) {
    const status = d.score >= 60 ? "critical" : d.score >= 25 ? "warning" : "good";
    const scored = d.findings.filter(f => f.severity !== "info");

    // ---- verdict + meter + breakdown
    const v = el("section", "card verdict");
    const num = add(el("div"), add(el("div", "score-num", d.score), el("small", null, " / 100")), el("small", null, "risk score"));
    num.firstChild.style.color = { critical: "#dc3c3d", warning: "#fbb315", good: "#0aac23" }[status];
    const right = el("div");
    add(right, badge(status, d.verdict));
    const meter = el("div", "meter");
    const fill = el("div", "fill");
    fill.style.width = Math.max(1, d.score) + "%";
    fill.style.background = { critical: "#dc3c3d", warning: "#fbb315", good: "#0aac23" }[status];
    meter.append(fill);
    for (const [t, lbl] of [[25, "suspicious ≥25"], [60, "phishing ≥60"]]) {
      const tick = el("div", "tick"); tick.style.left = t + "%"; tick.append(el("span", null, lbl)); meter.append(tick);
    }
    right.append(meter);
    if (scored.length) {
      right.append(el("small", null, "How the score adds up (each warning sign adds points; capped at 100):"));
      const bar = el("div", "breakdown");
      const total = scored.reduce((a, f) => a + weight(f.severity), 0);
      for (const f of scored) {
        const seg = el("div", null, `${f.check} +${weight(f.severity)}`);
        seg.style.flex = `${weight(f.severity)} 1 0`;
        seg.style.background = SEV_COLOUR[f.severity];
        seg.title = `${f.title} (+${weight(f.severity)})`;
        bar.append(seg);
      }
      if (total < 100) { const rest = el("div"); rest.style.flex = `${100 - total} 1 0`; rest.style.background = "#2a2a2a"; bar.append(rest); }
      right.append(bar);
    }
    if (d.score < 25) {
      right.append(el("p", null, (scored.length ? "Only weak warning signs. " : "No warning signs found. ")
        + "That is good, but not a guarantee: if an email asks you to "
        + "log in or pay, go to the website yourself instead of using its link."));
    }
    add(v, num, right);
    out.append(v);

    // ---- email view (left) + findings (right)
    const two = el("div", "two");
    const mail = el("section", "card");
    const m = d.meta;
    const head = el("div", "mail-head");
    const senderFlag = d.findings.some(f => ["display-name-brand", "display-name-address", "display-name-recipient",
      "sender-lookalike"].includes(f.check));
    const fromLine = add(el("div"), el("b", null, "From"), el("span", senderFlag ? "flagged" : null,
      `${m.from_name ? m.from_name + " " : ""}<${m.from_address}>`));
    add(head, fromLine, add(el("div"), el("b", null, "Subject"), el("span", null, m.subject)));
    if ((m.attachments || []).length) {
      const risky = d.findings.some(f => familyOf(f.check) === "attachments");
      head.append(add(el("div"), el("b", null, "Attached"), el("span", risky ? "flagged" : null, m.attachments.join(", "))));
    }
    mail.append(add(el("h3", null, "The email, as plain text"), el("small", null, " (its HTML is never displayed)")));
    mail.append(head);
    const body = el("div", "mail-body");
    const titles = Object.fromEntries(d.findings.map(f => [f.check, f.title]));
    // the body starts with "subject\n": show from the second line, shifting spans
    const nl = m.body.indexOf("\n") + 1;
    highlight(body, m.body.slice(nl), (m.spans || []).filter(s => s.start >= nl)
      .map(s => ({ ...s, start: s.start - nl, end: s.end - nl })), titles);
    mail.append(body);
    if ((m.links || []).length) {
      mail.append(el("h3", null, "Where the links really go"));
      const t = el("table", "links");
      t.append(add(el("tr"), el("th", null, "The email shows"), el("th", null, "It actually opens")));
      const evid = d.findings.filter(f => familyOf(f.check) === "links").map(f => f.evidence || "").join(" ");
      for (const l of m.links.slice(0, 20)) {
        const bad = l.host && evid.includes(l.host);
        t.append(add(el("tr"), el("td", null, l.text || "(the address itself)"),
          add(el("td"), el("b", bad ? "flagged" : null, l.host || l.href), el("small", null, " " + l.href.slice(0, 90)))));
      }
      mail.append(t);
    }
    const right2 = el("section", "card");
    right2.append(el("h3", null, scored.length ? `Why: ${scored.length} warning sign(s)` : "Checks passed"));
    const groups = {};
    for (const f of d.findings) (groups[familyOf(f.check)] ||= []).push(f);
    for (const fam of Object.keys(FAMILY)) {
      if (!groups[fam]) continue;
      right2.append(el("small", null, FAMILY[fam]));
      for (const f of groups[fam]) {
        const c = el("div", "finding " + f.severity);
        add(c, add(el("div", "t"), badge(SEV_STATUS[f.severity], f.severity === "info" ? "note" : "+" + weight(f.severity)),
          document.createTextNode(" " + f.title)), el("div", null, f.explanation));
        if (f.evidence) c.append(el("small", null, "Evidence: " + f.evidence));
        right2.append(c);
      }
    }
    add(two, mail, add(el("div"), right2, reportPanel(d, status)));
    out.append(two);
  }

  function weight(sev) { return { info: 0, low: 8, medium: 18, high: 35, critical: 60 }[sev]; }

  function reportPanel(d, status) {
    const c = el("section", "card report-box");
    if (status === "good") {
      c.append(el("h3", null, "Still unsure?"));
      c.append(el("p", null, "Contact the organisation using a phone number or website you already trust, not the "
        + "details in the email. If it turns out to be a scam, report it as below."));
    } else {
      c.append(el("h3", null, "What to do now"));
    }
    const ol = el("ol", "steps");
    const steps = [
      ["Don't click, reply or open attachments.", "If you need to check your account, type the website address yourself."],
      ["Report it to the NCSC.", null],
      ["Delete it.", "Once reported, remove it from your inbox."],
      ["Already clicked or typed a password?", "Change that password from a device you trust, turn on 2-step "
        + "verification, and tell your bank or IT team straight away. If you lost money, report it to your bank "
        + "and to the police's fraud reporting service."],
    ];
    steps.forEach(([t, s], i) => {
      const li = add(el("li"), el("b", null, t));
      if (i === 1) {
        const p = el("div");
        add(p, document.createTextNode("Forward the email to "), el("code", "addr", "report@phishing.gov.uk"),
          document.createTextNode(" (the NCSC Suspicious Email Reporting Service). Suspicious texts: forward to "),
          el("code", "addr", "7726"), document.createTextNode(". Use your mail app's Forward button so the "
            + "headers are kept."));
        li.append(p);
        const btn = el("button", null, "Copy a summary (for your IT team or bank)");
        btn.addEventListener("click", async () => {
          const lines = [`PhishGuard result: ${d.verdict} (score ${d.score}/100)`,
            `From: ${d.meta.from_name || ""} <${d.meta.from_address}>`, `Subject: ${d.meta.subject}`,
            ...d.findings.filter(f => f.severity !== "info").map(f => `- ${f.title}${f.evidence ? ": " + f.evidence : ""}`)];
          try { await navigator.clipboard.writeText(lines.join("\n")); btn.textContent = "Copied ✓"; }
          catch { btn.textContent = "Copy failed: select the findings manually"; }
        });
        li.append(btn);
      } else if (s) li.append(el("div", "mute", s));
      ol.append(li);
    });
    c.append(ol);
    return c;
  }

  function openFile(f) {
    if (!f) return;
    if (f.size > 10 * 1024 * 1024) { out.textContent = "That file is over 10 MB; PhishGuard reads the first 10 MB."; }
    const r = new FileReader();
    r.onload = () => { $("#ph-raw").value = String(r.result); $("#ph-go").click(); };
    r.readAsText(f.slice(0, 10 * 1024 * 1024));
  }
  $("#ph-file").addEventListener("change", e => openFile(e.target.files[0]));
  const box = $("#ph-paste-box");
  box.addEventListener("dragover", e => { e.preventDefault(); box.open = true; });
  box.addEventListener("drop", e => { e.preventDefault(); openFile(e.dataTransfer.files[0]); });
  $("#ph-go").addEventListener("click", () => {
    document.querySelectorAll("#ph-gallery button").forEach(x => x.classList.remove("on"));
    analyse($("#ph-raw").value);
  });
  loadGallery();
})();
