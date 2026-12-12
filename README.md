<p align="center"><img src="spyhack/web/static/logo.svg" alt="Trust Is All You Need logo" width="140"></p>

# Trust Is All You Need

**PhishGuard · TruthLens · DarkMesh**, built at Spyhack 2026

> **Three offline-first, explainable security tools** for when you can't trust your inbox, your news feed or your network.

**Abstract.** We present three tools that share one codebase and one design philosophy: *every verdict must be decomposable into human-auditable evidence*.

- **PhishGuard** addresses the NCSC Problem Book question *"How do we make phishing a thing of the past?"* It is a deterministic, rule-based email analyser with 36 checks. On a temporal hold-out of real 2025 phishing, it reaches precision 0.825 at a 2.9% false-positive rate (ROC AUC 0.866). Its central component is a Unicode-aware *lookalike-domain engine*: visual-skeleton matching, bounded Levenshtein distance, and brand-in-subdomain and combosquat detection. Every finding is explained in plain English, so each analysis doubles as user training.
- **TruthLens** answers "can I trust this?" for an article, image or clip, with three layers of evidence, each labelled with how much it can prove:
  - cryptographic *provenance*: Ed25519-signed, C2PA-inspired manifests and edit chains (5,000 / 5,000 random tamperings caught);
  - a *media evidence inspector*: AI-generation declarations, generator settings, C2PA markers, camera and editing history, GPS;
  - a *manipulation-technique detector* grounded in inoculation theory: precision 0.94 and recall 0.77 on 15,883 held-out real headlines. A negative control on LIAR (AUC 0.49) shows that it does not, and does not claim to, detect falsehood.
- **DarkMesh** is a serverless, delay-tolerant messaging and navigation system for infrastructure collapse.
  - Every message is an Ed25519-signed envelope.
  - Messages spread by de-duplicated flooding when nodes are connected, and by pull-based anti-entropy (epidemic store-and-forward) when the network is partitioned.
  - Direct messages are padded and sealed with ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305.
  - Shared map pins and meeting points come with offline distance, bearing and walking time.
  - A live map animates the real protocol: partitions, a data mule, an SOS, rejected forgeries, relays that carry ciphertext they cannot open, and a route to a meeting point.
  - `spyhack mesh drill` proves the real network stack works **with Wi-Fi off**, including a device that dies and rejoins.
  - **DarkMesh Live** (a dashboard tab) runs a real node on each of **two laptops** joined only by a phone hotspot with mobile data off, or one Ethernet cable: no router, no internet, no server. Posts, end-to-end encrypted DMs and a forgery that the other laptop rejects, live on stage.

Everything runs offline on commodity hardware. The only third-party dependency is [`cryptography`](https://cryptography.io). **83 automated tests pass.** Both detectors are measured on public labelled data with held-out splits (§4.5, §5.6). All demo data is synthetic, fictional or public (§12).

**How to read this project.** **PhishGuard** is our main competition entry. **DarkMesh** is the technical showpiece. **TruthLens** is the complementary entry. All three can be demonstrated from one local dashboard (`spyhack web`, §2.1). [`DEMO.md`](DEMO.md) holds three separate 3-minute pitches, one per challenge, and [`QA.md`](QA.md) holds our answers to the questions we expect from judges.

---

## 0. Judging criteria → where the evidence is

Each challenge is judged on its own criteria, in priority order. This table points to the proof for each one, so nothing has to be taken on trust.

### 🎯 PhishGuard: From Manchester with Love (main challenge)

> **The problem in one sentence:** phishing still works because the person who has to decide whether an email is genuine gets a few seconds and no evidence. PhishGuard gives them the evidence, in plain English, and turns every catch into a report to the NCSC.

| Criterion (priority order) | What we show | Where |
|---|---|---|
| 1. Technical execution | Live dashboard; drag in any `.eml`. Each email is parsed by a total parser that never crashes: a fuzz test mutates sample emails, and malformed headers, binary junk and 10 MB+ inputs all give a report. Results are deterministic. | §2.1, §4.8, `tests/test_judging_features.py` |
| 2. Problem understanding | Who has it (small organisations without a security team; the staff who triage "report phishing" mailboxes) and why rules alone don't end it | §4.1 |
| 3. Security and robustness | A threat model for the tool *itself*: forged authentication headers (`--authserv`), evasion, hostile input. "No new risks": the tool never renders email HTML, never fetches links, never opens attachments and never sends data anywhere. | §4.4, §4.8 |
| 4. Innovation | Explanations that train the user; a visual-skeleton lookalike engine; rules changed only on what a benchmark showed (for example the "your own IT desk" detector, likelihood ratio ≈ 210) | §3.2, §4.3, §4.5 |
| 5. Presentation | A 3-minute pitch with timings, and prepared answers | [`DEMO.md`](DEMO.md), [`QA.md`](QA.md) |
| 6. Impact and feasibility | Zero licence cost, one dependency, about 100 emails/s per CPU thread on real mail, data never leaves the machine, four deployment routes, and an honest list of what's left to do | §4.9, §10 |

### 🕵️ TruthLens: No Time to Lie

> **The problem in one sentence:** when a picture or post goes viral, a reader or picture editor has no quick, honest way to see *who* published it, whether it was changed, and what tricks it uses on them. TruthLens shows the evidence and says how far each piece of it can be trusted.

| Criterion | What we show | Where |
|---|---|---|
| 1. Detection approach, tested on real and fake examples with a measure of accuracy | Three public, labelled tests with held-out splits: headline manipulation detection (P 0.939, R 0.771, FPR 0.051); a LIAR negative control (AUC 0.487); 5,000 / 5,000 tampered files caught | §5.6, [`benchmarks/truthlens/RESULTS.md`](benchmarks/truthlens/RESULTS.md) |
| 2. Explainability: evidence, sources, confidence | Every finding quotes its evidence. Phrases are highlighted in place. Each layer states its confidence ("cryptographic", "metadata: easily stripped", "style, not truth"). The chain view shows signer, fingerprint and hashes. | §5.4, §5.5 |
| 3. Works on the judges' own examples | Drop **any** file on the TruthLens tab: JPEG, PNG, WebP, HEIC, MP4/MOV, HTML or text. Or paste text. Offline, with no upload anywhere. | §5.5 |
| 4. Limits and misuse | Bias, false positives, state-actor evasion and free-speech risk, each with a measured or reasoned answer | §5.7 |
| 5. Real-world fit | A regional newsroom picture desk's verification workflow, step by step | §5.8 |
| 6. Presentation | 3-minute pitch: "run it on whatever you give us" | [`DEMO.md`](DEMO.md) |

### 📡 DarkMesh: Going Dark

> **The problem in one sentence:** when the power, the mobile network and the internet go down together, people can't find each other or a safe place, and every app that needs a server goes silent. DarkMesh lets ordinary phones and laptops pass signed, encrypted messages and map pins from device to device, carried across the city by people moving between groups.

| Criterion | What we show | Where |
|---|---|---|
| 1. Works when systems fail | **Live on stage:** two laptops with no router and no internet (phone hotspot with data off, or one cable) message each other on the DarkMesh Live tab. `spyhack mesh drill`: real UDP and SQLite on loopback, so it runs with Wi-Fi off. A node dies, misses messages, reloads from disk and catches up (8/8 checks, about 0.6 s). The live map shows partitions healed by a walking data mule, and you can drag anyone in or out of range. | §6.11, §6.9 |
| 2. Decentralisation | No server, no PKI, no coordinator. Identities are self-certifying (ID = hash of the public key). Every node is equal and every node relays. | §6.2, §6.4 |
| 3. Navigation and communication together | Pins and meeting points travel in the same signed messages as chat. Each device computes distance, compass bearing and walking time offline. The map draws the route to the meeting point. | §6.7, §6.9 |
| 4. Security | Signed (forgeries rejected live in the demo), end-to-end encrypted DMs, ciphertext bound to sender and recipient, padded lengths, and a metadata table showing what a relay still learns | §6.3, §6.6 |
| 5. Practicality | Runs on any laptop with Python and a Wi-Fi or Ethernet port. A phone hotspot with no SIM or data, or one cable, is the network. `spyhack mesh doctor` checks a device in seconds. Battery, range and use-under-stress figures are given. | §6.12 |
| 6. Presentation | 3-minute pitch, with a live two-laptop demo and no venue Wi-Fi or internet | [`DEMO.md`](DEMO.md) |

**Theme ("Blast from the Past" / spy).** DarkMesh is a digital version of the oldest spy tradecraft: the **courier** and the **dead drop**. A data mule carries sealed messages it cannot read between cells that never meet. Each identity is a key rather than a name, like a codename. PhishGuard's lookalike engine catches the modern form of the forged letterhead. TruthLens is a wax seal for the internet: it proves who sealed something, not whether the letter tells the truth.

---

## Contents

0. [Judging criteria → where the evidence is](#0-judging-criteria--where-the-evidence-is)
1. [Challenge mapping](#1-challenge-mapping)
2. [Quick start](#2-quick-start)
3. [Shared foundations](#3-shared-foundations): the scoring model and the lookalike-domain engine
4. [PhishGuard](#4-phishguard-making-phishing-a-thing-of-the-past)
5. [TruthLens](#5-truthlens-no-time-to-lie)
6. [DarkMesh](#6-darkmesh-going-dark)
7. [Requirements traceability and verification](#7-requirements-traceability-and-verification)
8. [Performance](#8-performance)
9. [Repository layout](#9-repository-layout)
10. [Limitations and future work](#10-limitations-and-future-work)
11. [References](#11-references)
12. [Data, safety and ethics](#12-data-safety-and-ethics)

---

## 1. Challenge mapping

| Challenge | Problem statement | Our contribution | Entry point |
|---|---|---|---|
| 🎯 **Main: From Manchester with Love** | NCSC Problem Book (cross-cutting): *"How do we make phishing a thing of the past?"* | **PhishGuard**: explainable phishing analysis that detects, educates and routes reports to the NCSC Suspicious Email Reporting Service | `spyhack phish` |
| 🕵️ **Side: No Time to Lie** | Build a tool that helps decide whether something is real and defeats disinformation | **TruthLens**: signed provenance and edit chains, a media evidence inspector for any image or clip, and a manipulation-technique detector, each with a measured accuracy and a stated confidence | `spyhack truth` |
| 📡 **Side: Going Dark** | No internet, power or signal: build a decentralised system to navigate and communicate | **DarkMesh**: a serverless, encrypted, store-and-forward mesh with SOS, meeting points and offline navigation; proven with Wi-Fi off (`spyhack mesh drill`) | `spyhack mesh` |

**Cross-cutting design principles**

| Principle | Concrete realisation |
|---|---|
| *Explainability by construction* | All analysers emit `Finding(check, severity, title, explanation, evidence)`. The score is a transparent function of the findings (§3.1). |
| *Offline-first* | No network I/O except DarkMesh's own transport. No model downloads, no API keys. Usable during a blackout and in air-gapped SOCs. |
| *Standard cryptography only* | Ed25519 (RFC 8032), X25519 (RFC 7748), HKDF (RFC 5869) and ChaCha20-Poly1305 (RFC 8439), all from `cryptography` (OpenSSL-backed). No custom primitives. |
| *Shared engines* | The same lookalike-domain engine catches phishing senders (PhishGuard) **and** fake news outlets (TruthLens). |
| *Fail safe on malformed input* | Every parser is total: malformed emails, manifests and frames produce a finding or a rejection, never a crash. This is covered by tests. |

---

## 2. Quick start

```bash
git clone https://github.com/nulltype-mf/Spyhack-2026.git
cd Spyhack-2026
python -m venv .venv
# Windows: .venv\Scripts\activate        macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"

spyhack web                                             # the dashboard → http://127.0.0.1:8026
spyhack phish samples/emails/*.eml                      # PhishGuard on 7 sample emails
spyhack truth check samples/articles/viral_post.txt     # TruthLens credibility check
spyhack mesh sim                                        # DarkMesh: Manchester blackout simulation (terminal)
spyhack mesh drill                                      # DarkMesh on real sockets, Wi-Fi off: a node dies and rejoins
spyhack mesh doctor                                     # two-laptop pre-flight: adapters, firewall, who answers
spyhack bench fetch && spyhack bench run                # both benchmarks on public corpora (~60 MB, git-ignored)
pytest -q                                               # 83 passed
```

`python -m spyhack …` works without installing. Requires Python ≥ 3.10. Developed and tested on Python 3.14.3 / Windows 11 (ARM64).

### 2.1 The dashboard (`spyhack web`)

A zero-dependency local web app (stdlib `http.server`, vanilla JS, no CDN, no map tiles) with one tab per tool. It produces every result by calling the same library code as the CLI.

| Tab | What it shows |
|---|---|
| **Welcome** (landing page) | The project in one screen: the one-line pitch, one card per tool with its challenge, headline numbers and a suggested first click (each card opens its tool), a one-minute guide for judges, and the team. |
| **PhishGuard** | A gallery of sample emails, or paste your own. The verdict comes with a 0–100 meter and a **score breakdown bar** whose segments are the findings that add up to it. The email is shown **as plain text** (its HTML is never rendered), with the triggering phrases highlighted and the sender circled. A table shows what each link displays vs where it really goes. Findings are grouped by family, followed by the **NCSC reporting workflow**: don't click → forward to `report@phishing.gov.uk` / text 7726 → delete → recovery steps if you already clicked. |
| **TruthLens** | **Drop any file** (image, clip, web page, text) or paste text: images and clips get a media evidence report (preview, metadata table, findings, next steps, confidence note); text gets the manipulation check. Below that, a **visual provenance chain**: a photographer's signed original ← a newsroom's signed, captioned edit. Six scenarios: genuine, picture altered, re-signed by an impersonator (same name, different fingerprint), claims rewritten, invented history, unsigned. Each step shows four checks, the fingerprints and the claims, plus a panel spelling out what a signature does and does not prove. Text results highlight each manipulation technique in place, with a one-line, plain-language explanation. |
| **DarkMesh** | A **live map** of the Manchester blackout (§6.9) driven by the real `Node`/`Store`/crypto stack, with links computed from distance (500 m radio range). Step through eight scenes, or press *Play all*, and watch animated packets: floods inside groups, Mallory's forgeries rejected, the data mule bridging partitions, the SOS crossing the city, an encrypted reply delivered, and a route drawn to the meeting point Alice pinned. **Drag** anyone to move them, **send** posts, SOS or private messages from any node, and **inspect** any device to see what it holds. Relays show `🔒 cannot decrypt (InvalidTag)` plus the ciphertext; the recipient shows the plaintext. A "What any relay learns" line lists the metadata left visible. A message × device matrix tracks delivery. |
| **DarkMesh Live** | A **real node on this device**, not a simulation. Open the tab on two laptops that share only a local link (a phone hotspot with mobile data off, or one Ethernet cable) and press *Join the mesh* on each. A banner shows "Linked directly to … (IP)". Chat bubbles show public posts, 🔒 end-to-end encrypted DMs and SOS. *Send a forged message* makes the other laptop reject a message that impersonates it, on screen. Side panels list each adapter and the broadcast addresses used, frame and rejection counters, a manual "other laptop's IP" fallback, and, after 15 s without a peer, the exact firewall fix (§6.10). |

Hardening: binds to 127.0.0.1. A strict CSP (`script-src 'self'`, no inline script) and all dynamic text inserted via `textContent`. State-changing requests need `Content-Type: application/json` and a localhost `Host` header, which defeats simple cross-site POSTs and DNS rebinding. Request bodies are capped at 40 MB (enough for a ~30 MB image or short clip as base64), and sample files are served only from a fixed allow-list.
---

## 3. Shared foundations

### 3.1 Evidence and scoring model (`spyhack/common/findings.py`)

Each analyser maps an input $x$ to a finite set of findings $F(x) = \{f_1,\dots,f_k\}$. Each finding has a severity $s(f) \in \{\text{info},\text{low},\text{medium},\text{high},\text{critical}\}$, and each severity has a fixed weight:

| severity | info | low | medium | high | critical |
|---|---|---|---|---|---|
| weight $w(s)$ | 0 | 8 | 18 | 35 | 60 |

The risk score is a saturating additive model:

```math
S(x) \;=\; \min\!\Big(100,\; \sum_{f \in F(x)} w\big(s(f)\big)\Big)
```

The verdict is a two-threshold partition of $S$: PhishGuard uses $(\tau_1,\tau_2) = (25, 60)$ and TruthLens uses $(20, 50)$.

**Why this form?** It is equivalent to a naïve-Bayes-style additive log-odds model with hand-set weights, clipped for display. It has properties we deliberately want:

- **Monotonicity:** adding evidence never lowers risk.
- **Decomposability:** each finding's marginal contribution is exactly $w(s)$, so the explanation *is* the model.
- **Designed invariants** (PhishGuard thresholds):
  - one *critical* finding ⇒ "likely phishing";
  - one *high* finding ⇒ "suspicious";
  - two *highs* ⇒ "likely phishing";
  - at most three *low* signals (24 points) never raise an alert on their own, which limits alert fatigue from weak signals.

**What it is not:** the weights are *not* fitted to data. A calibrated version would learn them by logistic regression on a labelled corpus. The functional form is already compatible with that (§10). The benchmark (§4.5) was used to decide *which* checks score and at what severity, not to fit continuous weights.

### 3.2 Lookalike-domain engine (`spyhack/common/domains.py`)

Attackers rarely spoof a brand's real domain, because SPF, DKIM and DMARC make that hard. Instead they **register a domain that a human perceives as the brand's**. We model "perceived as" with four detectors, evaluated against a protected set $B$ of 38 commonly impersonated domains (HMRC, DVLA, NHS, Royal Mail, Evri, the major UK banks, Microsoft, PayPal, the BBC and others).

**Normalisation.** For a host $h$:

1. $U = \mathrm{IDNA\text{-}decode}(h)$: decode each `xn--` label with Punycode (RFC 3492), so Cyrillic `аpple.com` becomes visible as non-ASCII.
2. $R = \mathrm{reg}(U)$: approximate the registrable domain (eTLD+1). The suffix list is a curated subset of multi-label public suffixes (`co.uk`, `gov.uk`, `ac.uk`, `nhs.uk`, …).
3. $L$ = the left-most label of $R$, for example `paypa1` in `paypa1.com`.
4. **Visual skeleton** $\sigma(\cdot)$, a simplified form of Unicode UTS #39 confusable skeletons:
   - NFKD normalisation, then strip combining marks and lowercase;
   - map single-code-point confusables (Cyrillic/Greek → Latin homoglyphs, `0→o`, `1→l`, `3→e`, `5→s`, …);
   - apply multi-character substitutions `rn→m`, `vv→w`, `cl→d`, `nn→m`, `ii→u`;
   - delete `-` and `_`.

For each brand domain $b \in B$ with brand label $\beta$:

| # | Technique | Predicate | Example |
|---|---|---|---|
| 0 | *legitimate* (short-circuit) | $U = b \;\lor\; U \text{ ends with } {.}b$ | `login.paypal.com` |
| 1 | homoglyph / IDN homoglyph | $\sigma(L) = \sigma(\beta)$ | `paypa1.com`, `rnicrosoft.com`, `xn--pple-43d.com` |
| 2 | typosquat | $1 \le d_{\text{Lev}}(L,\beta) \le k(\beta)$, where $k=1$ for $\lvert\beta\rvert\in[6,7]$ and $k=2$ for $\lvert\beta\rvert \ge 8$ | `amazom.co.uk` |
| 3 | brand-in-subdomain | $b{.}$ is a substring of $U{.}$, and $U$ does not end with $b$ | `paypal.com.account-verify.top` |
| 4 | combosquat | $\sigma(\beta)$ equals the skeleton of a hyphen-separated token of $L$; **or** $\sigma(L)$ starts with $\sigma(\beta)$, provided $\lvert\beta\rvert\ge5$ and $\beta$ is not a common word | `hmrc-refund.com`, `paypalsecure.net`, `bbc-news.co` |

**Precision guards.**
- The typosquat radius $k$ scales with label length. Without this, 5-letter brands generate edit-distance-1 collisions with ordinary words: an early version flagged `mongo.com` as a typosquat of `monzo`.
- Brand labels that are dictionary words (`apple`, `office`, `live`, `outlook`, …) only trigger combosquat when hyphenated, so `pineapple.com` and `officedepot.com` are *not* flagged.
- Both sets of cases are pinned by negative tests.

**Complexity.** $O\big(\lvert B\rvert \cdot \lvert L\rvert \cdot \lvert\beta\rvert\big)$ per host, dominated by Levenshtein distance. That is negligible at $\lvert B\rvert = 38$.

---

## 4. PhishGuard: making phishing a thing of the past

### 4.1 Problem framing

**Who has the problem.** The UK Government's annual *Cyber Security Breaches Survey* has found phishing to be the most common type of breach or attack identified by UK businesses and charities in every recent edition. It hits hardest where there is no security team:

- **Small organisations** (businesses, charities, schools, GP surgeries) have nobody to ask "is this real?".
- **Staff who triage the "report phishing" mailbox.** In larger organisations, someone has to look at every reported email by hand.
- **Individuals**, who receive bank, parcel and HMRC lures at home.

**Why the problem persists.** Secure email gateways remove the bulk of phishing. The residual risk sits with the messages that get past them, which arrive in front of a human who has seconds to decide. Generic advice ("be vigilant") gives that human nothing actionable. PhishGuard's thesis is that phishing becomes obsolete only when **the attacker's tricks stop working on the human as well as on the filter**. So the tool optimises for *explained detection*: a verdict, the specific evidence, and the next action (report it to the NCSC's Suspicious Email Reporting Service).

**What we built, and what is left.** This is a working *piece* of the answer, not all of it:

| Built and measured | Still to do (§10) |
|---|---|
| Analyser (36 checks), CLI with exit codes, JSON output, dashboard, benchmark | A mail-client add-in, so the explanation appears inside Outlook or Gmail |
| Trust-boundary handling for authentication headers (`--authserv`) | Fitting the weights by logistic regression; a modern legitimate-mail corpus |
| Crash-free parsing of hostile input (fuzz-tested) | Optional reputation or domain-age lookups for the 40% of phishing that links to free hosting |
| NCSC reporting workflow shown to the user | Automatic submission to the Suspicious Email Reporting Service (needs NCSC agreement) |

### 4.2 Pipeline

```mermaid
flowchart LR
    A[raw RFC 5322 bytes] --> B[email.parser<br/>policy.default]
    B --> C[Sender authenticity<br/>11 checks]
    B --> D[MIME walk:<br/>text/plain, text/html]
    D --> E[HTMLParser:<br/>anchors, forms,<br/>password inputs]
    E --> F[Link analysis<br/>10 checks]
    D --> F
    B --> G[Attachment analysis<br/>5 checks]
    D --> H[Language analysis<br/>8 rules]
    D --> I[Brand context<br/>1 check]
    C & F & G & H & I --> J[Report: findings → score → verdict]
    J --> K[CLI text / JSON / Web UI<br/>+ exit code 0/1/2]
```

### 4.3 Check catalogue (36 checks)

| Family | Check id | Sev. | Signal | Rationale |
|---|---|---|---|---|
| **Sender** | `dmarc` | high | `dmarc=fail\|reject\|quarantine` in `Authentication-Results` | The From domain's owner did not authorise this sender (RFC 7489) |
| | `spf` | med | `spf=fail\|softfail` | The delivering IP is not in the domain's SPF policy (RFC 7208) |
| | `dkim` | med | `dkim=fail\|invalid` | Broken signature: altered or forged (RFC 6376) |
| | `no-auth` | info | no authentication results at all | Origin unverifiable; shown, not scored (§4.5) |
| | `sender-lookalike` | **crit** | From domain matches §3.2 | The attacker owns the lookalike, so SPF/DKIM/DMARC can all *pass* |
| | `reply-to` | med | eTLD+1 of Reply-To ≠ eTLD+1 of From, unless `List-Id`/`List-Post` is present | Classic in BEC / invoice fraud; mailing lists rewrite Reply-To legitimately (RFC 2369/2919) |
| | `return-path` | info | envelope sender ≠ From, and DMARC ≠ pass | Normal for ESPs and lists: shown, not scored (§4.5) |
| | `display-name-address` | high | display name embeds a *different* address | `"ceo@acme.co.uk" <x@gmail.com>` |
| | `display-name-brand` | high | display name contains a brand, but the domain isn't the brand's | `"PayPal Service" <x@random.net>` |
| | `display-name-recipient` | high | display name contains the *recipient's* domain (from `To`), but the sender is outside it | `"acme.co.uk Server Admin" <info@random.example>`: fake IT notices. Found from benchmark data (§4.5) |
| | `foreign-auth-results` | med | with `--authserv` set: an `Authentication-Results` header written by any other server | Attackers pre-insert fake "pass" results (§4.4) |
| | `recipient-in-subject` | med | the recipient's full address is pasted into the subject | Phishing-kit personalisation |
| **Links** | `link-lookalike` | **crit** | link host matches §3.2 | |
| | `link-mismatch` | high | the visible anchor text names a domain whose eTLD+1 ≠ the href's | The most teachable phishing tell ("hover first") |
| | `ip-link` | high | host is an IPv4/IPv6 literal | Legitimate senders use names |
| | `userinfo-link` | high | URL contains `user@host` | `https://www.microsoft.com@203.0.113.9/` goes to the IP |
| | `script-link` | high | `javascript:` or `data:` href | Renders attacker content without a visible domain |
| | `embedded-form` | high / low | `<input type=password>` (high) or any other `<form>` (low) in the body | Credential harvesting inside the email; plain forms appear in newsletters |
| | `risky-tld` | med | TLD ∈ high-abuse set (`.top`, `.zip`, `.xyz`, …) | Cheap throwaway registrations |
| | `punycode-link` | med | `xn--` label in host | Shows the decoded Unicode to the user |
| | `http-login` | low | `http://` + login-like path | Credential pages are always TLS |
| | `shortener` | low | known URL shortener | Hides the destination |
| **Attachments** | `risky-attachment` | **crit** | `.exe .js .vbs .hta .iso .img .lnk .one .html .svg …` | Code execution or HTML smuggling |
| | `double-extension` | **crit** | `*.pdf.html`, `*.doc.exe`, … | Disguised type |
| | `rtlo` | **crit** | U+202E RIGHT-TO-LEFT OVERRIDE in filename | `invoice‮fdp.exe` renders as `invoiceexe.pdf` |
| | `macro-attachment` | high | `.docm .xlsm .pptm …` | Macro malware |
| | `archive-attachment` | low | `.zip .rar .7z …` | Filter evasion |
| **Language** | `lang-credentials` | high | verify/confirm … account/password/card | |
| | `lang-payment` | high | gift cards, crypto, "new bank details" | Irreversible payment rails |
| | `lang-urgency` | med | "within 24 hours", "final notice", … | Cialdini-style scarcity |
| | `lang-threat` | med | "account will be suspended", "legal action", "unusual sign-in", … (account-loss phrases, not single words) | Fear appeal |
| | `lang-account-lure` | med | "password expired", "mailbox full", "pending incoming messages", "keep the same password", … | The stock stories of mailbox-credential theft |
| | `lang-money` | med | refund, prize, tax rebate, … | Reward appeal |
| | `lang-secrecy` | med | "keep this confidential", "I'm in a meeting" | Isolates the victim from verification |
| | `lang-generic` | low | "Dear customer" | Absent personalisation |
| **Context** | `brand-context` | low | body names a brand that isn't the sender | Weak: retailers mention PayPal legitimately |

Link checks are de-duplicated per host. Each language rule fires at most once, quoting its first match as evidence. Every match is also returned as a character span in `meta.spans`, so a UI can highlight it. Text inside HTML `<style>`/`<script>` is ignored.

### 4.4 Trust boundary: `Authentication-Results`

PhishGuard reads SPF, DKIM and DMARC outcomes from `Authentication-Results` headers (RFC 8601), taking the first (top-most) value per mechanism. It falls back to `Received-SPF`.

**The trust boundary.** These headers are only trustworthy when added by *your own* boundary MTA. An attacker can write `Authentication-Results: mx.yourco.example; dmarc=pass` into the message before sending it. PhishGuard handles this in three ways:

1. **`--authserv mx.yourco.example`** (or the environment variable `SPYHACK_AUTHSERV`) tells PhishGuard which `authserv-id` your MX writes. Results from any other server are ignored, `Received-SPF` is not used, and a `foreign-auth-results` finding (medium) tells the user that someone tried to vouch for the email.
2. **Without `--authserv`**, the top-most header wins. Receiving servers *prepend* their header, so it sits above anything the sender inserted. This is right in the common case, but it is a heuristic, and the report says so.
3. **Authentication is only supporting evidence.** The critical-severity detectors (lookalikes, attachments) are independent of it. Sample `05` shows why that matters: it passes SPF, DKIM and DMARC because the attacker owns `xn--micrsoft-qbh.com`, yet it scores 100. The *content-only* benchmark row (§4.5) removes every header check and loses only 0.024 AUC.

```bash
spyhack phish suspicious.eml --authserv mx.yourco.example
```

### 4.5 Real-world benchmark (`spyhack bench`)

Hand-written samples show *coverage*, not *effectiveness*, so we benchmarked on public, labelled corpora. Full report: [`benchmarks/RESULTS.md`](benchmarks/RESULTS.md).

**Data.**
- **Phishing:** 1,302 unique emails from Jose Nazario's phishing corpus, 2023–2025 mailboxes ([monkey.org/~jose/phishing](https://monkey.org/~jose/phishing/), CC BY 4.0).
- **Legitimate:** 4,150 unique emails from the SpamAssassin public corpus (easy_ham, easy_ham_2, hard_ham). Its owners ask that the messages are never sent into a live mail system; we only parse them.
- Both are parsed in memory. Nothing is extracted to disk, and the data is downloaded on demand and git-ignored (`benchmarks/data/`).

**Protocol.**
- The development/test split was fixed **before** any tuning.
- Rules were changed using only the 2023–2024 phishing and a hash-selected half of the legitimate mail.
- The **test split** is every 2025 phishing email (481) plus the other half of the legitimate mail (2,122). That makes it a *temporal* hold-out: the attacks post-date the rules.
- The first version (v1) is scored on the same split for comparison.

**Results on the held-out test split:**

| Version | Threshold | Precision | Recall | False-positive rate | F1 |
|---|---|---|---|---|---|
| v1 (first submission) | ≥ 25 | 0.255 | 0.470 | 0.311 | 0.331 |
| v1 (first submission) | ≥ 60 | 0.573 | 0.156 | 0.026 | 0.245 |
| **v2 (current)** | **≥ 25** | **0.825** | **0.599** | **0.029** | **0.694** |
| **v2 (current)** | ≥ 60 | 0.935 | 0.241 | 0.004 | 0.383 |
| v2, content-only (all auth-header checks removed) | ≥ 25 | 0.813 | 0.553 | 0.029 | 0.658 |

ROC AUC (test): **0.866** for v2, 0.545 for v1 and 0.842 for v2 content-only.

![ROC curve on the held-out test split](benchmarks/roc.svg)

**What the benchmark taught us.** The per-check firing rates showed that v1 had **false-positive generators**:
- `return-path` fired on 69% of legitimate mail;
- `reply-to` fired on 19%, nearly all of it mailing lists;
- one-word threat terms (*fine*, *court*) fired constantly.

We fixed these (§4.3) and added three checks for the patterns behind most missed phishing:
- fake "your own IT department" senders (`display-name-recipient`);
- the victim's address pasted into the subject (`recipient-in-subject`);
- mailbox-takeover stories (`lang-account-lure`).

The test split was not inspected while doing this. On it, the false-positive rate at the *suspicious* threshold fell from 31% to 2.9% while recall rose from 0.47 to 0.60. (The figures above are from the final re-run after the header-parsing hardening of §4.8. It moved the held-out numbers by at most 0.002.)

**Threats to validity (stated, not hidden).**
1. **Era mismatch.** The legitimate corpus is from 2002–03. The *content-only* configuration removes the header checks most exposed to this, and it loses only 0.024 AUC.
2. **Single recipient.** The phishing corpus targets one mailbox, so its share of "your own IT desk" lures is above what a typical company inbox would see.
3. **Recall is modest.** Two in five held-out phishing emails score below 25. Most are plausible notifications whose only tell is a link to an unrelated host, which no reputation-free rule engine can catch. That is why PhishGuard explains its reasoning and routes users to NCSC reporting instead of promising a verdict.
4. **False-positive rate is the number that transfers to deployment.** Precision depends on the phishing base rate of the inbox.

### 4.6 Results on the bundled samples

| Sample | Attack class | Findings (crit/high/med/low) | Σw (uncapped) | Score | Verdict |
|---|---|---|---|---|---|
| `01_paypal_lookalike.eml` | homoglyph sender + brand-in-subdomain link, DMARC fail | 12 (2/3/5/2) + 1 note | 331 | 100 | LIKELY PHISHING |
| `02_hmrc_refund_attachment.eml` | combosquat sender, HTML smuggling `Refund_Form.pdf.html`, IP link | 8 (3/1/2/2) | 267 | 100 | LIKELY PHISHING |
| `03_ceo_gift_cards.eml` | BEC: *no links, no attachments*, all auth **passes** | 6 (0/3/2/1) | 149 | 100 | LIKELY PHISHING |
| `05_microsoft_idn.eml` | Cyrillic IDN homoglyph, embedded password form, all auth **passes** | 6 (2/1/3/0) | 209 | 100 | LIKELY PHISHING |
| `06_it_admin_password.eml` | "your own IT desk" lure, cloud-hosted login page | 3 (0/1/2/0) | 71 | 71 | LIKELY PHISHING |
| `04_legit_gov_uk.eml` | genuine GOV.UK Notify message | 0 | 0 | **0** | LIKELY SAFE |
| `07_legit_mailing_list.eml` | genuine mailing-list post (Reply-To rewritten by the list) | 1 note | 0 | **0** | LIKELY SAFE |

These samples were written by us to exercise the detectors. Use them for demos; quote §4.5 for effectiveness.

### 4.7 Usage and integration

```bash
spyhack phish mail.eml                 # coloured, explained report
spyhack phish *.eml --json             # machine-readable, one object per file
cat mail.eml | spyhack phish -         # stdin (e.g. from a mail-filter hook)
spyhack web                            # dashboard: highlighted evidence, link table, NCSC workflow (§2.1)
spyhack bench fetch                    # download the benchmark corpora (~45 MB, git-ignored)
spyhack bench run                      # writes benchmarks/RESULTS.md, roc.svg, results.json
```

The process exit code is `0` (< 25), `1` (suspicious) or `2` (likely phishing), so PhishGuard composes with mail-filter hooks, CI and SOAR tooling. Every suspicious verdict tells the user to forward the email to **report@phishing.gov.uk** (or to text 7726 for SMS scams), closing the loop with takedown.

JSON schema (abridged):

```json
{ "file": "…", "subject": "Email: …", "score": 100, "verdict": "LIKELY PHISHING",
  "findings": [ { "check": "sender-lookalike", "severity": "critical", "title": "…",
                  "explanation": "…", "evidence": "service@paypa1.com" } ],
  "meta": { "from_address": "…", "authentication": {"spf":"softfail","dkim":"none","dmarc":"fail"},
            "attachments": [], "links_found": 1, "pressure_tactics": 4,
            "body": "…plain text…", "spans": [{"start": 41, "end": 54, "check": "lang-threat", "severity": "medium"}],
            "links": [{"text": "https://www.paypal.com/myaccount", "href": "http://paypal.com.account-verify.top/…",
                       "host": "paypal.com.account-verify.top"}] } }
```

### 4.8 Threat model: attacks on the tool itself

A security tool must not become the weakest link. We considered what an attacker who *knows PhishGuard is deployed* would try.

| Threat | Defence | Evidence |
|---|---|---|
| **Fake "pass" authentication results** inserted by the sender | `--authserv` trust boundary, the `foreign-auth-results` finding, and critical detectors that don't use authentication at all | §4.4; `test_foreign_authentication_results_ignored` |
| **Crash or hang the analyser** with malformed MIME, broken address headers or huge messages, so that phishing is never scored | Headers are read raw and decoded defensively. Input is capped at 10 MB. An outer guard turns any unforeseen parser error into an `unparseable` finding (high, so the verdict is *suspicious*, never "safe"). A fuzz test feeds in 450 mutated sample emails, each with up to 39 random edits: byte flips, deletions, injected MIME fragments and encoded-word openers, and random trailing bytes. It found one real crash: Python's `email.headerregistry` raised on a malformed address group. It is fixed. | `test_mutated_emails_never_crash`, `test_garbage_input_does_not_crash` |
| **Exploit the viewer**: tracking pixels, script, CSS tricks, `javascript:` links | The dashboard **never renders email HTML**. It shows extracted plain text via `textContent`, under a strict CSP. Links are listed as text, never made clickable. | `test_meta_has_spans_and_links_but_no_html`, `test_web_pages_and_csp` |
| **Make the tool fetch attacker URLs** (confirming a live mailbox, SSRF) | PhishGuard performs **no network I/O**. Links are analysed as strings. | by construction: no socket code in `phishguard/` |
| **Malicious attachments** | Attachments are never opened or saved. Only the filename and MIME type are read. | by construction |
| **Cross-site or DNS-rebinding requests** to the local dashboard | It binds to 127.0.0.1, POSTs require a localhost `Host` and `Content-Type: application/json`, and bodies are size-capped | `test_web_rejects_foreign_host_and_non_json` |
| **Evasion** by an attacker who reads our open-source rules | Not fully preventable, and we say so. The checks are layered (sender, links, attachments, language), so evading one family leaves the others. The benchmark's temporal hold-out measures how well rules written in 2023–24 survive 2025 attacks: recall 0.60. | §4.5 |
| **False reassurance** ("it said safe, so I clicked") | Every *likely safe* result says "that is good, *but not a guarantee*" and tells the user to go to the website themselves rather than use the link. Every suspicious result ends in the NCSC reporting steps. | dashboard text |
| **Privacy of the emails analysed** | Everything is processed in memory, on the user's machine. Nothing is uploaded or logged. JSON output contains the body, so treat it like the email itself. | by construction |

### 4.9 Impact and feasibility

**Cost.** Zero licence cost. Pure Python with one dependency (`cryptography`, which PhishGuard itself does not even need). It runs on any laptop or server that has Python 3.10 or newer.

**Scale.** It is stateless and deterministic, so it parallelises trivially. One CPU thread analyses about 300 emails/s on our short samples, and about 100 emails/s on the real benchmark corpus (5,452 emails in 55 s, including large HTML newsletters and decompressing the archives). An organisation receiving 10,000 emails a day needs under two minutes of CPU per day on one core.

**Data.** No training data, no cloud API and no personal data leave the machine. That avoids the data-protection and procurement questions that block small organisations from buying cloud filters. The benchmark corpora are public and are downloaded on demand. They are never committed.

**Routes to deployment, cheapest first.**

| Route | Who it serves | Effort |
|---|---|---|
| Triage the "report phishing" mailbox: `spyhack phish --json --authserv mx.yourco.example` on each report, with exit code 2 → auto-reply "confirmed, deleted" | IT staff at small organisations | A cron job or a mail rule; available today |
| Training: staff paste real (or simulated) phish into the dashboard and see *why* | Everyone | Available today |
| Mail-server hook: a milter or transport rule pipes each message to `spyhack phish -` and adds an `X-PhishGuard-Score` header and a banner | Organisations running their own MTA | Days |
| Outlook or Thunderbird add-in that shows the highlighted explanation beside the email | Everyone | Weeks (future work, §10) |

**Measured, not promised.** The precision and recall figures in §4.5 come from public data the rules never saw. The false-positive rate (2.9% at the *suspicious* threshold) is the number that matters for deployment, and on a modern inbox it needs re-measuring (§10).

---

## 5. TruthLens: No Time to Lie

Post-hoc detection of synthetic media is an adversarial arms race whose detectors degrade as generators improve. TruthLens therefore separates three questions that are often conflated, and gives each a confidence level it can actually defend:

| Question | Layer | How sure it can be |
|---|---|---|
| *Who published these exact bytes, and are they unaltered?* | **Provenance** (§5.1) | **Cryptographic.** A pass or fail is a proof, given a trusted key. |
| *What does the file say about itself?* (AI-generation labels, generator settings, Content Credentials, camera, editing software, GPS) | **Media evidence** (§5.5) | **Strong when present, meaningless when absent.** Metadata is easy to strip or fake, and the report says so on every finding. |
| *Does this text use known manipulation techniques?* | **Technique detector** (§5.2) | **Heuristic, measured** (§5.6). It flags *how* something persuades, never *whether* it is true. |

All three run on whatever the user drops in, and they share one evidence model (§3.1).

### 5.1 Provenance protocol (`spyhack/truthlens/provenance.py`)

**Keys.** A publisher holds an Ed25519 key pair $(sk, pk)$. The public record `name.pub.json` contains the name, $pk$ and a fingerprint

```math
\mathrm{fp}(pk) = \mathrm{SHA\text{-}256}(pk)_{[0:80\,\text{bits}]}
```

rendered as five groups of four hex digits, for out-of-band comparison by a human.

**Signing.** For a file with bytes $F$, the publisher builds a manifest

```math
M = \big(\texttt{version},\ \texttt{file\_name},\ H(F),\ |F|,\ \texttt{publisher},\ \texttt{signed\_at},\ \texttt{claims},\ \texttt{parent},\ pk\big),
\qquad \sigma = \mathrm{Sign}_{sk}\big(C(M)\big)
```

Here $H$ is SHA-256 and $C$ is canonical JSON: sorted keys, minimal separators, UTF-8. `claims` holds free-form assertions (for example `ai_generated=no`, `captured=camera`). `parent` optionally names the hash of a source asset, forming an edit lineage. The pair $(M, \sigma)$ is written to `<file>.provenance.json`.

**Verification** is a total function with five outcomes, evaluated in this order:

```mermaid
stateDiagram-v2
    [*] --> UNSIGNED: no manifest
    [*] --> Parse
    Parse --> INVALID: malformed JSON / key
    Parse --> SigCheck
    SigCheck --> INVALID: Verify(pk, σ, C(M)) fails
    SigCheck --> HashCheck
    HashCheck --> TAMPERED: H(F) ≠ M.sha256
    HashCheck --> TrustCheck
    TrustCheck --> VERIFIED: fp(pk) ∈ T and T[fp].pk = pk
    TrustCheck --> UNTRUSTED: otherwise
```

The signature is checked *before* the hash. That way a forged or edited manifest is reported as `INVALID` (an attack on the claim) rather than `TAMPERED` (an attack on the content).

**Security argument.** Assume Ed25519 is EUF-CMA secure and SHA-256 is second-preimage resistant. Then an adversary without $sk$ cannot cause any byte string $F'$ that the key holder never signed to verify as `VERIFIED` under a trusted $pk$:
- forging $\sigma'$ for a new $M'$ breaks EUF-CMA;
- reusing an honest $(M,\sigma)$ requires $H(F') = H(F)$ with $F' \neq F$, a second preimage.

**Trust is bound to the full 256-bit key, not the name.** An impostor can generate a key and *claim* to be "BBC News", but it verifies only as `UNTRUSTED` (test `test_impostor_key_not_trusted`). The trust store is indexed by the 80-bit display fingerprint, but acceptance additionally requires constant-time equality of the full public key. So a fingerprint second preimage (~2⁸⁰ work) does not confer trust (test `test_fingerprint_collision_not_trusted`).

**Explicit non-goals and known gaps**

| Property | Status |
|---|---|
| Truth of `claims` | ✗ A signature attests *who asserted*, not *that it is true*. |
| Trusted time | ✗ `signed_at` is self-asserted. An RFC 3161 timestamp authority would fix this. |
| Revocation | ✗ There is no key-revocation list or expiry yet. |
| Robustness to transcoding | ✗ The hash is byte-exact, so platform recompression yields `TAMPERED`. Robust alternatives are perceptual hashing, watermarking, or C2PA's re-signing on edit. |
| Lineage verification | ✓ `verify_chain` walks `parent` hashes from the newest file back to the original. The chain status is the worst step. A parent that is claimed but absent is `BROKEN`; a parent that is present but modified is `TAMPERED` (`spyhack truth chain`, tests `test_chain_*`). |
| Key distribution | ◐ This is a social problem: readers must learn the right fingerprint out of band (website, printed QR, verified profile). |

### 5.2 Credibility checker (`spyhack/truthlens/credibility.py`)

The checker detects *techniques*, not falsehoods. The rules operationalise categories from the inoculation ("prebunking") literature [Roozenbeek & van der Linden 2019; Cook et al. 2017]:

| Check | Sev. | Detector | Technique family |
|---|---|---|---|
| `clickbait-headline` | med | the first line (≤ 25 words) uses headline cues: talks to the reader ("you"), withholds the point ("This…", "Here's why…"), list or quiz format, hype words. Chosen on the development half of a public clickbait corpus (§5.6). | Curiosity gap |
| `source-lookalike` | **crit** | a URL in the text, or the reported source URL, matches §3.2 against news outlets (`bbc-news.co`) | Impersonation |
| `conspiracy` | high | "they don't want you to know", "do your own research", "cover-up", … | Conspiracy |
| `share-pressure` | high | "share before it's deleted", "forward to everyone", … | Virality engineering |
| `sensational` | med | "shocking", "bombshell", "you won't believe", … | Emotion |
| `fear` | med | "poisoned", "deadly", "catastrophic", … | Emotion |
| `anonymous-authority` | med | "experts say", "a friend who works at…" | Fake experts |
| `unsourced-stats` | med | ≥ 1 numeric claim (`%`, `million`, `deaths`, …) and no citation marker | Unverifiable precision |
| `absolute` | low | "100% proven", "undeniable", "doctors are being silenced" | Overclaiming |
| `shouting` | low | ≥ 3 all-caps words of length ≥ 4, making up > 5% of tokens | Emotion |
| `exclaim` | low | ≥ 3 `!` at a density > 2% of tokens | Emotion |
| `no-sources` | low | > 60 words and no citation marker | Unverifiable |

The verdict thresholds are $(20, 50)$: *no red flags / treat with caution / high risk*. The output always ends with a "before you share" checklist: original source, independent corroboration, reverse image search, date, provenance signature, emotional state.

| Sample | Findings | Σw | Score | Verdict |
|---|---|---|---|---|
| `viral_post.txt` (fake-BBC link, conspiracy, share pressure, unsourced 87%) | 8 | 190 | 100 | HIGH RISK OF DISINFORMATION |
| `news_report.txt` (attributed, cited, measured tone) | 0 | 0 | 0 | NO RED FLAGS FOUND |

**Honest limitation.** A calm, well-written falsehood scores 0, and any URL counts as a "citation". This tool reduces the success rate of *manipulative* content. It is not a truth oracle, and presenting it as one would itself be a disinformation risk.

### 5.3 Usage

```bash
spyhack truth keygen "Manchester News Desk" --out newsdesk         # publisher, once
spyhack truth sign photo.jpg --key newsdesk.key --publisher "Manchester News Desk" \
       --claim ai_generated=no --claim captured=camera
spyhack truth trust newsdesk.pub.json --store trust.json            # reader, once
spyhack truth verify photo.jpg --store trust.json                   # exit 0 iff VERIFIED
spyhack truth sign web.jpg --key desk.key --publisher "Desk" --parent <sha256 of photo.jpg>
spyhack truth chain web.jpg photo.jpg --store trust.json            # walk the edit history
spyhack truth check post.txt --url https://bbc-news.co/...          # credibility
spyhack web                                                         # drop any image, clip, page or text on the TruthLens tab
spyhack bench fetch && spyhack bench run --tool truth               # §5.6
```

### 5.4 Visual demonstration

The TruthLens dashboard tab (§2.1) makes the protocol visible to non-specialists. A generated photo of a flooded street is signed on capture by a (fictional) photographer, then cropped and captioned by a (fictional) newsroom. The edit's manifest links to the original by hash. The scenarios, all verified live by `verify_chain` with fresh keys:

| Scenario | What the attacker did | Result | What the judge sees |
|---|---|---|---|
| Genuine | nothing | `VERIFIED` | two green cards, four ✓ each, "derived from" arrow |
| Altered | added a shark to the published image | `TAMPERED` | signed hash vs actual hash, side by side |
| Impersonator | re-signed the fake as "Manchester Evening Bulletin" with a new key | `UNTRUSTED` | same name; the key fingerprint in red next to the real one |
| Claims rewritten | changed `location` in the signed manifest | `INVALID` | signature check ✗ |
| Fake history | pointed `parent` at an original that does not exist | `BROKEN` | a "missing original" card |
| Unsigned | stripped the manifest | `UNSIGNED` | "nobody vouches for this file" |

A side panel separates **identity** (who signed; proved) from **claims** (what they assert; attributed, not proved). The text checker highlights each manipulation technique in place and explains it in one sentence.

### 5.5 Media evidence inspector (`spyhack/truthlens/media.py`): works on the judges' own files

Drop any file on the TruthLens tab, or POST it to `/api/truth/file`. TruthLens identifies the type from its magic bytes, not its name. Text and saved web pages go to the technique detector (HTML is converted to text, never rendered). Images and clips get an **evidence report**, produced by dependency-free parsers written for hostile input:

| Evidence | Parsed from | Finding (sev.) | What it can and cannot tell you |
|---|---|---|---|
| Declared AI generation | XMP `Iptc4xmpExt:DigitalSourceType` = `trainedAlgorithmicMedia`, `compositeWithTrainedAlgorithmicMedia`, … (the IPTC vocabulary written by Adobe Firefly, Google tools and others) | `declared-ai` (high) | Strong when present; removed by any re-save, so absence proves nothing |
| Generator settings | PNG `tEXt`/`iTXt`/`zTXt` chunks named `parameters`, `prompt`, `workflow`, … (Stable Diffusion front-ends, ComfyUI) | `generator-settings` (high) | Shows the actual prompt as evidence |
| Generator name | Known AI tool names in metadata | `generator-name` (med) | Could be generated *or* merely edited with it |
| Content Credentials | C2PA JUMBF in JPEG APP11, PNG `caBX`, or anywhere in the file | `c2pa-present` (info) | Detected but **not yet validated**: we point to `c2patool` (§10) |
| Camera | EXIF Make, Model, DateTimeOriginal (our own TIFF/IFD parser) | `camera` / `no-camera` (info) | Check against the story's date and place; trivially editable |
| Editing history | EXIF Software, XMP CreatorTool | `edited-with` (low for Photoshop/GIMP/…) | Editing ≠ deception, but it is not the camera original |
| Location | EXIF GPS IFD present | `gps` (low) | Compare with the claimed location; a privacy warning for your own photos |
| Provenance | TruthLens manifest, if supplied | `signature` / `unsigned` (info) | §5.1 |
| Damage | Any structural parse error | `malformed` (low) | Partial evidence; crafted files often look like this |

Verdicts are *nothing alarming in the file itself* / *check before trusting* / *declared as AI-generated*. The report always ends with next steps (reverse image search, compare date and place, validate C2PA, ask the sharer) and states the file's SHA-256 so it can be cited.

**Bundled samples** (synthetic, made by us): `samples/media/ai_generated_flood.png` (declares AI generation and embeds a generator prompt; score 70, *declared as AI-generated*), `edited_street_photo.jpg` (fictional camera, Photoshop, GPS; score 16), and `screenshot_no_metadata.png` (nothing to go on, and the report says exactly that). Random bytes, truncated files and files that claim one type but contain another are tested to never crash (`test_media_garbage_never_crashes`).

**What it deliberately does not do:** pixel-level "AI or not" classification. Such detectors are easily fooled by re-compression and adversarial noise, are biased towards the generators they were trained on, and give a confident-looking number that cannot be explained. We prefer evidence the user can check over a score they have to trust.

### 5.6 Benchmark: accuracy on real and fake examples (`spyhack bench run --tool truth`)

Full report: [`benchmarks/truthlens/RESULTS.md`](benchmarks/truthlens/RESULTS.md). Data is fetched on demand and git-ignored.

**1. Technique detector on real headlines.** Clickbait corpus (Chakraborty et al., ASONAM 2016): 16,000 clickbait and 16,000 conventional news headlines. The headline cues were chosen on a hash-selected development half, and the held-out half (15,883 headlines) is reported. "Flagged" means at least one manipulation finding.

| Version | Precision | Recall | False-positive rate | F1 |
|---|---|---|---|---|
| v1 (article rules only) | 0.668 | 0.057 | 0.029 | 0.105 |
| **v2 (+ headline cues)** | **0.939** | **0.771** | **0.051** | **0.847** |

ROC AUC of the score: 0.861.

**2. Negative control: it does not detect falsehood, and that is by design.** LIAR (Wang, ACL 2017) test split: 802 PolitiFact-rated statements, *true / mostly-true* vs *false / pants-fire*. AUC **0.487**, which is chance. Fewer than 1% of statements are flagged under every label, from *true* to *pants-fire*. Calm lies carry no manipulation cues, so a style detector cannot catch them. This is the measured reason TruthLens never says "fake", and why provenance exists.

**3. Provenance against tampering.** 5,000 random edits to a signed image (bit flips, byte changes, insertions, deletions, truncation, appends): **5,000 / 5,000 TAMPERED**. Edits to each of the 8 signed manifest fields: 8 / 8 INVALID. Impersonator key: UNTRUSTED. A benign re-encode is also reported as TAMPERED, which is the known limitation of byte-exact hashing (§5.7).

### 5.7 Limits and misuse

| Risk | Our position and mitigation |
|---|---|
| **False positives** | 5.1% of conventional news headlines trip a headline cue (§5.6), usually by addressing the reader as "you". So a single medium finding scores 18, below the *treat with caution* threshold of 20: one cue alone never produces a warning. Each finding names the phrase that triggered it, so a reader can disagree. |
| **Bias** | The cues are English-only and tuned on US and UK news headlines, so other languages and dialects are untested, and informal or community writing styles may be flagged more often. Rules are visible and fixed rather than learned from labels, which makes bias auditable, but not absent. We have not measured per-group error rates. That is the next evaluation. |
| **State-actor evasion** | A capable adversary writes calmly, cites real-looking sources and strips metadata, and the technique detector will score them 0 (the LIAR result shows exactly this). Metadata evidence can be forged. What a state actor **cannot** do is produce a valid signature from a key it doesn't hold. That is why the long-term defence is provenance from trusted publishers, and the heuristic layers are labelled as heuristics. |
| **Free-speech risk** | TruthLens is built so that it cannot be used as a censor's "fake news" classifier. It outputs "here is how this tries to persuade you" and "here is who signed it", never "false". It is meant for the reader's own judgement, not for takedowns. An emotive post about a real injustice will be flagged for emotion, and the UI explains that strong feelings are a reason to *check*, not proof of falsehood. Signing is voluntary, and an unsigned post is reported as *unknown origin*, not *untrustworthy*. Otherwise anonymous whistleblowers and citizen journalists would be penalised. |
| **Centralising trust** | The trust store is per user: each reader decides which keys they trust. There is no TruthLens authority that can de-platform a publisher. |
| **Benign changes look like tampering** | Byte-exact hashing reports a harmless re-compression as TAMPERED. C2PA solves this by having each editing tool re-sign (we model that with `parent` chains). Perceptual hashing is future work. |
| **Misuse by bad actors** | The detector's rules are public, so propagandists could use it to "launder" their style. This is accepted: the cues are already widely published, and teaching readers the same cues (inoculation) helps defenders more than attackers. |

### 5.8 Real-world fit: a regional newsroom picture desk

The user is the duty picture editor at a regional news outlet, during a breaking flood story. User-generated photos are arriving by email and messaging apps.

1. **Triage (seconds).** Drop each incoming photo onto TruthLens. An *AI-generated* declaration or embedded generator prompt is an instant reject. Camera, date and GPS are compared with where and when the sender says they were.
2. **Verify (minutes).** For promising images, follow the next steps: reverse image search for earlier copies, and contact the sender. Record the SHA-256 from the report in the desk log.
3. **Publish with provenance.** Sign the published crop with the newsroom's key, with `--parent` set to the contributor's original. Readers and other outlets can now walk the chain (§5.4), and any later alteration of the picture shows as TAMPERED.
4. **Correct the record.** When a fake goes viral "from" the outlet, show that it does not verify against the newsroom's published fingerprint.

**Second user: members of the public.** The same tab works for someone about to share a viral post. The headline and body are checked for manipulation techniques and the "before you share" checklist is shown. This is the inoculation use case: learning the tricks makes people harder to fool by them.

---

## 6. DarkMesh: Going Dark

### 6.1 System model and assumptions

- **Nodes** are laptops or phones with a battery and an IEEE 802.11 radio. Power, cellular and internet backhaul are unavailable.
- **Connectivity** is a time-varying graph $G(t) = (V, E(t))$. Edges exist between nodes on the same layer-2 segment (a phone hotspot, an ad-hoc network, or an AP with no uplink). The graph is generally **partitioned**, and partitions are bridged intermittently by mobile nodes ("data mules").
- **Clocks** are loosely synchronised: offline devices drift, and we tolerate up to 24 h of skew.
- **Adversary:** a Dolev–Yao-style attacker *within radio range* who can observe, inject, replay, delay and drop frames, and can join as any number of nodes. The adversary cannot break the cryptographic primitives or compromise honest nodes' keys.
- **Delivery semantics:** best-effort, eventually-delivered under contact conditions (§6.5), at-most-once to the application (de-duplicated), unordered. The display order uses the sender's timestamp.

### 6.2 Identities and envelopes (`crypto.py`, `message.py`)

Each node holds an Ed25519 signing pair $(sk_s, pk_s)$ and an X25519 agreement pair $(sk_e, pk_e)$. The **node identifier is self-certifying**:

```math
\mathrm{id} = \mathrm{SHA\text{-}256}(pk_s)_{[0:128\,\text{bits}]}
```

An identifier therefore cannot be claimed without the matching private key. There is no PKI and no registration.

An **envelope** is a JSON object

```math
e = (v,\ t,\ \texttt{from},\ pk_s,\ ts,\ exp,\ \texttt{body}),\qquad
\sigma = \mathrm{Sign}_{sk_s}\big(C(e)\big),\qquad
\mathrm{ID}(e) = \mathrm{SHA\text{-}256}\big(C(e)\big)_{[0:128\,\text{bits}]}
```

It is transmitted as `e ∪ {sig: σ, hops: h}`. The message ID is a hash of the *signed content* and excludes both `sig` and `hops`. As a result:
- a relay cannot alter content without changing the ID and invalidating $\sigma$;
- signature malleability cannot mint duplicate IDs;
- `hops` is the only mutable field (advisory and unauthenticated, see §6.6).

**Message types**

| `t` | Body | Default TTL | Purpose |
|---|---|---|---|
| `hello` | `{name, enc: pk_e}` | 1 h (re-announced every 300 s) | Discovery; distributes X25519 keys for DMs |
| `post` | `{text}` | 3 d | Public broadcast |
| `sos` | `{text, lat?, lon?}` | 2 d | Emergency broadcast with an optional position |
| `pin` | `{lat, lon, kind, note}` | 7 d | Map annotation: `water, shelter, medical, power, food, comms, danger, meet, info` |
| `dm` | `{to, sealed:{epk, n, ct}}` | 7 d | End-to-end encrypted direct message |

**Validation pipeline**, applied to every received envelope in this order (cheapest checks first):

1. de-duplicate by $\mathrm{ID}$; known IDs are dropped before any cryptography;
2. structural checks: version, type, size ≤ 8,000 B;
3. self-certification: $\mathrm{SHA\text{-}256}(pk_s)_{[0:128]} = \texttt{from}$, otherwise *spoofed*;
4. $\mathrm{Verify}_{pk_s}(\sigma, C(e))$, otherwise *forged or altered*;
5. temporal checks: $exp \ge now$, $ts \le now + 24\,\text{h}$, and $exp - ts \le 30\,\text{d}$;
6. $0 \le hops \le 12$;
7. type-specific body schema, including coordinate ranges;
8. per-sender rate limit: ≤ 60 envelopes per 60 s sliding window.

Only envelopes that pass every step are stored. An attacker therefore cannot pre-empt a legitimate message by sending an invalid copy with the same ID.

### 6.3 Direct-message encryption

To send plaintext $m$ from A to B, given B's $pk_e^B$ learned from a `hello`:

```math
\begin{aligned}
(esk, epk) &\leftarrow \mathrm{X25519.Gen}() \\
Z &= \mathrm{X25519}(esk,\ pk_e^B) \\
K &= \mathrm{HKDF\text{-}SHA256}\big(\mathrm{IKM}{=}Z,\ \mathrm{salt}{=}\varnothing,\ \mathrm{info}{=}\texttt{"darkmesh/1 dm"} \,\|\, epk,\ L{=}32\big) \\
n &\xleftarrow{\$} \{0,1\}^{96} \\
c &= \mathrm{ChaCha20\text{-}Poly1305.Enc}\big(K,\ n,\ m,\ \mathrm{AD}{=}\mathrm{id}_A \,\|\, \texttt{">"} \,\|\, \mathrm{id}_B\big)
\end{aligned}
```

The body `{to: id_B, sealed: {epk, n, c}}` is then wrapped in an envelope signed by A. The construction is structurally analogous to HPKE Base mode (RFC 9180), but it is not wire-compatible with it.

| Property | Mechanism |
|---|---|
| Confidentiality against relays and eavesdroppers | ECIES-style KEM + AEAD. Relays only ever hold $c$. |
| Sender authenticity | The outer Ed25519 envelope signature. |
| Binding of the ciphertext to (sender, recipient) | AD $= \mathrm{id}_A\|\mathrm{id}_B$. If adversary $X$ strips A's envelope and re-signs the sealed blob as its own, B computes AD with $\mathrm{id}_X$ and AEAD decryption fails, which prevents surreptitious forwarding. |
| Nonce safety | $K$ is single-use (a fresh $esk$ per message), so nonce reuse under one key cannot occur. |
| Forward secrecy | **Sender-side only.** Compromise of B's long-term $sk_e^B$ exposes all past DMs to B. Fixing this needs a ratchet, such as Signal's double ratchet, which is future work. |
| Replay | ID de-duplication during the lifetime, plus a signed `exp` after it. |
| Length hiding | Plaintext is padded to a multiple of 256 bytes (2-byte length prefix) before encryption, so the ciphertext reveals a size *bucket*, not the length. "ok" and a 200-character message look identical (`test_dm_padding_hides_length`). Text is capped at 4,000 UTF-8 bytes, cut on a character boundary. |
| Metadata privacy | ◐ `from`, `to`, timestamp and hop count are still visible to anyone in range. The dashboard inspector prints exactly this, under "What any relay learns". See §6.6. |

### 6.4 Dissemination: flooding plus anti-entropy (`node.py`)

Wire frames are UTF-8 JSON datagrams:

```text
{"k":"msg",  "src":<id>, "m":<envelope>}               data
{"k":"inv",  "src":<id>, "ids":[<id>, … ≤200]}         inventory (summary vector)
{"k":"want", "src":<id>, "to":<id>, "ids":[… ≤64]}     pull request, addressed
```

**Mechanism 1: hop-limited flooding (rumour mongering).** On first acceptance of an envelope with $h < 12$, a node re-broadcasts it once with $h+1$. Within a connected component of $N$ nodes and hop-diameter ≤ 12, this costs exactly $N$ transmissions and $\sum_v \deg(v) = 2\lvert E\rvert$ receptions, of which $2\lvert E\rvert - (N-1)$ are duplicates that the ID check discards before any cryptographic work.

**Mechanism 2: pull-based anti-entropy** [Demers et al. 1987]. Every tick (5 s in the interactive client, 60 s in the simulation), each node broadcasts an `inv` frame listing its ≤ 200 most recent unexpired message IDs. A receiver computes the set difference with its own store and sends a `want` for up to 64 missing IDs, addressed to the advertiser. Only the addressee answers, with `msg` frames and $h+1$. This is epidemic routing in the sense of Vahdat & Becker (2000), and makes the system a delay-tolerant network [Fall 2003]. Partitions heal whenever any node carries state across them.

```mermaid
sequenceDiagram
    participant U as University group
    participant D as Dev (data mule)
    participant S as Salford group
    U->>D: flood: pin(water), post(warm space)
    Note over D: physically moves; no link to U any more
    D->>S: inv [id₁…id₂₀₀]
    S->>D: want [missing ids]
    D->>S: msg × k   (hops+1)
    S->>D: inv […, id(SOS), …]
    D->>S: want [id(SOS)]
    S->>D: msg(SOS)
    Note over D: returns to University
    D->>U: SOS delivered (2 relays)
    U->>D: dm(alice→chloe), D stores ciphertext only
    Note over D: returns to Salford
    D->>S: dm delivered, chloe decrypts
```

### 6.5 Delivery condition (informal)

Let $m$ be created at time $t_0$ with expiry $t_e$. Consider a *journey*: a sequence of contacts $(u_0{=}\text{origin}, u_1, \dots, u_k{=}v)$ at times $t_0 \le t_1 \le \dots \le t_k < t_e$. Suppose that during each contact $(u_{i-1}, u_i)$:

- (a) the contact lasts at least $\lceil B_i / 64 \rceil$ ticks plus one round trip, where $B_i$ is the number of IDs $u_i$ is missing from $u_{i-1}$'s inventory window;
- (b) $m$ is among $u_{i-1}$'s 200 most recent unexpired messages; and
- (c) frame loss is not persistent. Inventories are re-sent every tick, so with independent per-frame loss $p$ the expected number of extra ticks is geometric with mean $p/(1-p)$.

Then $v$ receives $m$. The argument is by induction on $i$: at the start of contact $i$, $u_{i-1}$ holds $m$, so it appears in $u_{i-1}$'s `inv` by (b). $u_i$ requests it, and receives it within the bound in (a).

Notes:
- The hop limit bounds **flooding** only. Anti-entropy forwarding saturates `hops` at 12 but does not stop, as is appropriate for a delay-tolerant network. Propagation is bounded by expiry and the inventory window.
- Condition (b) is the main scalability limit (§10).

### 6.6 Threat model: properties and mitigations

| Threat (adversary in radio range) | Outcome | Mechanism / residual risk |
|---|---|---|
| Forge a message as another node | **Prevented** | Self-certifying IDs + Ed25519 (tests `test_spoofed_sender_rejected`, simulation) |
| Alter a message in transit | **Prevented** | ID = hash of the signed content; signature check |
| Read DMs | **Prevented** | §6.3 |
| Replay old messages | **Mitigated** | De-duplication during the lifetime; signed `exp` afterwards |
| Pre-empt an ID with a bad copy | **Prevented** | Only validated envelopes are stored |
| Flood with junk from one identity | **Mitigated** | 60 msg/min per sender, 8 KB size cap, frame-schema checks |
| Sybil flooding (many identities) | **Residual** | Per-identity rate limits don't bound Sybils. Needs proof-of-work stamps or web-of-trust admission. |
| Manipulate the `hops` field | **Residual (availability only)** | Setting `hops=12` stops further *flooding* (anti-entropy still spreads the message). It cannot affect integrity. |
| `want` amplification | **Residual (bounded)** | A forged `want` naming a victim makes the victim broadcast ≤ 64 stored messages. Limited to the local broadcast domain, so there is no off-segment reflection. |
| Drop or jam | **Out of scope** | Physical-layer denial of service. Redundancy comes from multiple paths and mules. |
| Traffic analysis | **Partly mitigated** | Lengths are hidden by padding. Sender, recipient, time and hop count remain visible. That is the price of routing with no server. Fixes are listed in §10: sealed-sender (sign *inside* the ciphertext) and recipient tags that rotate per message. |

Every frame-level field is treated as hostile. Junk frames are covered by the fuzz-style test `test_garbage_frames_ignored`, and type confusion, invalid IDs and oversized inputs are all rejected.

### 6.7 Offline navigation (`geo.py`)

Distances use the haversine formula on a sphere of radius $R = 6\,371\,000$ m. Bearings use the forward-azimuth formula:

```math
\begin{aligned}
a &= \sin^2\!\tfrac{\Delta\varphi}{2} + \cos\varphi_1\cos\varphi_2\,\sin^2\!\tfrac{\Delta\lambda}{2}, \qquad d = 2R\,\arcsin\sqrt{a} \\
\theta &= \operatorname{atan2}\!\big(\sin\Delta\lambda\cos\varphi_2,\ \cos\varphi_1\sin\varphi_2 - \sin\varphi_1\cos\varphi_2\cos\Delta\lambda\big) \bmod 360^\circ
\end{aligned}
```

- **Meeting points:** a `pin` with kind `meet` is how a group agrees where to go. It travels in the same signed envelope as chat, so it can't be faked or moved by a relay. Every device then gets distance, bearing and walking time to it offline, and the dashboard draws the route on the map (scene 8, or *show route* in the inspector). Chat (`/dm`) and navigation (`/near meet`) therefore use one channel: "meet at the pin" is a message *and* a destination.
- **Compass point:** sector $\lfloor(\theta + 11.25^\circ)/22.5^\circ\rfloor \bmod 16$ of the 16-point rose.
- **Walking time:** $d / (4.5\ \text{km/h})$.

**Error budget (engineering view).**

| Term | Size | Note |
|---|---|---|
| Spherical vs. WGS-84 ellipsoid | ≤ ~0.5 % of $d$ | Vincenty's formulae would remove this |
| Great-circle vs. walkable path | typically +20–40 % in cities | Straight-line distance is a **lower bound**. Treat the time estimate as optimistic. |
| Bearing drift along the path | negligible below ~10 km | The initial bearing is close to constant at city scale |
| Position input | dominant | User-entered or GPS-receiver coordinates. GPS satellites still work in a blackout. Only network-assisted positioning fails. |

Validation: Manchester → London computes to 255–265 km (`test_geo`).

### 6.8 Transport engineering (`transport.py`)

- **Socket setup:** UDP on port 47474, with `SO_BROADCAST` and `SO_REUSEADDR`. Each frame goes to the limited broadcast address `255.255.255.255` **and** to the directed broadcast of every local adapter (e.g. `169.254.255.255` on a cable, `192.168.43.255` on an Android hotspot). Windows sends the limited broadcast out of only one adapter, so without the directed broadcasts a second adapter (the cable, or a hotspot next to a VPN or virtual adapter) would hear nothing. On Windows, the adapter list and real prefix lengths come from `Get-NetIPAddress` (which also reports link-local addresses that `getaddrinfo` omits), refreshed every 10 s so a cable plugged in mid-demo is picked up. Broadcasts are never forwarded by routers, which keeps the domain local by design.
- **Learned peers:** the source address of every frame received from another node becomes a unicast target for 120 s. If broadcast works in only one direction, unicast replies close the loop.
- **Unicast peers:** `--peer host:port` (terminal) or "Other laptop's IP" (dashboard) adds unicast for APs with *client isolation*, which silently blocks client-to-client broadcast. This is common on public and consumer hotspots.
- **Duplicate suppression of rejected frames:** a frame now often arrives by several routes, so IDs of rejected messages are remembered (last 512) and a forgery is reported once, not once per route.
- **802.11 broadcast is unacknowledged** and is sent at a basic rate with no MAC-layer retransmission, so loss rates are materially higher than for unicast. DarkMesh does not depend on any single frame arriving: anti-entropy re-advertises every tick.
- **Frame sizes (measured):**

  | Frame | Size |
  |---|---|
  | `hello` | 386 B |
  | `post` (100-char text) | 427 B |
  | `pin` | 405 B |
  | `dm` (100-char text) | 606 B |
  | `inv` (200 IDs) | **7,060 B** |

  Data frames fit in one 1,500 B MTU. A full `inv` is IP-fragmented into about 5 fragments, so its delivery probability is $(1-p)^5$. This motivates compact digests (§10).
- **Steady-state control overhead:** about 7 KB per node per tick, which is about 1.4 KB/s per node at a 5 s tick. With 50 nodes in one broadcast domain, that is about 0.56 Mbit/s of airtime at basic rates. Acceptable, but it is the first thing to optimise.
- **Persistence:** SQLite (`~/.darkmesh/mesh.db`) gives crash-consistent storage, so a node that reboots or runs out of battery resumes with its store intact. Expired messages are purged every tick.
- **Failure modes**

  | Failure | Effect | Handling |
  |---|---|---|
  | Node crash or power loss | Temporary loss of a relay | Store persists; resync via `inv` on restart |
  | AP client isolation | No broadcast reach | `--peer` / dashboard unicast; learned peers |
| Windows Firewall on a "Public" network | Inbound frames silently dropped | One-time rule (§6.10); `spyhack mesh doctor` detects it; the dashboard shows the command |
  | Burst loss / fragments dropped | Missed `inv` or `msg` | Retried next tick (idempotent) |
  | Clock skew > 24 h | Messages rejected as implausible | Operator corrects the clock. The bound is a deliberate trade-off against replay windows. |
  | Store growth | Disk use | Bounded by TTL (≤ 30 d) and the rate limit. There is no hard quota yet. |

### 6.9 Scenario evaluation: the Manchester blackout (`spyhack mesh sim`)

**Setup:**
- Nine nodes in three mutually unreachable groups: University (3), Piccadilly (3, including the adversary *mallory*) and Salford (2).
- One data mule, *dev*, who moves University → Piccadilly → Salford → University → Salford.
- The in-memory radio model delivers frames only along the current edge set.

| Tracked item | Origin | Reached | Path |
|---|---|---|---|
| `pin: water @ University` | alice | **9 / 9** | flood + mule |
| `pin: shelter @ Piccadilly` | ben | **9 / 9** | flood + mule |
| `post: warm space` | ana | **9 / 9** | flood + mule |
| `SOS` | chloe (Salford) | **6 / 9** | Salford → dev → University: the intended recipients. Piccadilly was not revisited. |
| `DM alice → chloe` | alice | **6 / 9** stored, **1 / 9** readable | ciphertext carried by dev; only chloe decrypts |
| Malicious messages (1 spoofed sender, 1 altered content) | mallory | **0 / 2 accepted** | each rejected by both in-range neighbours (4 rejection events): "spoofed" and "bad signature" |

Total radio frames: 692. The simulation is deterministic apart from key material, and is asserted in `test_blackout_simulation`. It also prints offline directions: amir → SOS location is "4.1 km W (277°)".

**Graphical version (`spyhack web` → DarkMesh, `spyhack/darkmesh/demo.py`).** The same story runs on a live map, driven by the unmodified `Node`, `Store` and crypto code over a `TracingNetwork`: an in-memory radio that records every delivered frame so the browser can animate it. Links are recomputed from geographic distance every tick (500 m range). The mule therefore genuinely *walks* into range, and dragging any node changes the topology. Packets are colour-coded: public, SOS, encrypted, forged. The device inspector shows each node's store, signature status, offline directions to pins, and for DMs either the plaintext (recipient) or the real `InvalidTag` failure plus ciphertext (everyone else). Free play lets you send posts, SOS and DMs from any node, or trigger Mallory's attack at any time. Asserted by `test_mesh_demo_full_scenario`, `test_mesh_links_follow_distance` and `test_mesh_free_play_dm`.

### 6.10 Running on real hardware

```bash
spyhack mesh init alice                 # writes ~/.darkmesh/identity.json (0600 where supported)
spyhack mesh chat                       # join the segment on UDP 47474
> hello, is anyone out there?           # public post
> /here 53.4668 -2.2339                 # set own position
> /pin water Bottled water, Kilburn Building
> /near water                           # sorted by distance, with bearing and walking time
> /dm bob meet at the library at 6      # end-to-end encrypted
> /sos Elderly neighbour needs insulin, flat 4B
> /peers   /inbox   /stats   /help   /quit
```

Two nodes on one host: `--home ./a --port 47501 --peer 127.0.0.1:47502` and `--home ./b --port 47502 --peer 127.0.0.1:47501`. We verified discovery, posts, pins and E2E DMs between two separate OS processes over real UDP sockets.

**Two laptops, no router, no internet (the stage demo, `spyhack/darkmesh/live.py`).**

| Step | What to do |
|---|---|
| Link | Phone hotspot with **mobile data off** (Android allows this; iPhones need data on to offer a hotspot), *or* one Ethernet cable with Wi-Fi off (both laptops self-assign 169.254.x.x within about 30 s). Windows' own "Mobile hotspot" needs an internet connection to share, so it can't be used. |
| Firewall, once per laptop | A hotspot or cable is a "Public" network to Windows, and inbound UDP is dropped. In an administrator PowerShell: `New-NetFirewallRule -DisplayName "DarkMesh UDP 47474" -Direction Inbound -Protocol UDP -LocalPort 47474 -Action Allow -Profile Any` |
| Check | `spyhack mesh doctor` on both: lists adapters, checks the firewall rule, then listens for 12 s and prints `FOUND <name> at <ip>`. |
| Run | `spyhack web` on both → **DarkMesh Live** → name → *Join the mesh*. The identity is kept in `~/.darkmesh/identity.json`; messages in `~/.darkmesh/live.db`. *Clear history* wipes messages but keeps the identity. |

`test_two_devices_talk` runs this exact path (two `LiveMesh` instances, real UDP, SQLite on disk): discovery, a post, an encrypted DM, a forgery rejected exactly once, history surviving a restart, and reset. Between two processes on one Windows laptop sharing port 47474, discovery by broadcast alone took about 1 s.

### 6.11 Works when systems fail

The criterion is "Wi-Fi off; devices joining and leaving", so we test exactly that, on the real stack rather than a simulation:

```bash
spyhack mesh drill      # 8/8 checks in ~0.6 s; also run by pytest (test_offline_drill_real_udp_rejoin)
```

| Step | What happens | Checked |
|---|---|---|
| 1 | Three nodes (alice ↔ dev ↔ chloe; alice and chloe out of range of each other) start on **real UDP sockets bound to 127.0.0.1**. No network adapter, Wi-Fi or internet is involved, so it runs in aeroplane mode. | alice and chloe learn each other's keys through dev |
| 2 | chloe's "battery dies": the socket is closed and the SQLite file is closed | |
| 3 | While chloe is gone, alice pins a meeting point and sends chloe an encrypted DM | dev stores both; dev **cannot decrypt** the DM |
| 4 | chloe "powers on": a fresh node object, with a new socket and a reopened database, reloads identity and messages from disk | chloe's database still holds alice's key *before* reconnecting; anti-entropy then delivers everything missed |
| 5 | chloe reads the DM and asks for directions | plaintext correct; "287 m ESE (113°), ~4 min walk" to the meeting point |

**Failure behaviour, by design.**

| Failure | Behaviour |
|---|---|
| Wi-Fi and mobile data off | Two or more laptops still mesh over a phone hotspot that has **no SIM or uplink**, an ad-hoc network, or an Ethernet cable. A hotspot is only a radio, and DarkMesh needs no DNS, DHCP server, internet or clock sync beyond ±24 h. On one machine, nodes mesh over loopback (`--peer 127.0.0.1:PORT`), as in the drill. |
| Devices leave mid-conversation | Nothing is lost. Messages are stored (SQLite) by every node that has them, and re-offered every tick. |
| Devices join late | A new or returning device receives the backlog through anti-entropy (it asks for what it is missing). |
| Network splits into islands | Each island keeps working. Any person who walks between islands merges them (data mule, §6.9). |
| Broadcast blocked (client isolation) | `--peer host:port`, or "Other laptop's IP" in the dashboard, falls back to unicast. Once either side hears the other, learned-peer unicast takes over automatically. |
| Several adapters (VPN, virtual switches, cable + Wi-Fi) | A directed broadcast goes out on every adapter, not only the default one |
| Send fails on a dead interface | The error is swallowed per target. The node keeps running, and the next tick retries. |

### 6.12 Practicality

| Concern | Answer |
|---|---|
| **Devices** | Any laptop with Python 3.10+. No special hardware, root or radio firmware. Android phones should run the same code under Termux (`pkg install python python-cryptography`), but we have not tested that, and a native app is future work (§10). A phone's hotspot can be the "network". |
| **Battery** | Idle cost is one small inventory frame per node per tick (5 s in chat; the protocol works at 60 s). There is no always-on scanning, no server polling and no heavy crypto: one Ed25519 verify per *new* message, and duplicates are dropped before any crypto. A longer tick trades delivery latency for battery, and is the right setting for a multi-day outage. |
| **Range** | Wi-Fi: about 30–100 m indoors and more line-of-sight. The live map uses 500 m as an optimistic outdoor figure to keep the scenario readable. Range is extended by people, not antennas: every device relays, and a walking data mule bridges kilometres. For km-scale links, LoRa radios (e.g. Meshtastic) are the natural next transport (§10). |
| **Use under stress** | Three things matter: type to talk, `/sos <text>`, `/near`. `/sos` is one line and attaches your position. Messages show "direct" or "via N relays", so people know whether help is nearby. `/near` sorts resources by distance with a compass direction and walking time, so no map reading is needed. The map demo uses large colour-coded packets and plain-language captions. |
| **Abuse in a crisis** | Forged official-looking messages are impossible (signatures). Spam is rate-limited per sender. Sybil floods remain a residual risk (§6.6). |
| **Cost** | Free software on devices people already own |

---

## 7. Requirements traceability and verification

| ID | Requirement | Design element | Verified by |
|---|---|---|---|
| R1 | Every verdict is explainable | `Finding` model; additive score (§3.1) | All analyser tests assert specific check IDs |
| R2 | Detect homoglyph, IDN, typosquat, brand-in-subdomain and combosquat lookalikes | §3.2 | `test_impersonation_detected` (8 cases) |
| R3 | No false positives on legitimate or innocuous domains | Legitimate short-circuit, precision guards | `test_legitimate_or_unrelated_not_flagged` (11 cases), `test_legitimate_sample_is_clean` |
| R4 | Detect the major phishing classes, including link-less BEC and auth-passing IDN | §4.3 | `test_phishing_samples` (4), `test_userinfo_trick_and_rtlo` |
| R5 | Total functions on hostile input | Defensive parsing | `test_garbage_input_does_not_crash`, `test_garbage_frames_ignored` |
| R6 | Detect any post-signing change to content | SHA-256 in the signed manifest | `test_provenance_detects_tampering` |
| R7 | Detect forged or edited manifests | Ed25519 over canonical JSON | `test_provenance_detects_forged_manifest` |
| R8 | Trust is bound to the key, not the claimed name or a short fingerprint | Full-key comparison | `test_impostor_key_not_trusted`, `test_fingerprint_collision_not_trusted`, `test_provenance_untrusted_without_trust` |
| R9 | Flag manipulation techniques; stay quiet on sourced reporting | §5.2 | `test_viral_post_high_risk`, `test_sourced_news_is_clean`, `test_unsourced_statistics` |
| R10 | Mesh messages are authentic and unaltered | §6.2 | `test_message_sign_and_validate`, `test_spoofed_sender_rejected` |
| R11 | Bounded message lifetime | Signed `exp` | `test_expired_rejected` |
| R12 | DM confidentiality | §6.3 | `test_dm_end_to_end` (third party cannot decrypt; plaintext absent from the wire) |
| R13 | Multi-hop delivery | Flooding | `test_multi_hop_flood_line_topology` (5-node line, 3 relays) |
| R14 | Partition tolerance and key discovery across partitions | Anti-entropy | `test_store_and_forward_heals_partition`, `test_dm_across_partition_and_peer_discovery` |
| R15 | Correct offline navigation | §6.7 | `test_geo` |
| R16 | End-to-end scenario | All of §6 | `test_blackout_simulation`, `test_mesh_demo_full_scenario` |
| R17 | Measured effectiveness on real email | §4.5 benchmark, temporal hold-out | `spyhack bench run`; metric code in `test_confusion_metrics`, `test_roc_auc_perfect_and_random`, `test_split_is_temporal_for_phishing` |
| R18 | Legitimate list mail and own-domain impersonation handled | §4.3 | `test_mailing_list_reply_to_not_flagged`, `test_display_name_uses_recipient_domain` |
| R19 | Edit history is verifiable | `verify_chain` | `test_chain_verified_then_parent_tampered`, `test_chain_missing_parent_is_broken`, `test_truth_demo_scenarios` |
| R20 | Relays cannot read DMs they carry (shown to users) | §6.3 + inspector | `test_mesh_demo_full_scenario` |
| R21 | Dashboard never renders email HTML; rejects cross-site / rebinding requests | §2.1 | `test_meta_has_spans_and_links_but_no_html`, `test_web_pages_and_csp`, `test_web_rejects_foreign_host_and_non_json` |
| R22 | PhishGuard survives hostile and odd input | §4.8 | `test_mutated_emails_never_crash` (450 mutated emails), `test_odd_text_inputs` |
| R23 | Forged authentication results are not trusted | §4.4 | `test_foreign_authentication_results_ignored` |
| R24 | TruthLens accepts any file a judge brings, never crashes | §5.5 | `test_media_samples`, `test_media_garbage_never_crashes`, `test_upload_routes_text_and_html`, `test_web_file_upload` |
| R25 | TruthLens accuracy is measured on public labelled data | §5.6 | `spyhack bench run --tool truth`; `test_clickbait_cues_only_on_headline`, `test_provenance_experiment_small` |
| R26 | DarkMesh works with no Wi-Fi, and with devices leaving and rejoining | §6.11 | `test_offline_drill_real_udp_rejoin` (real UDP + SQLite) |
| R27 | DM ciphertext hides message length | §6.3 | `test_dm_padding_hides_length` |
| R28 | Two real devices message each other over a bare local link, from the dashboard | §6.10 | `test_two_devices_talk`, `test_directed_broadcast_uses_real_prefix`, `test_learned_peers_and_targets_deduplicated` |

```bash
pytest -q          # 83 passed
```

---

## 8. Performance

Measured single-threaded on a Qualcomm Snapdragon (ARMv8) laptop, Windows 11, Python 3.14.3:

| Operation | Throughput |
|---|---|
| PhishGuard full analysis (the 7 sample emails, repeated) | ~**300 emails/s** |
| PhishGuard on the real benchmark corpus (5,452 emails, many large HTML messages, including archive decompression) | ~**100 emails/s** |
| `spyhack mesh drill` (3 nodes, real UDP + SQLite, 8 checks) | ~**0.6 s** end to end |
| DarkMesh envelope validation (canonicalise + SHA-256 + Ed25519 verify + schema) | ~**7,800 envelopes/s** |
| DarkMesh DM open (X25519 + HKDF + ChaCha20-Poly1305) | ~**16,900 DMs/s** |

CPU is not a bottleneck on any realistic workload. For DarkMesh, airtime and battery are the binding constraints (§6.8), not computation.

---

## 9. Repository layout

```text
spyhack/
├── common/
│   ├── findings.py      Finding/Report model, additive scoring, terminal renderer
│   └── domains.py       lookalike engine: IDNA decode, eTLD+1, skeletons, Levenshtein, 4 detectors
├── phishguard/
│   ├── analyzer.py      RFC 5322/MIME parsing (raw-header, crash-proof), HTML link extraction, 36 checks, spans
│   └── benchmark.py     corpus download, in-memory parsing, temporal split, ROC/PR metrics, reports
├── truthlens/
│   ├── provenance.py    Ed25519 manifests, trust store, 5-state verifier, lineage chains
│   ├── credibility.py   12 manipulation-technique detectors (incl. headline cues) + checklist
│   ├── media.py         evidence inspector for images/clips: EXIF, XMP, PNG text chunks, C2PA markers
│   ├── benchmark.py     clickbait held-out test, LIAR negative control, provenance mutation fuzzing
│   └── demo.py          provenance-chain scenarios for the dashboard
├── darkmesh/
│   ├── crypto.py        identities, self-certifying IDs, sealed DMs
│   ├── message.py       envelope construction and 8-stage validation
│   ├── store.py         SQLite store-and-forward database (thread-safe)
│   ├── node.py          flooding, anti-entropy, rate limiting, delivery
│   ├── transport.py     UDP transport: per-adapter directed broadcast, learned + manual unicast peers; in-memory radio
│   ├── geo.py           haversine, bearing, compass, walking time
│   ├── chat.py          interactive terminal client
│   ├── live.py          real node behind the dashboard's DarkMesh Live tab (two-laptop demo)
│   ├── sim.py           Manchester blackout scenario (terminal)
│   ├── drill.py         offline drill: real UDP on loopback, a node dies and rejoins from disk
│   └── demo.py          step-able, distance-based map scenario with frame tracing
├── web/                 dashboard: stdlib HTTP server + static/ (HTML, CSS, vanilla JS; strict CSP)
└── cli.py               `spyhack` command (phish, truth, mesh, bench, web)
benchmarks/              PhishGuard RESULTS.md, roc.svg, results.json, baseline_v1.json; truthlens/ (data/ is git-ignored)
samples/                 emails/ (5 phishing + 2 legitimate), articles/ (1 viral + 1 sourced), media/ (3 synthetic images)
tests/                   83 pytest cases
DEMO.md                  three 3-minute pitches, one per challenge, with the Wi-Fi-off procedure
QA.md                    expected judge questions and our answers
```

---

## 10. Limitations and future work

**PhishGuard**
- *Evaluation.* §4.5 is a real benchmark, but its legitimate mail is from 2002–03. Next steps:
  - add modern legitimate mail (for example consented personal inboxes, or the Enron corpus for business mail);
  - report per-sender-type results;
  - fit the weights $w$ by L2-regularised logistic regression on the development split. The additive form of §3.1 is exactly a linear log-odds model, so explanations are preserved.
- *Recall.* About 40% of held-out phishing scores below 25. Most of it links to free hosting (`*.r2.dev`, `*.web.app`, IPFS gateways). A domain-age or reputation feed would help, but it breaks "offline-first", so it would be optional.
- *Coverage.*
  - Replace the curated suffix list with the full Public Suffix List, including private suffixes like `github.io`.
  - Replace the ~30-entry confusables table with Unicode `confusables.txt`.
  - Add organisation-specific protected-domain lists.
- *Deployment.* An Outlook or Thunderbird add-in; a milter for MTAs; trusting `Authentication-Results` only for the local `authserv-id`; automatic submission to the NCSC Suspicious Email Reporting Service.

**TruthLens**
- Validate C2PA certificate chains (today we only detect them), and verify our manifests inside C2PA.
- Measure false-positive rates per language and dialect, and per outlet type (§5.7). Extend the cues beyond English.
- RFC 3161 trusted timestamps, and key revocation and expiry.
- Embed manifests in XMP metadata, and interoperate with C2PA.
- A browser extension. Perceptual hashing for robustness to benign transcoding.

**DarkMesh**
- *Scalability of reconciliation.* Replace the 200-ID list with a compact digest so a full summary fits in one MTU. For example, a Bloom filter needs $m = -n\ln p/(\ln 2)^2 \approx 1{,}917$ bits ≈ 240 B for $n{=}200$ at $p{=}1\%$. Alternatives are range-based set reconciliation or Merkle-tree sync. This removes the inventory-window condition (b) of §6.5.
- *Security.* Sealed-sender DMs and rotating recipient tags to hide who talks to whom; a forward-secret ratchet for DMs, proof-of-work or web-of-trust admission against Sybils, a signed hop budget, and authenticated `want` frames.
- *Interoperability.* RFC 8785 (JCS) canonicalisation for cross-language implementations. Python's shortest-round-trip float repr is stable within Python but is not a cross-language standard.
- *Transports.* Bluetooth LE, Wi-Fi Direct and LoRa (e.g. Meshtastic radios, km-scale range at low bit-rate), with fragmentation and priority queues so SOS traffic goes first.
- *Clients.* Android client, offline vector tiles for Greater Manchester, and a storage quota with priority-aware eviction.

---

## 11. References

- Demers, A. et al. (1987). *Epidemic algorithms for replicated database maintenance.* Proc. 6th ACM PODC.
- Vahdat, A. & Becker, D. (2000). *Epidemic routing for partially-connected ad hoc networks.* Tech. Rep. CS-2000-06, Duke University.
- Fall, K. (2003). *A delay-tolerant network architecture for challenged internets.* Proc. ACM SIGCOMM.
- Roozenbeek, J. & van der Linden, S. (2019). *Fake news game confers psychological resistance against online misinformation.* Palgrave Communications 5, 65.
- Cook, J., Lewandowsky, S. & Ecker, U. K. H. (2017). *Neutralizing misinformation through inoculation.* PLOS ONE 12(5): e0175799.
- Sinnott, R. W. (1984). *Virtues of the haversine.* Sky and Telescope 68(2), 159.
- Unicode Technical Standard #39: *Unicode Security Mechanisms* (confusable skeletons).
- **Email:** RFC 5322 (message format), RFC 7208 (SPF), RFC 6376 (DKIM), RFC 7489 (DMARC), RFC 8601 (Authentication-Results).
- **Domain names:** RFC 3492 (Punycode), RFC 5891 (IDNA2008).
- **Cryptography:** RFC 8032 (EdDSA), RFC 7748 (X25519), RFC 5869 (HKDF), RFC 8439 (ChaCha20-Poly1305), RFC 9180 (HPKE).
- **Serialisation and time:** RFC 8785 (JSON Canonicalization), RFC 3161 (Time-Stamp Protocol).
- C2PA: *Coalition for Content Provenance and Authenticity, Technical Specification.*
- Chakraborty, A., Paranjape, B., Kakarla, S. & Ganguly, N. (2016). *Stop Clickbait: Detecting and preventing clickbaits in online news media.* Proc. IEEE/ACM ASONAM.
- Wang, W. Y. (2017). *"Liar, liar pants on fire": A new benchmark dataset for fake news detection.* Proc. ACL.
- IPTC: *Digital Source Type vocabulary* (`trainedAlgorithmicMedia` and related terms).
- DSIT / Home Office: *Cyber Security Breaches Survey* (annual).
- NCSC: *Problem Book* (cross-cutting problems), and the *Suspicious Email Reporting Service* (report@phishing.gov.uk).

---

## 12. Data, safety and ethics

- **Only synthetic, fictional or public data.** Every sample email, article, image and person in the demos was written or generated by us. The organisations *Manchester Evening Bulletin*, *Priya Shah (freelance photographer)*, *Fictional Optics* and the DarkMesh characters are fictional. IP addresses come from documentation ranges (`198.51.100.0/24`, `203.0.113.0/24`). The lookalike domains in the samples (e.g. `paypa1.com`) are illustrative only: PhishGuard treats every link as a string and never contacts any host.
- **Public benchmark corpora, used under their terms.**
  - Nazario phishing corpus: CC BY 4.0, attributed in §4.5.
  - SpamAssassin public corpus: parsed in memory only, never sent into a live mail system, as its owners require.
  - Clickbait corpus: Chakraborty et al. 2016, cited as its README requests.
  - LIAR: Wang 2017.
  - All are downloaded on demand to the git-ignored `benchmarks/data/` and never redistributed.
- **No live targets.** Nothing in this repository sends email, scans hosts or contacts third-party services. DarkMesh only talks to the local network segment.
- **AI assistance.** AI coding tools were used during the build, as the rules permit. Every design decision is documented above with its reasoning, and [`QA.md`](QA.md) records why we did things the way we did.

---

## Team

Martin Donadini, Mason Fung, Radin Khalaj (Shawarma Police)
Built at Spyhack 2026
