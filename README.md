# Spyhack 2026: PhishGuard · TruthLens · DarkMesh

> **Three offline-first, explainable security tools** for when you can't trust your inbox, your news feed or your network.

**Abstract.** We present three tools that share one codebase and one design philosophy: *every verdict must be decomposable into human-auditable evidence*.

- **PhishGuard** addresses the NCSC Problem Book question *"How do we make phishing a thing of the past?"* It is a deterministic, rule-based email analyser with 35 checks. On a temporal hold-out of real 2025 phishing, it reaches precision 0.83 at a 2.9% false-positive rate (ROC AUC 0.87). Its central component is a Unicode-aware *lookalike-domain engine*: visual-skeleton matching, bounded Levenshtein distance, and brand-in-subdomain and combosquat detection. Every finding is explained in plain English, so each analysis doubles as user training.
- **TruthLens** addresses disinformation from two directions. Cryptographic *provenance* uses Ed25519-signed, C2PA-inspired manifests to establish **who** published a byte string and that it is unaltered. A *manipulation-technique detector*, grounded in inoculation theory, flags the rhetorical signatures of misinformation without pretending to adjudicate truth.
- **DarkMesh** is a serverless, delay-tolerant messaging system for infrastructure collapse. Every message is an Ed25519-signed envelope. Messages spread by de-duplicated flooding when nodes are connected, and by pull-based anti-entropy (epidemic store-and-forward) when the network is partitioned. Direct messages are sealed with ephemeral X25519 + HKDF-SHA256 + ChaCha20-Poly1305. Offline great-circle navigation runs on shared map pins. A live-map dashboard animates the real protocol: partitions, a data mule, an SOS, rejected forgeries and relays that carry ciphertext they cannot open.

Everything runs offline on commodity hardware. The only third-party dependency is [`cryptography`](https://cryptography.io). **64 automated tests pass.** PhishGuard is benchmarked on 5,452 real emails, with a temporal hold-out (§4.5).

**How to read this project.** **PhishGuard** is our main competition entry. **DarkMesh** is the technical showpiece. **TruthLens** is the complementary innovation. All three can be demonstrated from one local dashboard (`spyhack web`, §2.1). [`DEMO.md`](DEMO.md) is a seven-minute, click-by-click demo script with a one-sentence pitch per tool.

---

## Contents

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

---

## 1. Challenge mapping

| Challenge | Problem statement | Our contribution | Entry point |
|---|---|---|---|
| 🎯 **Main: From Manchester with Love** | NCSC Problem Book (cross-cutting): *"How do we make phishing a thing of the past?"* | **PhishGuard**: explainable phishing analysis that detects, educates and routes reports to the NCSC Suspicious Email Reporting Service | `spyhack phish` |
| 🕵️ **Side: No Time to Lie** | Build a tool that helps decide whether something is real and defeats disinformation | **TruthLens**: signed provenance (`keygen / sign / trust / verify`) plus a credibility checker for manipulation techniques | `spyhack truth` |
| 📡 **Side: Going Dark** | No internet, power or signal: build a decentralised system to navigate and communicate | **DarkMesh**: a serverless, encrypted, store-and-forward mesh with SOS and offline navigation | `spyhack mesh` |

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
spyhack bench fetch && spyhack bench run                # PhishGuard benchmark on public corpora (~45 MB)
pytest -q                                               # 64 passed
```

`python -m spyhack …` works without installing. Requires Python ≥ 3.10. Developed and tested on Python 3.14.3 / Windows 11 (ARM64).

### 2.1 The dashboard (`spyhack web`)

A zero-dependency local web app (stdlib `http.server`, vanilla JS, no CDN, no map tiles) with one tab per tool. It produces every result by calling the same library code as the CLI.

| Tab | What it shows |
|---|---|
| **PhishGuard** | A gallery of sample emails, or paste your own. The verdict comes with a 0–100 meter and a **score breakdown bar** whose segments are the findings that add up to it. The email is shown **as plain text** (its HTML is never rendered), with the triggering phrases highlighted and the sender circled. A table shows what each link displays vs where it really goes. Findings are grouped by family, followed by the **NCSC reporting workflow**: don't click → forward to `report@phishing.gov.uk` / text 7726 → delete → recovery steps if you already clicked. |
| **TruthLens** | A **visual provenance chain**: a photographer's signed original ← a newsroom's signed, captioned edit. Six scenarios: genuine, picture altered, re-signed by an impersonator (same name, different fingerprint), claims rewritten, invented history, unsigned. Each step shows four checks, the fingerprints and the claims, plus a panel spelling out what a signature does and does not prove. Below that, a text checker highlights manipulation techniques with a one-line, plain-language explanation of each. |
| **DarkMesh** | A **live map** of the Manchester blackout (§6.9) driven by the real `Node`/`Store`/crypto stack, with links computed from distance (500 m radio range). Step through eight scenes, or press *Play all*, and watch animated packets: floods inside groups, Mallory's forgeries rejected, the data mule bridging partitions, the SOS crossing the city, and an encrypted reply delivered. **Drag** anyone to move them, **send** posts, SOS or private messages from any node, and **inspect** any device to see what it holds. Relays show `🔒 cannot decrypt (InvalidTag)` plus the ciphertext; the recipient shows the plaintext. A message × device matrix tracks delivery. |

Hardening: binds to 127.0.0.1. A strict CSP (`script-src 'self'`, no inline script) and all dynamic text inserted via `textContent`. State-changing requests need `Content-Type: application/json` and a localhost `Host` header, which defeats simple cross-site POSTs and DNS rebinding. Request bodies are capped at 2 MB, and sample files are served only from a fixed allow-list.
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

Secure email gateways remove the bulk of phishing. The residual risk sits with the messages that get past them, which arrive in front of a human who has seconds to decide. Generic advice ("be vigilant") gives that human nothing actionable. PhishGuard's thesis is that phishing becomes obsolete only when **the attacker's tricks stop working on the human as well as on the filter**. So the tool optimises for *explained detection*: a verdict, the specific evidence, and the next action (report it to the NCSC's Suspicious Email Reporting Service).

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

### 4.3 Check catalogue (35 checks)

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

**Caveat:** these headers are only trustworthy when added by *your own* boundary MTA. An attacker can pre-insert forged ones lower down. A production deployment must filter on the receiving server's `authserv-id`. We deliberately rely on authentication results only as *supporting* evidence: the critical-severity detectors (lookalikes, attachments) are independent of them. Sample `05` shows why that matters: it passes SPF, DKIM and DMARC because the attacker owns `xn--micrsoft-qbh.com`, yet it scores 100.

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
| **v2 (current)** | **≥ 25** | **0.826** | **0.601** | **0.029** | **0.696** |
| **v2 (current)** | ≥ 60 | 0.936 | 0.243 | 0.004 | 0.386 |
| v2, content-only (all auth-header checks removed) | ≥ 25 | 0.814 | 0.555 | 0.029 | 0.660 |

ROC AUC (test): **0.866** for v2, 0.545 for v1 and 0.843 for v2 content-only.

![ROC curve on the held-out test split](benchmarks/roc.svg)

**What the benchmark taught us.** The per-check firing rates showed that v1 had **false-positive generators**:
- `return-path` fired on 69% of legitimate mail;
- `reply-to` fired on 19%, nearly all of it mailing lists;
- one-word threat terms (*fine*, *court*) fired constantly.

We fixed these (§4.3) and added three checks for the patterns behind most missed phishing:
- fake "your own IT department" senders (`display-name-recipient`);
- the victim's address pasted into the subject (`recipient-in-subject`);
- mailbox-takeover stories (`lang-account-lure`).

The test split was not inspected while doing this. On it, the false-positive rate at the *suspicious* threshold fell from 31% to 2.9% while recall rose from 0.47 to 0.60.

**Threats to validity (stated, not hidden).**
1. **Era mismatch.** The legitimate corpus is from 2002–03. The *content-only* configuration removes the header checks most exposed to this, and it loses only 0.02 AUC.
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

---

## 5. TruthLens: No Time to Lie

Post-hoc detection of synthetic media is an adversarial arms race whose detectors degrade as generators improve. TruthLens therefore separates two questions that are often conflated:

1. **Provenance** (*who published these exact bytes, and are they unaltered?*). This question is cryptographically decidable.
2. **Credibility** (*does this content exhibit known manipulation techniques?*). This question is heuristic, and we label it as such.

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
| Metadata privacy | ✗ `from`, `to`, timestamps and sizes are visible to anyone in range. |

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
| Traffic analysis | **Not protected** | Metadata is in the clear (§6.3). |

Every frame-level field is treated as hostile. Junk frames are covered by the fuzz-style test `test_garbage_frames_ignored`, and type confusion, invalid IDs and oversized inputs are all rejected.

### 6.7 Offline navigation (`geo.py`)

Distances use the haversine formula on a sphere of radius $R = 6\,371\,000$ m. Bearings use the forward-azimuth formula:

```math
\begin{aligned}
a &= \sin^2\!\tfrac{\Delta\varphi}{2} + \cos\varphi_1\cos\varphi_2\,\sin^2\!\tfrac{\Delta\lambda}{2}, \qquad d = 2R\,\arcsin\sqrt{a} \\
\theta &= \operatorname{atan2}\!\big(\sin\Delta\lambda\cos\varphi_2,\ \cos\varphi_1\sin\varphi_2 - \sin\varphi_1\cos\varphi_2\cos\Delta\lambda\big) \bmod 360^\circ
\end{aligned}
```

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

- **Socket setup:** UDP on port 47474 to the limited broadcast address `255.255.255.255`, with `SO_BROADCAST` and `SO_REUSEADDR`. Limited broadcast is never forwarded by routers, which keeps the domain local by design.
- **Unicast peers:** `--peer host:port` adds unicast for APs with *client isolation*, which silently blocks client-to-client broadcast. This is common on public and consumer hotspots.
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
  | AP client isolation | No broadcast reach | `--peer` unicast |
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

```bash
pytest -q          # 64 passed
```

---

## 8. Performance

Measured single-threaded on a Qualcomm Snapdragon (ARMv8) laptop, Windows 11, Python 3.14.3:

| Operation | Throughput |
|---|---|
| PhishGuard full analysis (mean over the 5 original sample emails) | ~**408 emails/s** |
| PhishGuard on the real benchmark corpus (5,452 emails, many large HTML messages) | ~**117 emails/s** |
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
│   ├── analyzer.py      RFC 5322/MIME parsing, HTML link extraction, 35 checks, highlight spans
│   └── benchmark.py     corpus download, in-memory parsing, temporal split, ROC/PR metrics, reports
├── truthlens/
│   ├── provenance.py    Ed25519 manifests, trust store, 5-state verifier, lineage chains
│   ├── credibility.py   11 manipulation-technique detectors + checklist
│   └── demo.py          provenance-chain scenarios for the dashboard
├── darkmesh/
│   ├── crypto.py        identities, self-certifying IDs, sealed DMs
│   ├── message.py       envelope construction and 8-stage validation
│   ├── store.py         SQLite store-and-forward database (thread-safe)
│   ├── node.py          flooding, anti-entropy, rate limiting, delivery
│   ├── transport.py     UDP broadcast/unicast transport; in-memory radio simulator
│   ├── geo.py           haversine, bearing, compass, walking time
│   ├── chat.py          interactive terminal client
│   ├── sim.py           Manchester blackout scenario (terminal)
│   └── demo.py          step-able, distance-based map scenario with frame tracing
├── web/                 dashboard: stdlib HTTP server + static/ (HTML, CSS, vanilla JS; strict CSP)
└── cli.py               `spyhack` command (phish, truth, mesh, bench, web)
benchmarks/              RESULTS.md, roc.svg, results.json, baseline_v1.json (data/ is git-ignored)
samples/                 emails/ (5 phishing + 2 legitimate), articles/ (1 viral + 1 sourced)
tests/                   64 pytest cases
DEMO.md                  seven-minute demo script and pitches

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
- RFC 3161 trusted timestamps, and key revocation and expiry.
- Embed manifests in XMP metadata, and interoperate with C2PA.
- A browser extension. Perceptual hashing for robustness to benign transcoding.

**DarkMesh**
- *Scalability of reconciliation.* Replace the 200-ID list with a compact digest so a full summary fits in one MTU. For example, a Bloom filter needs $m = -n\ln p/(\ln 2)^2 \approx 1{,}917$ bits ≈ 240 B for $n{=}200$ at $p{=}1\%$. Alternatives are range-based set reconciliation or Merkle-tree sync. This removes the inventory-window condition (b) of §6.5.
- *Security.* A forward-secret ratchet for DMs, proof-of-work or web-of-trust admission against Sybils, a signed hop budget, and authenticated `want` frames.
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
- NCSC: *Problem Book* (cross-cutting problems), and the *Suspicious Email Reporting Service* (report@phishing.gov.uk).

---

## Team

Built at Spyhack 2026.
