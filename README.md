# Spyhack 2026: PhishGuard · TruthLens · DarkMesh

> Three offline-first tools for when you can't trust your inbox, your news feed or your network.

| Challenge | Our answer | Command |
|---|---|---|
| 🎯 **Main: From Manchester with Love.** NCSC Problem Book, cross-cutting problem: *"How do we make phishing a thing of the past?"* | **PhishGuard**: an explainable phishing analyser that tells you *why* an email is dangerous, so every email you check also teaches you | `spyhack phish` |
| 🕵️ **Side: No Time to Lie.** A tool to decide if something is real and defeat disinformation | **TruthLens**: cryptographic content provenance (sign → verify) plus a manipulation-technique detector | `spyhack truth` |
| 📡 **Side: Going Dark.** No internet, power or signal: a decentralised system to navigate and communicate | **DarkMesh**: a serverless, end-to-end encrypted, store-and-forward mesh with offline map pins and SOS | `spyhack mesh` |

All three share one core idea: **don't ask people to trust a black box. Show them the evidence.** Every verdict comes with the specific signals that caused it, in plain English.

Everything runs **fully offline** on a laptop. There are no API keys, no cloud and no telemetry. The only dependency is `cryptography`.

---

## ⚡ Quick start (2 minutes)

```bash
git clone https://github.com/nulltype-mf/Spyhack-2026.git
cd Spyhack-2026
python -m venv .venv
# Windows: .venv\Scripts\activate     macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"

spyhack phish samples/emails/*.eml          # main challenge
spyhack truth check samples/articles/viral_post.txt
spyhack mesh sim                            # Manchester blackout simulation
spyhack web                                 # browser UI → http://127.0.0.1:8026
pytest                                      # 46 tests
```

(Without installing, `python -m spyhack ...` works too.)

---

## 🎯 PhishGuard: making phishing a thing of the past

### The problem
Phishing is still the most common first step in UK cyber attacks. Filters catch the bulk, but the ones that get through land in front of a human who has seconds to decide. Telling people to "be vigilant" doesn't work. They need to know **what exactly is wrong with *this* email**.

### What it does
PhishGuard parses a raw email (`.eml`, or the "show original" text) and runs about 30 independent checks in five families. Each finding carries a severity, a plain-English explanation and the exact evidence:

| Family | Examples of what it catches |
|---|---|
| **Sender authenticity** | SPF / DKIM / DMARC failures · lookalike sender domains · `Reply-To` going elsewhere · display-name spoofing (`"PayPal Service" <x@gmail.com>`, `"ceo@acme.co.uk" <x@gmail.com>`) |
| **Lookalike domains** | homoglyphs `paypa1.com`, `rnicrosoft.com` · **IDN/Cyrillic** `аpple.com` (`xn--pple-43d.com`) · typosquats `amazom.co.uk` · brand-in-subdomain `paypal.com.account-verify.top` · combosquats `hmrc-refund.com` |
| **Links** | link text ≠ destination · raw IP links · the `https://bank.com@evil.ip/` trick · URL shorteners · high-abuse TLDs (`.top`, `.zip`, ...) · plain-HTTP login pages · `javascript:`/`data:` links |
| **Attachments** | executables, scripts, `.iso`/`.img`/`.lnk`/`.one`, HTML smuggling · macro documents · double extensions `Refund_Form.pdf.html` · right-to-left-override filenames |
| **Social engineering** | urgency · threats · credential requests · refund/prize bait · gift-card / crypto / "new bank details" payments · secrecy ("I'm in a meeting") · generic greetings |

The lookalike engine (`spyhack/common/domains.py`) decodes punycode and folds each domain to a **visual skeleton** (Cyrillic `а`→`a`, `0`→`o`, `rn`→`m`, `vv`→`w`, ...). It then compares that skeleton against a list of commonly impersonated UK brands: HMRC, DVLA, NHS, Royal Mail, Evri, the major banks, Microsoft, PayPal and others.

```text
$ spyhack phish samples/emails/01_paypal_lookalike.eml
== Email: Your account has been limited - action required ==
Verdict: LIKELY PHISHING   (risk score 100/100)

[CRITICAL] Sender domain imitates PayPal
           The email claims to come from 'paypa1.com', a lookalike (homoglyph) of the real domain 'paypal.com'.
[CRITICAL] Link imitates PayPal
           The link goes to 'paypal.com.account-verify.top', a lookalike (brand-in-subdomain) of 'paypal.com'.
[HIGH    ] DMARC check failed
[HIGH    ] Link text does not match its destination
           The link says 'https://www.paypal.com/myaccount' but actually goes to 'paypal.com.account-verify.top'.
...
  What to do: don't click links or open attachments ...
  UK: forward it to report@phishing.gov.uk (NCSC Suspicious Email Reporting Service), or a text to 7726.
```

**Results on the included samples:** all four phishing samples (lookalike PayPal, HMRC refund with an HTML-smuggling attachment, CEO gift-card fraud with no links at all, Cyrillic-IDN Microsoft) score **100/100**. The genuine GOV.UK Notify email scores **0/100**, with zero false positives.

### Why this helps make phishing "a thing of the past"
1. **Explain, don't just block.** Each check is a teachable moment. Users learn to recognise homoglyphs, hover over links and distrust urgency, so the training effect compounds over time.
2. **It catches what filters miss.** It catches CEO fraud with no links or attachments, and IDN homoglyphs that pass SPF/DKIM/DMARC because the attacker *owns* the lookalike domain.
3. **It closes the loop.** Every suspicious verdict points the user to the NCSC Suspicious Email Reporting Service, so detections feed takedowns.
4. **It's deployable anywhere.** You can use the CLI (with a CI-friendly exit code: `0` safe, `1` suspicious, `2` phishing), use `--json` for SOC tooling and mail-gateway hooks, or point non-technical staff at the local web UI.

---

## 🕵️ TruthLens: No Time to Lie

Detecting deepfakes *after the fact* is an arms race that defenders lose as generative AI improves. TruthLens attacks the problem from both ends.

### 1. Provenance: prove what's real (`truth keygen / sign / trust / verify`)
Genuine publishers **sign** what they publish, and anyone can **verify** it offline. This is a small scheme inspired by C2PA:

* **Signing:** The publisher's Ed25519 key signs a manifest covering the file's SHA-256 hash, the publisher's name, a timestamp and optional claims (for example `ai_generated=no`, `captured=camera`). A `parent` field links derived versions, giving an edit-history chain.
* **Trust:** Readers keep a **trust store** of publisher keys, identified by fingerprint. Trust is bound to the **key, not the name**: an impostor can sign a deepfake and *claim* to be "BBC News", but it will show as `UNTRUSTED`.
* **Verification outcomes:**
  * `VERIFIED`: a trusted key signed it and the content is unchanged
  * `UNTRUSTED`: the signature is valid, but the key is unknown
  * `TAMPERED`: the content changed after signing
  * `INVALID`: the manifest itself was forged
  * `UNSIGNED`: there is no manifest

```bash
spyhack truth keygen "Manchester News Desk" --out newsdesk     # publisher, once
spyhack truth sign photo.jpg --key newsdesk.key --publisher "Manchester News Desk" --claim ai_generated=no
spyhack truth trust newsdesk.pub.json                          # reader, once
spyhack truth verify photo.jpg        # → VERIFIED / UNTRUSTED / TAMPERED / INVALID / UNSIGNED
```

### 2. Credibility check: flag manipulation (`truth check`)
No tool can honestly claim to tell truth from lies, and a tool that pretends to is itself a disinformation risk. TruthLens instead detects the **manipulation techniques** known from "prebunking" research:
* sensationalism and conspiracy framing ("they don't want you to know", "do your own research")
* pressure to share ("share before it's deleted")
* false certainty ("100% proven")
* anonymous authority ("a friend who works at the council")
* fear and outrage
* statistics with no source
* **fake news sites that impersonate real outlets**, such as `bbc-news.co`, which reuses PhishGuard's lookalike engine

It finishes with a "before you share, ask..." checklist.

```text
$ spyhack truth check samples/articles/viral_post.txt
Verdict: HIGH RISK OF DISINFORMATION   (risk score 100/100)
[CRITICAL] Source imitates BBC         'bbc-news.co' is a lookalike (combosquat) of 'bbc.co.uk'
[HIGH    ] Classic conspiracy framing  "they don't want you to know", "cover-up", ...
[HIGH    ] Pressure to share quickly   "SHARE THIS BEFORE"
...
```
The sourced news report in `samples/articles/news_report.txt` scores **0**.

---

## 📡 DarkMesh: Going Dark

When power, mobile networks and the internet fail, laptops and phones still have Wi-Fi radios and batteries. DarkMesh turns whatever devices can reach each other into a messaging and navigation network. It needs **no server, no internet and no pre-configuration**.

### How it works
* **Discovery.** Nodes broadcast signed `hello`s over UDP on the local segment. Any phone hotspot or ad-hoc Wi-Fi works with no uplink. `--peer host:port` adds unicast for networks that filter broadcast.
* **Flooding.** New messages are rebroadcast once by every node (hop-limited, de-duplicated by ID), so they spread instantly through connected groups.
* **Store-and-forward (anti-entropy).** Every node periodically advertises an **inventory** of the message IDs it holds. Neighbours reply with a **want** list and receive what they're missing. When someone walks or cycles between isolated groups (a "data mule"), the groups' stores reconcile automatically. The network **never needs to be connected all at once**.
* **Message types:** public posts · **SOS** (with location) · **map pins** (water, shelter, medical, power, food, comms, danger, meeting point) · **end-to-end encrypted DMs**.
* **Offline navigation.** Distance, compass bearing and walking time to every pin are computed locally from coordinates (haversine). You get "Drinking water: 640 m NE, ~9 min walk" with no map server or GPS service.

```mermaid
sequenceDiagram
    participant U as University group
    participant D as Dev (cyclist, data mule)
    participant S as Salford group
    U->>D: flood: water pin, warm-space post
    Note over D: cycles across the city
    D->>S: inventory [ids...]
    S->>D: want [missing ids]
    D->>S: messages
    S->>D: SOS (via same exchange in reverse)
    Note over D: cycles back
    D->>U: SOS delivered, 2 relays
    U->>D: E2E-encrypted DM for chloe (D sees only ciphertext)
    D->>S: DM delivered and decrypted by chloe
```

### Security model
| Threat | Mitigation |
|---|---|
| Forged messages / impersonation | Every envelope is **Ed25519-signed**. Node ID = `SHA-256(public key)`, so an ID cannot be claimed without the matching key |
| Relays altering content | Message ID = hash of the signed content. Only the hop counter is mutable. Altered messages fail verification and are **dropped, not relayed** |
| Eavesdropping on DMs | **Ephemeral X25519 → HKDF-SHA256 → ChaCha20-Poly1305**, with sender and recipient IDs bound as AEAD associated data. Relays carry only ciphertext |
| Replay / loops | De-duplication by message ID, hop limit (12), expiry timestamps |
| Flooding / spam | Per-sender rate limit, maximum message size, bounded inventories, expired messages purged |
| Malformed input | Strict validation of every frame. Fuzz-style junk frames are covered by tests |

### Demo: the Manchester blackout simulation
`spyhack mesh sim` plays out a scripted scenario. Three groups (University, Piccadilly, Salford Quays) are cut off from each other. A volunteer cyclist carries a device between them, while a malicious node tries to spread disinformation.

```text
== T+8  Salford: chloe sends an SOS. Nobody outside Salford can hear it
== T+10 Mallory (Piccadilly) tries disinformation: forges and alters messages
  x ben REJECTED a message: sender id does not match public key (spoofed)
  x ben REJECTED a message: bad signature (forged or altered)
== T+35 Dev reaches Salford: stores reconcile both ways (anti-entropy)
== T+85 Dev goes back to Salford and delivers the DM
  > chloe decrypted DM from alice: "Amir is cycling over with insulin, ETA 40 min. Stay put."
== Offline navigation (no map server, no GPS service: just shared pins)
  amir -> SOS location           4.1 km W (277°), ~55 min walk

Result
  pin: water @ University    reached 9/9 devices
  SOS (chloe)                reached 6/9 devices
  DM alice->chloe (E2E)      reached 6/9 devices
  forged/altered messages rejected: 4, accepted: 0
```

### Run it for real
On two or more machines on the same Wi-Fi or hotspot (no internet needed):
```bash
spyhack mesh init alice           # creates ~/.darkmesh/identity.json
spyhack mesh chat
> Hello, is anyone out there?
> /here 53.4668 -2.2339
> /pin water Bottled water at the Kilburn Building
> /near
> /dm bob meet at the library at 6
> /sos Need insulin, flat 4B
```
To run two nodes on one machine, give each its own home directory and port: `--home ./a --port 47501 --peer 127.0.0.1:47502` and `--home ./b --port 47502 --peer 127.0.0.1:47501`. This exact setup was tested: discovery, posts, pins and an encrypted DM all work between two processes.

---

## 🏗️ Architecture

```
spyhack/
├── common/
│   ├── domains.py       lookalike-domain engine (skeletons, punycode, typosquat, combosquat), shared
│   └── findings.py      explainable Finding/Report model and terminal renderer
├── phishguard/
│   └── analyzer.py      email parsing and the five check families
├── truthlens/
│   ├── provenance.py    Ed25519 manifests, trust store, verification
│   └── credibility.py   manipulation-technique detector
├── darkmesh/
│   ├── crypto.py        identities, signatures, sealed DMs
│   ├── message.py       signed envelopes and validation
│   ├── store.py         SQLite store-and-forward database
│   ├── node.py          flooding, anti-entropy sync, rate limiting
│   ├── transport.py     UDP broadcast transport and an in-memory radio simulator
│   ├── geo.py           haversine / bearing / compass / walking time
│   ├── chat.py          interactive terminal client
│   └── sim.py           Manchester blackout scenario
├── web.py               zero-dependency local web UI (PhishGuard + TruthLens)
└── cli.py               `spyhack` command
samples/                 demo emails and articles
tests/                   46 pytest tests covering all three tools
```

Design principles:
* **Explainable by construction.** The score is the capped sum of finding weights. Nothing is hidden.
* **Offline first.** There are no network calls and no model downloads, so it works in a blackout and in an air-gapped SOC.
* **Shared engines.** The lookalike-domain engine catches phishing senders *and* fake news sites.
* **Standard cryptography only.** Ed25519, X25519, HKDF and ChaCha20-Poly1305 come from `cryptography`. No home-made crypto primitives.

## 🧪 Testing
```bash
pytest -q        # 46 passed
```
The tests cover:
* lookalike detection, including negative cases such as `pineapple.com` and `officedepot.com`
* every sample email
* provenance tamper, forgery and impostor-key cases
* signature, spoofing and expiry rejection
* E2E DM confidentiality
* multi-hop flooding
* partition healing via a data mule
* cross-partition key discovery
* junk-frame robustness
* the full blackout simulation

## ⚠️ Honest limitations
* **PhishGuard** relies on heuristics. A brand-new attacker domain with no lookalike traits and neutral wording can score low. It complements mail filters; it doesn't replace them. Weights are hand-tuned, not trained.
* **TruthLens credibility** flags *manipulation techniques*, not falsehood. A calm, well-written lie can score 0. Provenance only helps once publishers adopt signing, and key distribution (how readers learn the right fingerprint) is the hard social problem.
* **DarkMesh** is a prototype:
  * UDP broadcast covers one network segment. Bridging segments needs a node on both, or a data mule.
  * Message metadata (who posts and when) is visible to anyone in range. Only DM *content* is encrypted.
  * A Sybil attacker can create many identities, which the per-sender rate limit only partly contains.
  * There is no Bluetooth or LoRa transport yet.

## 🚀 What's next
* PhishGuard as an Outlook/Thunderbird add-in, with organisation-specific protected-domain lists
* Feeding PhishGuard verdicts to the NCSC SERS API automatically
* TruthLens browser extension, embedding manifests in image metadata (XMP), and C2PA interoperability
* DarkMesh transports for Bluetooth LE and LoRa (Meshtastic radios, ~10 km range), plus an Android client
* Offline vector map tiles for Greater Manchester

## 👥 Team
Built at Spyhack 2026.
