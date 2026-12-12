# Demo script

One dashboard, three tools, about seven minutes. Everything runs offline on one laptop.

```bash
pip install -e .
spyhack web            # open http://127.0.0.1:8026
```

**Positioning:** PhishGuard is the main competition entry, DarkMesh is the technical showpiece and TruthLens is the complementary innovation. All three share one idea: *every verdict comes with the evidence behind it*.

---

## 1. PhishGuard (main entry, about 3 minutes)

**Pitch (one sentence):** PhishGuard explains *why* an email is phishing, in plain English and on the email itself, then walks you through reporting it to the NCSC. Unlike a filter, it teaches the person who has to decide.

| Click | What the judges see | What to say |
|---|---|---|
| *Lookalike PayPal* | Score 100. `paypa1.com` is circled in the From line, the link table shows *"https://www.paypal.com/…" really opens paypal.com.account-verify.top*, and the urgency phrases are highlighted in the text | "Every point of that score is a sentence a person can understand. The breakdown bar adds up to the verdict." |
| *"Your IT desk"* | Score 71, *Pretends to be your own organisation* | "This is the most common phish in our real-world benchmark: a fake IT notice using *your* domain name. We added this check because the benchmark data showed it." |
| *GOV.UK passport update*, then *Cycling club list* | Both score 0 | "Legitimate mail passes, including a mailing list that rewrites Reply-To. Version 1 flagged lists. The benchmark caught that, so we fixed it." |
| Scroll to **What to do now** | Steps: don't click → forward to `report@phishing.gov.uk` (SMS: 7726) → delete → what to do if you already clicked | "Detection only helps if it ends in a report, which lets the NCSC take the site down." |
| Open `benchmarks/RESULTS.md` | ROC curve, before/after table | "We tested on 1,302 real phishing emails and 4,150 legitimate ones. On 2025 phishing that we never looked at while tuning: precision 0.83, recall 0.61, false-positive rate 2.9%. AUC went from 0.55 to 0.87. We list the threats to validity too." |

## 2. DarkMesh (showpiece, about 3 minutes)

**Pitch:** When the power and the mobile network are down, phones still have Wi-Fi radios. DarkMesh turns them into a signed, encrypted, store-and-forward network: messages hop between devices and are carried across the city by people moving between groups.

Open the **DarkMesh** tab and press **Next step** for each scene. Every dot on the map is a real protocol frame produced by the same code as `spyhack mesh chat`.

| Step | On screen | What to say |
|---|---|---|
| 1 Blackout | Three groups, links only inside each group (500 m radio range) | "No internet, no server, no route between the groups." |
| 2 Share | Blue packets flood inside each group; the matrix fills group by group | "A message is flooded to every device in range, de-duplicated by its hash." |
| 3 SOS | Red packet; only Salford hears it | "Chloe's SOS has nowhere to go… yet." |
| 4 Mallory | Orange packets, a "✗ rejected" burst at Ben and Bea, reasons in the event log | "Forged sender: rejected, because the ID is the hash of the public key. Altered text: rejected, because the signature fails. A malicious relay can drop messages, never fake them." |
| 5–6 Dev cycles | The green "data mule" moves; its 500 m circle touches each group and sync traffic flows | "Dev's phone advertises the IDs it holds and asks for the ones it's missing. Bridging a partition takes one person walking." |
| 7 Reply | Violet encrypted packet from Alice | "End-to-end encrypted with X25519 and ChaCha20-Poly1305." |
| 8 Delivered | "🔓 decrypted" at Chloe. The inspector opens on **Dev's device**: *🔒 carrying it for chloe, cannot read it (InvalidTag)* plus the ciphertext | "Dev carried it the whole way and the decryption genuinely fails. Click Chloe: plaintext. Click any pin: offline distance and compass bearing." |

**Free play:** drag any person to a group and watch the sync. Send a DM from anyone to anyone. Press *Mallory attacks* at any time.

**Real devices (strongly recommended if there's time):** two laptops on one phone hotspot.

```bash
spyhack mesh init alice      # laptop A          spyhack mesh init bob   # laptop B
spyhack mesh chat                                  spyhack mesh chat
> /here 53.4668 -2.2339                            > /here 53.4700 -2.2400
> /pin water Bottled water at the library          > /near
> /dm bob meet at the library 18:00                > /inbox   (a third laptop relays it but cannot read it)
```

If the network blocks broadcast, add `--peer <other-ip>:47474` on both sides.

## 3. TruthLens (complement, about 1.5 minutes)

**Pitch:** Detecting fakes after the fact is a losing arms race. TruthLens lets honest publishers *prove* what they published, and it shows readers the persuasion tricks without pretending to judge truth.

| Click | On screen | What to say |
|---|---|---|
| *Genuine photo, genuine edit* | Two green cards: the newsroom's captioned edit ← the photographer's original, each with four ✓ checks | "Each edit is signed and points to its source by hash, so you can walk back to the camera." |
| *Picture altered after publishing* | A shark appears; "Picture matches its signed fingerprint ✗", with the signed and actual hashes side by side | "One changed byte and it's rejected." |
| *Re-signed by an impersonator* | Same name, fingerprint in red next to the real one | "Anyone can call themselves the Manchester Evening Bulletin. Nobody else can hold its key." |
| *Claims rewritten* | Forged manifest | "Changing the location breaks the signature." |
| *What a signature proves* panel | Identity ✓, integrity ✓, claims = "the signer's word" | "We're explicit: a signature proves who, not whether they're right." |
| Text check → *viral post* | Phrases highlighted, with a one-line explanation of each trick | "Not 'true or false', but 'here's how this is trying to make you feel'." |

---

### Backup plan

If the browser misbehaves, the same stories run in the terminal: `spyhack phish samples/emails/*.eml`, `spyhack mesh sim`, `spyhack truth chain …`. The organisations in the TruthLens demo (*Manchester Evening Bulletin*, *Priya Shah*) are fictional.
