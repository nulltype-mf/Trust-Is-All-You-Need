# Demo scripts: three 3-minute pitches

The guide gives each team **3 minutes, including questions**, and says "show it working: you're scored on what judges see". So each pitch is about **2 minutes of talking and demo, then a minute for questions**. Every pitch follows the same structure: problem → solution → demo → limits.

Answers to the questions we expect are in [`QA.md`](QA.md).

## Before any pitch (pre-flight, 2 minutes before you're called)

```bash
pip install -e .
spyhack web                    # leave running; open http://127.0.0.1:8026 in a full-screen browser
```

- [ ] Dashboard open on the right tab, **zoom 100–125%**, other windows closed.
- [ ] DarkMesh: press **Reset** so it shows 0/8.
- [ ] A terminal is open in the repo, with large font, for the backup commands.
- [ ] `benchmarks/RESULTS.md` (PhishGuard) and `benchmarks/truthlens/RESULTS.md` are open in a browser tab or preview.
- [ ] Going Dark: **no venue Wi-Fi, no internet.** Everything still works: the dashboard is on 127.0.0.1.
- [ ] DarkMesh Live (two laptops): both on the phone hotspot (mobile data off) or the Ethernet cable; `spyhack mesh doctor` says **FOUND** on both; both joined on the **DarkMesh Live** tab with a green banner; **Clear history** pressed on both. Full procedure below (§3, "Two real laptops on stage").

**If the browser fails**, every story also runs in the terminal: `spyhack phish samples/emails/*.eml`, `spyhack truth check samples/articles/viral_post.txt`, `spyhack mesh drill`, `spyhack mesh sim`.

---

## 1. PhishGuard: From Manchester with Love (main challenge)

**One sentence (say it first, with the demo already on screen):**
> "Phishing still works because the person who has to decide gets a few seconds and no evidence. PhishGuard gives them the evidence in plain English, and turns every catch into a report to the NCSC."

| Time | Do | Say |
|---|---|---|
| 0:00 | PhishGuard tab already open | The sentence above. "It's for small organisations with no security team, and for whoever triages the 'report phishing' inbox." |
| 0:15 | Click **Lookalike PayPal** | "Score 100, and every point is a sentence. `paypa1` with a digit one is circled in the From line. The link says paypal.com but goes to `paypal.com.account-verify.top`. The pressure phrases are highlighted. The breakdown bar adds up to the score: no black box." |
| 0:45 | Click **"Your IT desk"** | "This is the most common phish in our real-world test: a fake IT notice using *your own* domain. We only found it because we benchmarked, so we added a check." |
| 1:00 | Click **Cycling club list** | "Legitimate mail stays quiet, even a mailing list that rewrites Reply-To. That was a false alarm in version 1." |
| 1:10 | Scroll to **What to do now** | "Detection only matters if it ends in a report: forward to report@phishing.gov.uk, or text 7726, and the NCSC takes the site down." |
| 1:20 | Switch to `benchmarks/RESULTS.md` (ROC curve) | "1,302 real phishing emails and 4,150 legitimate ones. We tuned on 2023–24 and tested on 2025 phishing we never looked at. Precision 0.83, 2.9% false alarms, AUC up from 0.55 to 0.87." |
| 1:40 | *(optional)* drag a judge's `.eml` onto the paste box | "Give us any email and it never crashes. We fuzz-tested it with 450 mangled emails." |
| 1:45 | Limits | "Honest limits: recall is 60%. The misses are plausible notifications linking to free hosting, which rules can't judge without a reputation feed. The legitimate corpus is old, so that number needs re-measuring on modern mail. Next: an Outlook add-in and automatic reporting." |
| 2:00 | Stop. Questions. | |

**Security answer to have ready:** "Attackers can forge 'SPF pass' headers, so `--authserv` makes us trust only our own mail server's, and we flag the fake ones. The tool itself never renders the email's HTML, never fetches a link, never opens an attachment and sends nothing anywhere."

---

## 2. TruthLens: No Time to Lie

**One sentence:**
> "When a picture or post goes viral, nobody can quickly see who published it, whether it was changed, or what tricks it plays on you. TruthLens shows the evidence and says how far each piece of it can be trusted."

The guide says to be ready to *"run your tool on an article, image or clip the judges give you"*. **Lead with their file.**

| Time | Do | Say |
|---|---|---|
| 0:00 | TruthLens tab open | The sentence above. "Three layers, each with an honest confidence level: who signed it, what the file says about itself, and how the text tries to persuade you." |
| 0:15 | **"Have you got a file for us?"** Drop it on the drop zone. (No file? Click **AI image with its labels intact**.) | Read out what it found: "It declares itself AI-generated: that's the IPTC label Firefly and Google write." Or "camera, date, Photoshop, GPS: compare those with the story." Or "nothing: metadata stripped, which is normal and proves nothing. Here's what to check next." |
| 0:45 | Paste an article, or click the **viral post** sample | "Each manipulation technique is highlighted in place: the fake BBC domain, share-before-it's-deleted pressure, unsourced 87%." |
| 1:05 | Provenance chain: **Genuine photo, genuine edit**, then **Picture altered after publishing**, then **Re-signed by an impersonator** | "The newsroom's edit points back to the photographer's original by hash. Add a shark, and the fingerprint fails. Re-sign as the same newspaper: same name, wrong key, untrusted." |
| 1:30 | `benchmarks/truthlens/RESULTS.md` | "Measured on 15,883 held-out real headlines: 94% precision, 77% recall. And here's the result we're proudest of: on LIAR, a fact-checked dataset, it scores chance, 0.49. Style isn't truth. That's why TruthLens never says 'fake'." |
| 1:45 | Limits | "Metadata is easily stripped. A calm state-actor lie scores zero on style; only a signature from a key they don't hold stops them. It's English-only so far. And it's built to inform a reader, never to take content down." |
| 2:00 | Stop. Questions. | |

**Who uses it:** a regional newsroom picture desk checking user photos during breaking news (README §5.8), and anyone about to share a viral post.

---

## 3. DarkMesh: Going Dark

**One sentence:**
> "When power, mobile and internet all fail, people can't find each other or a safe place. DarkMesh lets ordinary phones and laptops pass signed, encrypted messages and map pins from device to device, carried across the city by people walking between groups."

**No venue Wi-Fi and no internet.** The map and the drill run on 127.0.0.1; the live demo runs between two laptops joined only by a phone hotspot with mobile data off (or one Ethernet cable, with Wi-Fi off).

| Time | Do | Say |
|---|---|---|
| 0:00 | Show the Wi-Fi icon is off. DarkMesh tab at 0/8. | The sentence above. "No server, no internet. Every dot you'll see is a real protocol frame from the same code that runs on laptops." |
| 0:15 | **Next step** ×2 (*Blackout*, *Groups share what they know*) | "Three groups, 500 m radio range, no route between them. Messages flood inside each group, de-duplicated by hash." |
| 0:30 | **Next step** (*SOS from Salford*) | "Chloe's SOS has nowhere to go… yet." |
| 0:40 | **Next step** (*Mallory attacks*) | "Mallory forges a message from Alice and alters Ben's. Both are rejected: the ID is the hash of the key, and the signature fails. A bad relay can drop messages, never fake them." |
| 0:55 | **Next step** ×3 (Dev cycles) | "Dev is a data mule: a digital dead drop. Dev's phone asks the groups for what it's missing and carries it across. The SOS crosses the city." |
| 1:20 | **Next step** (*Encrypted reply delivered*). The inspector opens on Dev, then Chloe, with the route drawn. | "Dev carried Alice's reply and *cannot read it*: that's the real decryption failure. 'What any relay learns': who, to whom, when, and a padded size. Chloe reads it, and gets walking directions to the meeting point Alice pinned, with no map server." |
| 1:40 | **DarkMesh Live** tab on the projected laptop. The teammate on laptop B sends "Can you hear me?", then a private message, then presses **Send a forged message**. | "Two real laptops, no router, no internet. His message is on my screen, signature checked. A private one only my laptop can open. And a forgery pretending to be him: rejected, on screen." (Backup if the link fails: `spyhack mesh drill`, 8/8 checks on one machine.) |
| 1:50 | Limits | "Sender and recipient are still visible to relays. Sybil spam needs proof-of-work. Wi-Fi range is about 100 m, so the next transport is LoRa. Android is untested." |
| 2:00 | Stop. Questions. | |

**Free play, if a judge asks:** drag anyone out of range and back (devices leaving and joining); send a DM from any node; press **Mallory attacks** at any moment.

### Two real laptops on stage (DarkMesh Live)

**The link.** No venue Wi-Fi is needed. Use one of:

- **A phone hotspot with mobile data off.** Android phones allow this; an iPhone only offers a hotspot with mobile data on. Both laptops join it and report "No internet", which is the point: the phone is only a radio.
- **One Ethernet cable** between the two laptops (USB-C adapters if needed), with Wi-Fi switched off. Windows gives both a 169.254.x.x link-local address by itself after about 30 s.
- Not Windows "Mobile hotspot": it refuses to start without an internet connection to share.

**Once per laptop, beforehand (administrator PowerShell).** A hotspot or cable network is "Public" to Windows, and Windows Firewall drops unsolicited incoming UDP there:

```powershell
New-NetFirewallRule -DisplayName "DarkMesh UDP 47474" -Direction Inbound -Protocol UDP -LocalPort 47474 -Action Allow -Profile Any
```

**Before the pitch (both laptops on the link):**

```bash
spyhack mesh doctor     # adapters, firewall rule, and "FOUND <other laptop> at <ip>"
spyhack web             # → http://127.0.0.1:8026 → DarkMesh Live → type a name → Join the mesh
```

Wait for the green **"Linked directly to …"** banner on both, then press **Clear history** on both. The projected laptop is the *receiver*, so everything the audience needs to see happens on the projector: the incoming post, the 🔒 private message, and the red **✗ REJECTED … (spoofed)** line when the other laptop presses **Send a forged message**.

**If the banner stays amber:** each laptop lists its addresses under "How this device is connected". Type the *other* laptop's address into "Other laptop's IP" → **Add** (unicast fallback for hotspots with client isolation). If still nothing, the firewall rule is missing on one side.

**Terminal alternative** (same network code): `spyhack mesh init alice` then `spyhack mesh chat` on each laptop; add `--peer <other-ip>:47474` if broadcast is blocked. On one machine with no network at all, use two terminals:

```bash
spyhack mesh init alice --home ./a    &&  spyhack mesh chat --home ./a --port 47501 --peer 127.0.0.1:47502
spyhack mesh init bob   --home ./b    &&  spyhack mesh chat --home ./b --port 47502 --peer 127.0.0.1:47501
```

---

## Special awards: what to emphasise

- **Most creative** ("Blast from the Past" / spy theme): DarkMesh is the **courier and dead drop** of spy tradecraft rebuilt with modern crypto. The mule carries sealed messages it can't read, between cells that never meet. Identities are keys, not names, like codenames. TruthLens is a **wax seal**: it proves who sealed it, not whether the letter is true.
- **Best presentation:** keep to the 0:00 / 0:15 / … / 2:00 marks above. Say the one-liner before touching the mouse. End on the limits, because the judges reward honesty about what's left to do.
