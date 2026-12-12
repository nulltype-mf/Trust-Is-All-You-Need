# Judge Q&A: why we did it this way

The guide says judges will ask "why did you do it this way?", and that we must be able to explain and defend everything. These are the questions we expect, with short, honest answers and a pointer to the evidence. Section numbers (§) refer to the [README](README.md).

## Across all three tools

**Why rules and cryptography instead of machine learning?**
Every verdict has to be explainable to the person acting on it. With an additive rule model, the explanation *is* the model (§3.1). It needs no training data, runs offline and can be audited line by line. We still measure it like an ML model: held-out splits, ROC curves, false-positive rates. Its form is exactly a linear log-odds model, so the weights can be fitted later by logistic regression without losing the explanations (§10).

**Did you use AI tools?**
Yes, as the rules allow. Every design decision is written down with its reasoning in the README, and the test suite (83 tests) pins the behaviour we claim.

**Is the data safe?**
Everything in the demo is synthetic or fictional. The benchmarks use public research corpora under their licences, downloaded on demand and never committed (§12).

**What would you do with another month?**
- PhishGuard: an Outlook add-in, and re-measuring on modern legitimate mail.
- TruthLens: C2PA validation, and per-language false-positive testing.
- DarkMesh: an Android app, sealed-sender DMs and a LoRa transport.

## PhishGuard

**Why does this matter, and to whom?**
Phishing is the most common type of breach or attack that UK businesses and charities report in the government's Cyber Security Breaches Survey. The people least protected are small organisations with no security team, and the staff who check reported emails by hand (§4.1).

**Gateways already filter phishing. What's new?**
Gateways give a silent yes or no. What gets through lands in front of a human with no evidence. PhishGuard explains the specific trick in plain English, on the email itself, so each analysis is also training. It ends with the NCSC reporting steps, so a catch becomes a takedown.

**How accurate is it, really?**
On 2025 phishing the rules never saw: precision 0.825, recall 0.599, false-positive rate 2.9%, AUC 0.866 (§4.5). Version 1 scored AUC 0.545 on the same split, so the benchmark changed the design. Two caveats, stated in the report:
- The legitimate mail is from 2002–03. The content-only configuration, which removes the header checks most exposed to that, loses only 0.024 AUC.
- Precision depends on the inbox's base rate. The false-positive rate is the figure that transfers.

**Why is recall only 60%?**
Most misses are plausible "shared document" or "new message" notifications whose only tell is a link to free hosting. No offline rule engine can judge that host without a reputation feed. We'd rather say so than claim more. That is also why a *likely safe* result says "not a guarantee", and every suspicious one points to reporting.

**Couldn't you have tuned on the test set to get better numbers?**
That is exactly what we avoided. The split was fixed before tuning, by date for phishing and by hash for legitimate mail. The test split was not inspected while the rules changed (§4.5).

**Can attackers forge the SPF/DKIM/DMARC results you read?**
Yes, by writing their own `Authentication-Results` header. With `--authserv`, PhishGuard trusts only your mail server's header, ignores the rest and *reports* the forgery as a finding (§4.4). Without it, the top-most header wins, which is the one your server prepends. Our strongest detectors don't use authentication at all: sample 05 passes SPF, DKIM and DMARC and still scores 100.

**Doesn't the tool itself add risk?**
We designed it not to (§4.8):
- It never renders email HTML, never fetches links, never opens attachments and makes no network connections.
- The dashboard binds to localhost and uses a strict CSP.
- The parser is fuzz-tested on 450 mangled emails. That test found a real crash in Python's own header parser, and we fixed it.

**Attackers can read your open-source rules and evade them.**
Some will. The rules are layered (sender, links, attachments, language), so evading one family leaves the others, and the temporal hold-out measures how rules written in 2023–24 survive 2025 attacks. Obscurity isn't a defence we want to rely on.

**What does it cost, and does it scale?**
It is free, has one dependency and needs no data upload. It handles about 100 real emails per second on one CPU thread, and it is stateless, so it parallelises trivially. The cheapest deployment is a cron job on the "report phishing" mailbox, using the exit code (§4.9).

## TruthLens

**Why not just train an "AI or not" image detector?**
Those detectors break under re-compression and adversarial noise, carry the bias of the generators they were trained on, and produce a confident number nobody can check. We show evidence a person *can* check (labels, generator prompts, camera, editing software, GPS, signatures), and we state its limits on every finding (§5.5).

**How do you know the text detector works?**
We tested it on 15,883 held-out real headlines, chosen by a hash split, with the cues picked on the other half. Precision is 0.939, recall 0.771 and the false-positive rate 5.1% (§5.6).

**And can it tell true from false?**
No, and we measured that. On LIAR, a fact-checked dataset, its AUC is 0.487, which is chance. A calm lie has no manipulation cues. This negative result is why TruthLens never says "fake": it says *how* content persuades, and *who* signed it.

**A state actor will strip metadata and write calmly. Then what?**
Then the metadata and style layers find nothing, and the report says "nothing to go on" rather than "safe". The one thing a state actor can't do is sign with a key it doesn't hold. So provenance from trusted publishers is the long-term defence, and the other layers are labelled as heuristics (§5.7).

**Isn't this a censorship tool waiting to happen?**
It is designed not to be:
- It outputs evidence for a reader, never a "false" label.
- Unsigned content is "unknown origin", not "untrustworthy", so anonymous sources aren't penalised.
- Each user chooses whom to trust; there is no central authority.
- Emotive language about real events is flagged as emotive, with an explanation that strong feelings mean *check*, not *false* (§5.7).

**Who would actually use this?**
A regional newsroom's picture desk during breaking news: triage contributor photos, check them, sign the published crop with a link to the original, and prove later that a viral fake isn't theirs (§5.8). Second, anyone about to share a viral post.

**A re-saved image shows as TAMPERED. Isn't that a false alarm?**
Yes. Byte-exact hashing can't tell a harmless re-encode from an edit, and we measured and documented it. C2PA's answer is that each editing tool re-signs and links to its parent, which our `parent` chains model. Perceptual hashing is future work.

**Why your own manifest format instead of C2PA?**
It's small enough to explain and verify completely in a hackathon, and it demonstrates the same ideas: signed claims, content hashes and edit chains. We *detect* C2PA in files today. Validating C2PA certificate chains is the first item on the TruthLens roadmap.

## DarkMesh

**Does it really work without Wi-Fi?**
Yes, and we just showed it: two laptops on stage with no router and no internet, joined only by a phone hotspot with mobile data off (or one Ethernet cable with Wi-Fi off). The phone is only a radio; DarkMesh needs no internet, DNS or server. Each node broadcasts on every local adapter's subnet, learns the other device's address from the first frame it hears, and falls back to typed-in unicast if a hotspot blocks broadcast (§6.8). `spyhack mesh drill` also runs the real stack on 127.0.0.1, so it passes in aeroplane mode (§6.11).

**Isn't a phone hotspot just Wi-Fi?**
It's a Wi-Fi *radio*, which is exactly what survives a blackout: every phone and laptop has one. There's no router, no internet uplink and no server in the path. With the cable instead, Wi-Fi is fully off and it still works.

**What happens when devices join and leave?**
Every device stores what it has seen and re-advertises it every few seconds. A device that dies loses nothing, and when it comes back it asks for what it missed. The drill proves this: a node is switched off, misses a DM and a pin, reloads from disk, catches up and decrypts. On the live map you can drag anyone out of range and back.

**Why flooding plus anti-entropy, not a routing protocol?**
Routing protocols assume a connected network and stable paths. In a blackout the network is mostly *partitioned*, and the only bridge is a person walking. Epidemic store-and-forward is the standard delay-tolerant answer (Vahdat & Becker 2000). Flooding gives speed when connected, and anti-entropy gives eventual delivery when not (§6.4).

**How is it decentralised?**
There is no server, no registration and no certificate authority. A node's ID is the hash of its public key, so nobody can claim it without the key. Every node is equal and relays for everyone.

**Can someone spoof messages or read others' DMs?**
- **Spoofing:** no. Every message is signed, and the ID is bound to the key. Mallory's forgeries are rejected live in the demo.
- **Reading DMs:** no. They use X25519 + ChaCha20-Poly1305, bound to sender and recipient, and relays hold only ciphertext; the demo shows the real decryption failure on the relay.

**What metadata leaks?**
Sender, recipient, time and hop count are visible to anyone in radio range. The message length is hidden by padding to 256-byte buckets. The inspector shows exactly what a relay learns. Hiding *who talks to whom* needs sealed-sender and rotating recipient tags, which are on the roadmap (§6.3, §10).

**What about Sybil attacks, jamming and replays?**
- **Replays:** rejected by ID during the message's lifetime, and by a signed expiry after it.
- **Spam from one identity:** rate-limited.
- **Sybil floods:** a residual risk. They need proof-of-work stamps or web-of-trust admission.
- **Jamming:** physical-layer, out of scope; multiple paths and mules give some redundancy (§6.6).

**How does navigation work with no map server?**
Pins (water, shelter, medical, meeting point) are signed messages like any other. Each device computes distance, compass bearing and walking time with the haversine formula, entirely offline. Straight-line distance is a lower bound for walking, and we say so (§6.7). The map draws the route to the meeting point.

**Battery and range?**
- **Range:** Wi-Fi reaches about 30–100 m indoors. The map uses an optimistic 500 m to keep the story readable. Range is extended by people relaying, and LoRa is the next transport for kilometre links.
- **Battery:** the idle cost is one small inventory frame per tick, with no scanning or server polling. A longer tick trades latency for battery in a multi-day outage (§6.12).

**Would people actually use it under stress?**
The essentials are typing to talk, `/sos`, which sends your position in one line, and `/near`, which answers "where's the nearest water, which way and how far". Messages show whether help is nearby ("direct") or relayed.

**Is this the theme?**
It is a digital dead drop. The data mule is the courier of classic tradecraft: it carries sealed messages it can't read, between cells that never meet. Identities are keys, not names, like codenames.
