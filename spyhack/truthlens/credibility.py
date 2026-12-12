"""Explainable credibility checks for a piece of text (post, article, forwarded message).

No single model can tell truth from falsehood, and a tool that *claims* to is
itself a disinformation risk. TruthLens therefore does something more honest:
it surfaces the **manipulation techniques** and **missing evidence** that
correlate with disinformation (based on the "prebunking" / inoculation
literature) and gives the reader concrete questions to check, plus any
impersonated sources.

Output is a risk score, a list of findings and a "before you share" checklist.
"""

from __future__ import annotations

import re

from ..common.domains import check_impersonation, decode_idn, registrable
from ..common.findings import Report

URL_RE = re.compile(r"\bhttps?://[^\s<>\"')]+", re.I)

# (check, severity, title, explanation, pattern)
RULES = [
    ("sensational", "medium", "Sensational or clickbait language",
     "Emotive hooks are designed to get shares, not to inform.",
     re.compile(r"\b(shocking|bombshell|you won'?t believe|mind-?blowing|explosive|jaw-?dropping|"
                r"what happens next|goes viral|exposed|insane)\b", re.I)),
    ("conspiracy", "high", "Classic conspiracy framing",
     "Claims of hidden truths suppressed by 'them' are unfalsifiable: any lack of evidence becomes 'proof'.",
     re.compile(r"\b(they don'?t want you to know|mainstream media (won'?t|refuses?)|wake up|"
                r"do your own research|cover[- ]?up|the truth about|hidden agenda|big pharma|"
                r"sheeple|false flag|what they'?re hiding)\b", re.I)),
    ("share-pressure", "high", "Pressure to share quickly",
     "Urging people to share before it gets 'deleted' or 'censored' is a hallmark of viral disinformation.",
     re.compile(r"\b(share (this )?(before|now|with everyone|widely)|before it'?s (deleted|removed|taken down|"
                r"censored)|forward (this )?to (everyone|all)|copy and paste|spread the word)\b", re.I)),
    ("absolute", "low", "Absolute certainty",
     "Real evidence is rarely '100%' or 'proven beyond doubt'. Overclaiming is a warning sign.",
     re.compile(r"(?<!\w)100% ?(proven|true|safe|effective|fact)?|\b(completely proven|proven fact|undeniable|"
                r"guaranteed|always works|(scientists?|doctors|experts) (are |were )?(all |being )?(silenced|"
                r"baffled|censored)|doctors hate)\b", re.I)),
    ("anonymous-authority", "medium", "Vague or anonymous authority",
     "'Experts say' or 'a friend who works at...' cannot be checked. Who exactly? Where was it published?",
     re.compile(r"\b(experts (say|agree|warn)|studies (show|prove)|scientists say|sources (say|claim)|"
                r"a (friend|cousin|relative) (of mine )?(who )?works (at|for|in)|insiders?|"
                r"my (friend|uncle|aunt)'?s?)\b", re.I)),
    ("fear", "medium", "Fear and outrage",
     "Strong fear or anger reduces critical thinking and increases sharing.",
     re.compile(r"\b(terrifying|outrage(ous)?|disgusting|deadly|evil|destroy(ing)?|catastroph(e|ic)|"
                r"poison(ed|ing)?|genocide|they('re| are) coming)\b", re.I)),
]

# Headline cues from the clickbait literature (Chakraborty et al. 2016; Potthast et al. 2016). Each was
# checked on the development half of the public clickbait corpus before use: see benchmarks/truthlens.
HEADLINE_CUES = [
    ("talks to you", re.compile(r"\b(you|your|you're|you'll|youre|yourself)\b", re.I)),
    ("withholds the point", re.compile(r"^(this|these|here'?s|here is|here are|that|why|how|what)\b", re.I)),
    ("list format", re.compile(r"^\d+\s+(?!percent\b|%|years?\b|dead\b|killed\b|people (dead|killed|die)\b)", re.I)),
    ("quiz", re.compile(r"\b(which|what)\b.{0,40}\b(are you|should you|you are)\b|\bquiz\b|\bcan you\b", re.I)),
    ("hype words", re.compile(r"\b(ever|literally|totally|absolutely|awesome|adorable|amazing|epic|insane|omg|wtf|lol|"
                              r"hilarious|genius|unbelievable|mind-?blowing|incredible|cutest)\b", re.I)),
]


def headline_cues(headline: str) -> list[tuple[str, re.Match]]:
    return [(name, m) for name, rx in HEADLINE_CUES if (m := rx.search(headline))]


CITATION_RE = re.compile(r"\b(according to|reported by|published in|said in a statement|told (the )?\w+|"
                         r"doi:|et al\.|https?://|source:)\b", re.I)
NUMBER_CLAIM_RE = re.compile(r"\b\d[\d,.]*\s?(%|percent|per cent|times|million|billion|people|deaths|cases)(?!\w)",
                             re.I)

CHECKLIST = [
    "Who is the original source? Can you find it, not just reposts of it?",
    "Is it reported by more than one independent, established outlet?",
    "Search key images in a reverse image search: are they old or from somewhere else?",
    "Check the date: is this an old story being recirculated?",
    "Does it come with a TruthLens provenance signature from a publisher you trust?",
    "How does it make you feel? Strong emotion is a reason to slow down, not to share.",
]


def analyze_text(text: str, source_url: str | None = None) -> Report:
    report = Report(subject="Content credibility check")
    words = re.findall(r"[A-Za-z']+", text)
    n = max(1, len(words))

    spans = []
    for check, sev, title, expl, rx in RULES:
        found = list(rx.finditer(text))
        spans += [{"start": m.start(), "end": m.end(), "check": check, "severity": sev} for m in found]
        matches = {m.group(0).strip() for m in found}
        if matches:
            report.add(check, sev, title, expl, ", ".join(f"“{m}”" for m in sorted(matches)[:4]))

    # Treat a short first line as the headline (how articles and posts are usually pasted).
    first = text.strip().split("\n", 1)[0].strip()
    offset = text.find(first) if first else 0
    if first and len(first.split()) <= 25:
        cues = headline_cues(first)
        if cues:
            spans += [{"start": offset + m.start(), "end": offset + m.end(), "check": "clickbait-headline",
                       "severity": "medium"} for _, m in cues]
            report.add("clickbait-headline", "medium", "Clickbait-style headline",
                       "The headline is built to make you click rather than to inform: it talks to you directly, "
                       "hides the point, uses a list or quiz format, or leans on hype words.",
                       "; ".join(f"{name}: “{m.group(0).strip()}”" for name, m in cues))

    caps = [w for w in words if len(w) >= 4 and w.isupper()]
    if len(caps) >= 3 and len(caps) / n > 0.05:
        report.add("shouting", "low", "Excessive capitals",
                   "SHOUTING is used to provoke an emotional reaction.", " ".join(caps[:6]))
    if text.count("!") >= 3 and text.count("!") / n > 0.02:
        report.add("exclaim", "low", "Excessive exclamation marks",
                   "Reliable reporting rarely needs exclamation marks.", f"{text.count('!')} found")

    numbers = NUMBER_CLAIM_RE.findall(text)
    if numbers and not CITATION_RE.search(text):
        report.add("unsourced-stats", "medium", "Statistics with no source",
                   "Specific numbers lend false credibility when there is no way to check where they came from.",
                   f"{len(numbers)} numeric claim(s), no citation")
    elif n > 60 and not CITATION_RE.search(text):
        report.add("no-sources", "low", "No sources cited",
                   "There are no links, named sources or publications to check the claims against.")

    urls = URL_RE.findall(text)
    if source_url:
        urls.insert(0, source_url)
    seen = set()
    for url in urls:
        host = (re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split(":")[0]).lower()
        if not host or host in seen:
            continue
        seen.add(host)
        imp = check_impersonation(host)
        if imp:
            report.add("source-lookalike", "critical", f"Source imitates {imp.brand}",
                       f"'{decode_idn(host)}' is a lookalike ({imp.technique}) of '{imp.brand_domain}'. Fake "
                       "news sites copy the look and name of trusted outlets.", url)
    report.meta.update(words=len(words), links=len(seen),
                       sources=sorted({registrable(h) for h in seen}), checklist=CHECKLIST,
                       spans=sorted(spans, key=lambda s: s["start"])[:200])
    return report


VERDICT_KW = dict(thresholds=(20, 50),
                  labels=("NO RED FLAGS FOUND", "TREAT WITH CAUTION", "HIGH RISK OF DISINFORMATION"))
