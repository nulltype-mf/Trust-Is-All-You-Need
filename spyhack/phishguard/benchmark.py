"""Benchmark PhishGuard against public, labelled email corpora.

Corpora (downloaded on demand into ``benchmarks/data/``, never committed):

* **Phishing:** Jose Nazario's phishing corpus, https://monkey.org/~jose/phishing/
  (CC BY 4.0). We use the 2023-2025 mailboxes, i.e. modern phishing.
* **Legitimate ("ham"):** the SpamAssassin public corpus, easy_ham, easy_ham_2 and hard_ham
  (https://spamassassin.apache.org/old/publiccorpus/). Its owners ask that the messages
  are never sent into a live mail system; we only parse them offline.

Safety: archives and mailboxes are read in memory. Nothing is extracted to disk and
no attachment is ever opened or executed. Messages are de-duplicated by SHA-256.

Two configurations are reported:

* ``full``: PhishGuard exactly as shipped.
* ``content``: sender-authentication checks (SPF/DKIM/DMARC/no-auth/return-path) are
  removed before scoring. The ham corpus is from 2002-2003, before DKIM and DMARC
  existed, while the phishing corpus was received by a modern mail server. Header-based
  checks therefore partly measure the corpus's *era* rather than maliciousness;
  the ``content`` run removes that confound.
"""

from __future__ import annotations

import hashlib
import json
import mailbox
import tarfile
import time
import urllib.request
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from ..common.findings import SEVERITY_WEIGHT
from .analyzer import analyze_email

NAZARIO = "https://monkey.org/~jose/phishing/"
SPAMASSASSIN = "https://spamassassin.apache.org/old/publiccorpus/"
SOURCES = {
    "phish": [NAZARIO + f for f in ("phishing-2023", "phishing-2024", "phishing-2025")],
    "ham": [SPAMASSASSIN + f for f in ("20030228_easy_ham.tar.bz2", "20030228_easy_ham_2.tar.bz2",
                                       "20030228_hard_ham.tar.bz2")],
}
AUTH_CHECKS = {"dmarc", "spf", "dkim", "no-auth", "return-path"}
THRESHOLDS = (25, 60)  # PhishGuard's "suspicious" and "likely phishing" cut-offs
MAX_BYTES = 2_000_000  # skip pathological messages


# ----------------------------------------------------------------------------- data
def fetch(dest: Path, log=print) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for label, urls in SOURCES.items():
        for url in urls:
            out = dest / label / url.rsplit("/", 1)[-1]
            out.parent.mkdir(exist_ok=True)
            if out.exists() and out.stat().st_size > 0:
                log(f"  have {out.name}")
                continue
            log(f"  downloading {url}")
            req = urllib.request.Request(url, headers={"User-Agent": "phishguard-benchmark/1.0"})
            with urllib.request.urlopen(req, timeout=120) as r, open(out.with_suffix(out.suffix + ".part"), "wb") as f:
                while chunk := r.read(1 << 16):
                    f.write(chunk)
            out.with_suffix(out.suffix + ".part").rename(out)


def _iter_tar(path: Path):
    with tarfile.open(path, "r:*") as tf:
        for m in tf:
            if m.isfile() and not m.name.endswith("cmds") and m.size <= MAX_BYTES:
                f = tf.extractfile(m)
                if f:
                    yield f.read()


def _iter_mbox(path: Path):
    for msg in mailbox.mbox(str(path), create=False):
        if "FOLDER INTERNAL DATA" in str(msg.get("Subject", "")):
            continue
        raw = msg.as_bytes()
        if len(raw) <= MAX_BYTES:
            yield raw


def load(data_dir: Path, label: str):
    """Yield unique raw messages for a label ("phish" or "ham")."""
    seen = set()
    for path in sorted((data_dir / label).glob("*")):
        if path.suffix == ".part":
            continue
        it = _iter_tar(path) if ".tar" in path.name else _iter_mbox(path)
        for raw in it:
            h = hashlib.sha256(raw).digest()
            if h not in seen:
                seen.add(h)
                yield path.name, raw, h


# -------------------------------------------------------------------------- metrics
@dataclass
class Sample:
    label: int  # 1 = phishing, 0 = legitimate
    source: str
    checks: list[str]
    weights: list[int]
    split: str = "test"

    def score(self, exclude: set[str] = frozenset()) -> int:
        return min(100, sum(w for c, w in zip(self.checks, self.weights) if c not in exclude))


@dataclass
class Metrics:
    threshold: int
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float = field(init=False)
    recall: float = field(init=False)
    fpr: float = field(init=False)
    f1: float = field(init=False)
    accuracy: float = field(init=False)

    def __post_init__(self):
        p, n = self.tp + self.fn, self.fp + self.tn
        self.precision = self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0
        self.recall = self.tp / p if p else 0.0
        self.fpr = self.fp / n if n else 0.0
        self.f1 = 2 * self.precision * self.recall / (self.precision + self.recall) if self.precision + self.recall else 0.0
        self.accuracy = (self.tp + self.tn) / (p + n) if p + n else 0.0


def confusion(scores: list[int], labels: list[int], threshold: int) -> Metrics:
    tp = sum(1 for s, y in zip(scores, labels) if s >= threshold and y == 1)
    fp = sum(1 for s, y in zip(scores, labels) if s >= threshold and y == 0)
    fn = sum(1 for s, y in zip(scores, labels) if s < threshold and y == 1)
    tn = sum(1 for s, y in zip(scores, labels) if s < threshold and y == 0)
    return Metrics(threshold, tp, fp, tn, fn)


def roc(scores: list[int], labels: list[int]) -> tuple[list[tuple[float, float]], float]:
    """ROC points over every integer threshold and the trapezoidal AUC."""
    pts = []
    for t in range(0, 102):
        m = confusion(scores, labels, t)
        pts.append((m.fpr, m.recall))
    pts = sorted(set(pts))
    auc = sum((x2 - x1) * (y1 + y2) / 2 for (x1, y1), (x2, y2) in zip(pts, pts[1:]))
    return pts, auc


def evaluate(samples: list[Sample], exclude: set[str] = frozenset()) -> dict:
    scores = [s.score(exclude) for s in samples]
    labels = [s.label for s in samples]
    pts, auc = roc(scores, labels)
    return {"metrics": {t: confusion(scores, labels, t).__dict__ for t in THRESHOLDS},
            "roc": pts, "auc": auc}


def check_rates(samples: list[Sample]) -> list[dict]:
    """How often each check fires on phishing vs legitimate mail (its evidential value)."""
    n_p = sum(s.label for s in samples) or 1
    n_h = (len(samples) - sum(s.label for s in samples)) or 1
    fp, fh = Counter(), Counter()
    for s in samples:
        for c in set(s.checks):
            (fp if s.label else fh)[c] += 1
    rows = []
    for c in sorted(set(fp) | set(fh)):
        rp, rh = fp[c] / n_p, fh[c] / n_h
        rows.append({"check": c, "phish_rate": rp, "ham_rate": rh,
                     "likelihood_ratio": (rp + 1e-3) / (rh + 1e-3)})
    return sorted(rows, key=lambda r: -r["phish_rate"])


def split_of(label: str, source: str, digest: bytes) -> str:
    """Development/test split, fixed before any tuning.

    Phishing: temporal hold-out. Rules were tuned only on the 2023-2024 mailboxes;
    every 2025 message is unseen. Legitimate mail: a deterministic half by hash.
    """
    if label == "phish":
        return "test" if source.endswith("2025") else "dev"
    return "test" if digest[0] & 1 else "dev"


def collect(data_dir: Path, analyze=analyze_email, log=print) -> tuple[list[Sample], float]:
    samples: list[Sample] = []
    t0 = time.perf_counter()
    for label_name, y in (("phish", 1), ("ham", 0)):
        for src, raw, digest in load(data_dir, label_name):
            r = analyze(raw)
            samples.append(Sample(y, src, [f.check for f in r.findings], [f.weight for f in r.findings],
                                  split_of(label_name, src, digest)))
    elapsed = time.perf_counter() - t0
    log(f"  analysed {len(samples)} messages in {elapsed:.1f}s")
    return samples, elapsed


def summarise(samples: list[Sample], elapsed: float) -> dict:
    test = [s for s in samples if s.split == "test"]
    count = lambda ss, y: sum(1 for s in ss if s.label == y)  # noqa: E731
    return {
        "corpus": {"phish": count(samples, 1), "ham": count(samples, 0),
                   "test_phish": count(test, 1), "test_ham": count(test, 0),
                   "per_source": dict(Counter(s.source for s in samples))},
        "seconds": elapsed,
        "full": evaluate(samples),
        "content": evaluate(samples, AUTH_CHECKS),
        "test": evaluate(test),
        "test_content": evaluate(test, AUTH_CHECKS),
        "checks": check_rates(samples),
        "weights": SEVERITY_WEIGHT,
    }


def run(data_dir: Path, log=print) -> dict:
    return summarise(*collect(data_dir, log=log))


# -------------------------------------------------------------------------- reports
SERIES = (  # (results key, colour, label); fixed order, colour follows the series
    ("test", "#257de0", "PhishGuard v2"),
    ("test_content", "#f47230", "v2 content-only"),
)
BASELINE_COLOUR = "#9a9a9a"


def roc_svg(results: dict, baseline: dict | None = None) -> str:
    """Static ROC chart for the held-out test split, as standalone SVG."""
    W, H, L, B, T, R = 560, 440, 64, 56, 24, 24
    pw, ph = W - L - R, H - T - B

    def xy(fpr, tpr):
        return L + fpr * pw, T + (1 - tpr) * ph

    def path(pts, colour, dash=""):
        pts = [(0.0, 0.0)] + [tuple(p) for p in pts] + [(1.0, 1.0)]
        d = " ".join(f"{'M' if i == 0 else 'L'}{xy(f, t)[0]:.1f},{xy(f, t)[1]:.1f}" for i, (f, t) in enumerate(pts))
        extra = f' stroke-dasharray="{dash}"' if dash else ""
        return f'<path d="{d}" fill="none" stroke="{colour}" stroke-width="2"{extra}/>'

    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
             'font-family="system-ui,Segoe UI,sans-serif" font-size="12">',
             f'<rect width="{W}" height="{H}" fill="#ffffff"/>']
    for i in range(0, 11, 2):
        v = i / 10
        x, _ = xy(v, 0)
        _, y = xy(0, v)
        parts += [f'<line x1="{x}" y1="{T}" x2="{x}" y2="{T + ph}" stroke="#ececec"/>',
                  f'<line x1="{L}" y1="{y}" x2="{L + pw}" y2="{y}" stroke="#ececec"/>',
                  f'<text x="{x}" y="{T + ph + 18}" text-anchor="middle" fill="#666666">{v:.1f}</text>',
                  f'<text x="{L - 8}" y="{y + 4}" text-anchor="end" fill="#666666">{v:.1f}</text>']
    parts += [f'<line x1="{L}" y1="{T + ph}" x2="{L + pw}" y2="{T}" stroke="#d0d0d0" stroke-dasharray="4 4"/>',
              f'<text x="{L + pw / 2}" y="{H - 14}" text-anchor="middle" fill="#666666">False-positive rate '
              '(legitimate mail flagged)</text>',
              f'<text transform="translate(16 {T + ph / 2}) rotate(-90)" text-anchor="middle" fill="#666666">'
              'True-positive rate (phishing caught)</text>']
    legend = []
    if baseline:
        parts.append(path(baseline["test"]["roc"], BASELINE_COLOUR, "6 4"))
        legend.append((BASELINE_COLOUR, f'v1 baseline, AUC {baseline["test"]["auc"]:.3f}', "6 4"))
    for key, colour, name in SERIES:
        parts.append(path(results[key]["roc"], colour))
        ms = results[key]["metrics"]
        m = ms[THRESHOLDS[0]] if THRESHOLDS[0] in ms else ms[str(THRESHOLDS[0])]
        mx, my = xy(m["fpr"], m["recall"])
        parts.append(f'<circle cx="{mx:.1f}" cy="{my:.1f}" r="5" fill="{colour}" stroke="#ffffff" stroke-width="2"/>')
        legend.append((colour, f"{name}, AUC {results[key]['auc']:.3f}", ""))
    lx, ly = L + pw - 250, T + ph - 20 * len(legend) - 26
    for i, (colour, text, dash) in enumerate(legend):
        y = ly + i * 20
        extra = f' stroke-dasharray="{dash}"' if dash else ""
        parts += [f'<line x1="{lx}" y1="{y}" x2="{lx + 22}" y2="{y}" stroke="{colour}" stroke-width="2"{extra}/>',
                  f'<text x="{lx + 30}" y="{y + 4}" fill="#191919">{text}</text>']
    parts.append(f'<text x="{lx}" y="{ly + 20 * len(legend) + 4}" fill="#666666">dots = operating point at '
                 f'score ≥ {THRESHOLDS[0]}</text>')
    parts.append("</svg>")
    return "\n".join(parts)


def _row(name: str, res: dict, t: int) -> str:
    m = res["metrics"][t] if t in res["metrics"] else res["metrics"][str(t)]
    return (f"| {name} | ≥ {t} | {m['precision']:.3f} | {m['recall']:.3f} | {m['fpr']:.3f} | "
            f"{m['f1']:.3f} | {m['tp']} / {m['fp']} / {m['tn']} / {m['fn']} |")


HEADER = ["| Configuration | Threshold | Precision | Recall | False-positive rate | F1 | TP / FP / TN / FN |",
          "|---|---|---|---|---|---|---|"]


def markdown(results: dict, baseline: dict | None = None) -> str:
    c = results["corpus"]
    lines = [
        "# PhishGuard benchmark results",
        "",
        "Generated by `spyhack bench run`. Reproduce with `spyhack bench fetch` then `spyhack bench run`.",
        "",
        "## Data and method",
        "",
        f"* **Phishing:** {c['phish']:,} unique emails from Jose Nazario's phishing corpus, 2023, 2024 and 2025 "
        "mailboxes (<https://monkey.org/~jose/phishing/>, CC BY 4.0).",
        f"* **Legitimate:** {c['ham']:,} unique emails from the SpamAssassin public corpus: easy_ham, easy_ham_2 "
        "and hard_ham (<https://spamassassin.apache.org/old/publiccorpus/>).",
        "* **Split, fixed before tuning:** rules were developed on the 2023–2024 phishing and a hash-selected half "
        f"of the legitimate mail. The **test split** ({c['test_phish']:,} phishing from 2025, {c['test_ham']:,} "
        "legitimate) was never inspected while changing rules. It is a *temporal* hold-out: the 2025 attacks "
        "post-date every rule.",
        f"* Speed: {c['phish'] + c['ham']:,} emails in {results['seconds']:.1f} s "
        f"({(c['phish'] + c['ham']) / results['seconds']:.0f} emails/s, one CPU thread, Python).",
        "",
        "## Headline: held-out test split",
        "",
        *HEADER,
    ]
    if baseline:
        lines += [_row("v1 (first submission)", baseline["test"], 25), _row("v1 (first submission)", baseline["test"], 60)]
    lines += [_row("**v2 (current)**", results["test"], 25), _row("**v2 (current)**", results["test"], 60),
              _row("v2 content-only", results["test_content"], 25), _row("v2 content-only", results["test_content"], 60),
              ""]
    auc = f"ROC AUC on the test split: **{results['test']['auc']:.3f}** (v2)"
    if baseline:
        auc += f", {baseline['test']['auc']:.3f} (v1)"
    lines += [auc + f", {results['test_content']['auc']:.3f} (v2 content-only).", "", "![ROC curve](roc.svg)", "",
              "≥ 25 is PhishGuard's *suspicious* verdict and ≥ 60 its *likely phishing* verdict. "
              "**Content-only** drops every sender-authentication check (SPF, DKIM, DMARC, no-auth, Return-Path) "
              "before scoring; see *Threats to validity*.", "",
              "## Whole corpus (development + test)", "", *HEADER,
              _row("v2", results["full"], 25), _row("v2", results["full"], 60),
              _row("v2 content-only", results["content"], 25), _row("v2 content-only", results["content"], 60), "",
              f"ROC AUC: {results['full']['auc']:.3f} (v2), {results['content']['auc']:.3f} (content-only).", ""]
    if baseline:
        lines += ["## What changed between v1 and v2, and why", "",
                  "The v1 benchmark showed that several checks fired *more* on legitimate mail than on phishing. "
                  "Each change below is justified by the per-check rates on the development split only "
                  "(figures from the tuning run; whole-corpus rates for the current version are in the last table):", "",
                  "| Check | Change | Evidence on the development split |",
                  "|---|---|---|",
                  "| `reply-to` | Ignored for mailing lists (`List-Id` / `List-Post`, RFC 2919 / 2369) | Fired on 18.6% of legitimate mail, 9.5% of phishing |",
                  "| `return-path` | Kept as information, no score | Fired on 69% of legitimate mail (mailing lists, bulk senders) |",
                  "| `no-auth` | Kept as information, no score | Legitimate corpus pre-dates SPF/DKIM; absence of headers is not evidence |",
                  "| `lang-threat` | Narrowed to account-loss threats (\"account will be suspended\") instead of single words such as *fine* or *court* | Likelihood ratio rose from 1.8 to 13.3 |",
                  "| `embedded-form` | High only for a password field; a plain form is low | Plain forms were 2.1% of legitimate mail and 0% of phishing |",
                  "| `http-login` | Medium to low | 2.5% of legitimate mail and 0.1% of phishing |",
                  "| `display-name-recipient` | **New:** sender name uses *your own* domain from an outside address | 21.9% of phishing, 0 legitimate |",
                  "| `recipient-in-subject` | **New:** your address pasted into the subject | 6.0% of phishing, 0 legitimate |",
                  "| `lang-account-lure` | **New:** expiring password, full mailbox, \"held\" messages, sign-in alert | 21.1% of phishing, 0.2% legitimate |",
                  ""]
    lines += [
        "## Threats to validity (read before quoting the numbers)",
        "",
        "1. **Era mismatch.** The legitimate corpus is from 2002–2003 and the phishing from 2023–2025. Anything "
        "that changed over time (authentication headers, HTML style, link hosts) can separate the classes without "
        "being evidence of phishing. The content-only configuration removes the header checks most exposed to this; "
        "the gap between the two configurations is small in v2, so the result does not rest on them.",
        "2. **Single recipient.** Every phishing email in the Nazario corpus was sent to one mailbox, so attacks "
        "impersonating that mailbox's own domain are frequent. `display-name-recipient` is a real, well-known "
        "pattern (fake IT-support notices), but its share in a company inbox will differ. The legitimate corpus has "
        "anonymised recipient addresses, which may lower its false-positive rate on that check.",
        "3. **Low recall is real.** Roughly 4 in 10 held-out phishing emails score below 25. They are mostly "
        "plausible notifications (shared documents, social-media alerts) whose only tell is a link to an unrelated "
        "host. A rule engine with no reputation feed will miss these; this is why PhishGuard explains its "
        "reasoning and always points to NCSC reporting rather than promising a verdict.",
        "4. **Not a deployment estimate.** Real inboxes are mostly legitimate, so precision in practice would be "
        "lower than the balanced figures here. The false-positive rate is the number that transfers.",
        "",
        "## Per-check evidence (whole corpus)",
        "",
        "Rate at which each check fires on phishing vs legitimate mail. A likelihood ratio well above 1 means the "
        "check is genuine evidence of phishing; close to 1 means it fires equally on both.",
        "",
        "| Check | Fires on phishing | Fires on legitimate | Likelihood ratio |",
        "|---|---|---|---|",
    ]
    for r in results["checks"]:
        lines.append(f"| `{r['check']}` | {r['phish_rate']:.1%} | {r['ham_rate']:.1%} | {r['likelihood_ratio']:.1f} |")
    return "\n".join(lines) + "\n"


def write_reports(results: dict, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    base_path = out_dir / "baseline_v1.json"
    baseline = json.loads(base_path.read_text(encoding="utf-8")) if base_path.exists() else None
    (out_dir / "results.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    (out_dir / "roc.svg").write_text(roc_svg(results, baseline), encoding="utf-8")
    (out_dir / "RESULTS.md").write_text(markdown(results, baseline), encoding="utf-8")
