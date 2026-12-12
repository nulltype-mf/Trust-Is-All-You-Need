"""A tiny, explainable scoring model shared by every analyser.

Every check emits a :class:`Finding` with a human explanation and the
evidence that triggered it. Nothing is a black box: the final score is just
the (capped) sum of finding weights, so a user can always see *why*.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY_WEIGHT = {"info": 0, "low": 8, "medium": 18, "high": 35, "critical": 60}


@dataclass
class Finding:
    check: str
    severity: str  # info | low | medium | high | critical
    title: str
    explanation: str
    evidence: str = ""

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT[self.severity]


@dataclass
class Report:
    subject: str
    findings: list[Finding] = field(default_factory=list)
    meta: dict = field(default_factory=dict)

    def add(self, *args, **kwargs) -> None:
        self.findings.append(Finding(*args, **kwargs))

    @property
    def score(self) -> int:
        """Risk score 0-100 (higher = riskier)."""
        return min(100, sum(f.weight for f in self.findings))

    def verdict(self, thresholds=(25, 60), labels=("LIKELY SAFE", "SUSPICIOUS", "LIKELY PHISHING")) -> str:
        low, high = thresholds
        if self.score >= high:
            return labels[2]
        if self.score >= low:
            return labels[1]
        return labels[0]

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: -f.weight)

    def to_dict(self, **verdict_kwargs) -> dict:
        return {
            "subject": self.subject,
            "score": self.score,
            "verdict": self.verdict(**verdict_kwargs),
            "findings": [asdict(f) for f in self.sorted_findings()],
            "meta": self.meta,
        }


COLOURS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
RESET = "\033[0m"


def render_text(report: Report, colour: bool = True, **verdict_kwargs) -> str:
    def c(sev: str, s: str) -> str:
        return f"{COLOURS[sev]}{s}{RESET}" if colour else s

    lines = [
        f"== {report.subject} ==",
        f"Verdict: {report.verdict(**verdict_kwargs)}   (risk score {report.score}/100)",
        "",
    ]
    if not report.findings:
        lines.append("No warning signs found.")
    for f in report.sorted_findings():
        lines.append(c(f.severity, f"[{f.severity.upper():8}] {f.title}"))
        lines.append(f"           {f.explanation}")
        if f.evidence:
            lines.append(f"           evidence: {f.evidence}")
    return "\n".join(lines)
