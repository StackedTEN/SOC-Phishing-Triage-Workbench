"""Score aggregation and verdict calculation."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Final, Literal
from app.core.config import get_settings
from app.schemas.case import Finding

VerdictType = Literal["low_concern", "suspicious", "likely_phishing"]

VERDICT_LABELS: Final[dict[str, str]] = {
    "low_concern": "Low Concern",
    "suspicious": "Suspicious",
    "likely_phishing": "Likely Phishing",
}
VERDICT_COLORS: Final[dict[str, str]] = {
    "low_concern": "green",
    "suspicious": "amber",
    "likely_phishing": "red",
}
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class ScoringResult:
    total_score: int
    verdict: str
    verdict_label: str
    verdict_color: str
    findings: list[Finding]
    finding_count_by_severity: dict[str, int]


def calculate_score(findings: list[Finding]) -> ScoringResult:
    """Aggregate finding scores and map to verdict band."""
    settings = get_settings()
    total = sum(f.score_delta for f in findings)
    display_score = min(total, 100)

    if total < settings.score_suspicious_threshold:
        verdict: VerdictType = "low_concern"
    elif total < settings.score_phishing_threshold:
        verdict = "suspicious"
    else:
        verdict = "likely_phishing"

    sev_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if f.severity in sev_counts:
            sev_counts[f.severity] += 1

    sorted_findings = sorted(findings, key=lambda f: (_SEV_ORDER.get(f.severity, 5), -f.score_delta))

    return ScoringResult(
        total_score=display_score,
        verdict=verdict,
        verdict_label=VERDICT_LABELS[verdict],
        verdict_color=VERDICT_COLORS[verdict],
        findings=sorted_findings,
        finding_count_by_severity=sev_counts,
    )
