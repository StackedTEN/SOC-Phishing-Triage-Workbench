"""Unit tests for score aggregation and verdict banding."""
from __future__ import annotations
import pytest
from app.schemas.case import Finding
from app.services.scoring import calculate_score, VERDICT_LABELS


def make_finding(score_delta: int, severity: str = "medium") -> Finding:
    return Finding(finding_id=f"TEST_{score_delta}", title="Test", severity=severity,  # type: ignore
                   score_delta=score_delta, evidence="e", explanation="x")


class TestCalculateScore:
    def test_low_concern(self):
        r = calculate_score([make_finding(5)])
        assert r.verdict == "low_concern"
        assert r.total_score < 20

    def test_suspicious(self):
        r = calculate_score([make_finding(30)])
        assert r.verdict == "suspicious"
        assert 20 <= r.total_score < 50

    def test_likely_phishing(self):
        r = calculate_score([make_finding(25), make_finding(25), make_finding(10)])
        assert r.verdict == "likely_phishing"
        assert r.total_score >= 50

    def test_capped_at_100(self):
        findings = [make_finding(50, "critical") for _ in range(10)]
        r = calculate_score(findings)
        assert r.total_score <= 100

    def test_empty_findings(self):
        r = calculate_score([])
        assert r.total_score == 0
        assert r.verdict == "low_concern"

    def test_sorted_by_severity(self):
        f_low = make_finding(5, "low")
        f_crit = make_finding(30, "critical")
        r = calculate_score([f_low, f_crit])
        assert r.findings[0].severity == "critical"

    def test_verdict_labels_exist(self):
        for verdict in ["low_concern", "suspicious", "likely_phishing"]:
            assert verdict in VERDICT_LABELS
