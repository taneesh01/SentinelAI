"""
Tests for Phase 2 state schemas and reducer mechanics.
"""
import pytest
from pydantic import ValidationError

from backend.app.state.schemas import (
    SpecialistFinding,
    SynthesisReport,
    TriageDecision,
)


def test_specialist_finding_valid():
    finding = SpecialistFinding(
        specialist="phishing_analyst",
        finding_id="inv-1-phishing-001",
        severity="high",
        summary="Phishing signature detected",
        indicators=["evil@phish.invalid"],
        details={"score": 0.95},
        confidence=0.9,
    )
    assert finding.specialist == "phishing_analyst"
    assert finding.severity == "high"
    assert finding.confidence == 0.9


def test_specialist_finding_immutable():
    finding = SpecialistFinding(
        specialist="threat_intel",
        finding_id="inv-1-ti-001",
        summary="Threat intel finding",
    )
    with pytest.raises(ValidationError):
        finding.severity = "critical"  # Frozen model forbids mutation


def test_specialist_finding_invalid_confidence():
    with pytest.raises(ValidationError):
        SpecialistFinding(
            specialist="threat_intel",
            finding_id="inv-1-ti-001",
            summary="Invalid confidence",
            confidence=1.5,  # Must be <= 1.0
        )


def test_triage_decision_schema():
    decision = TriageDecision(
        event_type="url",
        selected_specialists=["threat_intel", "attack_surface"],
        rationale="Placeholder test heuristic",
    )
    assert decision.event_type == "url"
    assert len(decision.selected_specialists) == 2
    assert decision.priority == "normal"


def test_synthesis_report_schema():
    report = SynthesisReport(
        summary="Synthesized 2 findings",
        overall_status="complete",
        findings_count=2,
        highest_severity="high",
        details={"sources": ["threat_intel", "attack_surface"]},
    )
    assert report.findings_count == 2
    assert report.highest_severity == "high"
