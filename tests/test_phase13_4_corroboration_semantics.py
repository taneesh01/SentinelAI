"""
Phase 13.4 tests — Risk Attribution and Corroboration Semantics.

Validates the distinction between:
- Agent Agreement (consensus on shared input observables / URLs) -> +0.0 bonus
- Independent Evidence Corroboration (distinct supporting threat indicators) -> +5.0 bonus
- Missing/unavailable evidence (DNS non-resolution, missing reputation) -> +0.0 bonus
- Independent positive evidence capability to increase risk
- Scoring contract versioning (v1.1 active, v1.0 backward compatible)
- Preservation of original phishing sample HIGH classification
"""
from __future__ import annotations

import pytest

from backend.app.risk.engine import (
    correlate_findings,
    compute_risk_score,
    DEFAULT_SCORING_VERSION,
)
from backend.app.risk.schemas import RiskAssessment
from backend.app.state.schemas import SpecialistFinding


def _make_finding(
    specialist: str,
    severity: str = "info",
    confidence: float = 1.0,
    indicators: list[str] | None = None,
    details: dict | None = None,
    finding_id: str | None = None,
    summary: str | None = None,
) -> SpecialistFinding:
    return SpecialistFinding(
        specialist=specialist,
        finding_id=finding_id or f"{specialist}-finding",
        severity=severity,
        summary=summary or f"Test finding from {specialist}",
        indicators=indicators or [],
        details=details or {},
        confidence=confidence,
    )


class TestPhase134CorroborationSemantics:
    """Deterministic tests for Phase 13.4 corroboration semantics and scoring versioning."""

    def test_two_agents_repeating_same_url_no_independent_evidence_bonus(self):
        """Two agents repeating the same URL from the email awards 0.0 corroboration bonus (Agent Agreement)."""
        raw_payload = {
            "url": "https://payroll-login.example.invalid/verify?case=DEMO-001",
            "suspicious_urls": ["https://payroll-login.example.invalid/verify?case=DEMO-001"],
            "sender": "payroll-security@example.invalid",
            "recipient": "finance-analyst@company.local",
        }
        # Specialist 1: phishing analyst extracts the submitted URL
        f1 = _make_finding(
            "phishing_analyst",
            severity="high",
            confidence=0.8,
            indicators=["https://payroll-login.example.invalid/verify?case=DEMO-001"],
            details={"attack_type": "credential_harvesting"},
        )
        # Specialist 2: threat intel analyzes the exact same submitted URL
        f2 = _make_finding(
            "threat_intel",
            severity="high",
            confidence=0.8,
            indicators=["https://payroll-login.example.invalid/verify?case=DEMO-001"],
            details={"domain": "payroll-login.example.invalid"},
        )

        evidence = correlate_findings([f1, f2], raw_payload=raw_payload)
        assert len(evidence.correlations) == 1
        corr = evidence.correlations[0]
        assert corr.correlation_type == "agreement"
        assert corr.corroboration_count == 2
        assert evidence.distinct_indicator_corroboration is False

        result = compute_risk_score(evidence, [f1, f2], raw_payload=raw_payload, scoring_version="1.1")
        # Base score = 65.0 * 0.8 = 52.0
        assert result.base_score == pytest.approx(52.0)
        # No independent corroboration bonus awarded for echoing the same URL
        assert result.corroboration_boost == 0.0
        assert result.risk_score == pytest.approx(52.0)
        assert result.risk_level == "high"  # 52.0 >= 50.0 remains solidly HIGH
        assert result.scoring_version == "1.1"

        # Verify audit factor records agent agreement explicitly
        agreement_factor = any("agent agreement" in factor for factor in result.contributing_factors)
        assert agreement_factor is True

    def test_two_agents_identifying_genuinely_distinct_supporting_indicators(self):
        """Two agents identifying genuinely distinct supporting indicators awards +5.0 corroboration."""
        raw_payload = {
            "url": "https://payroll-login.example.com/verify",
            "sender": "attacker@external-evil.com",
        }
        # Specialist 1 identifies the phishing lure URL
        f1 = _make_finding(
            "phishing_analyst",
            severity="high",
            confidence=0.8,
            indicators=["https://payroll-login.example.com/verify"],
            details={"attack_type": "credential_harvesting"},
        )
        # Specialist 2 independently discovers the distinct C2 hosting IP
        f2 = _make_finding(
            "threat_intel",
            severity="high",
            confidence=0.8,
            indicators=["198.51.100.24"],
            details={"c2_infrastructure": True, "ip_reputation": "malicious"},
        )

        evidence = correlate_findings([f1, f2], raw_payload=raw_payload)
        # Distinct supporting indicators across specialists detected
        assert evidence.distinct_indicator_corroboration is True
        assert "phishing_analyst" in evidence.distinct_indicators_by_specialist
        assert "threat_intel" in evidence.distinct_indicators_by_specialist

        result = compute_risk_score(evidence, [f1, f2], raw_payload=raw_payload, scoring_version="1.1")
        # Base score = 65.0 * 0.8 = 52.0
        assert result.base_score == pytest.approx(52.0)
        # Independent corroboration bonus awarded (+5.0)
        assert result.corroboration_boost == 5.0
        assert result.risk_score == pytest.approx(57.0)
        assert result.risk_level == "high"

        corrob_factor = any("distinct supporting indicators" in factor for factor in result.contributing_factors)
        assert corrob_factor is True

    def test_missing_dns_or_reputation_information_no_corroboration_bonus(self):
        """Missing DNS resolution or reputation information receives 0.0 corroboration bonus."""
        raw_payload = {
            "url": "https://unknown-service.example.invalid/auth",
            "sender": "internal-user@company.local",
        }
        f1 = _make_finding(
            "phishing_analyst",
            severity="low",
            confidence=0.5,
            indicators=["https://unknown-service.example.invalid/auth"],
        )
        f2 = _make_finding(
            "threat_intel",
            severity="low",
            confidence=0.5,
            indicators=["https://unknown-service.example.invalid/auth"],
            details={"dns_status": "unresolved", "evidence_status": "unavailable"},
        )

        evidence = correlate_findings([f1, f2], raw_payload=raw_payload)
        result = compute_risk_score(evidence, [f1, f2], raw_payload=raw_payload, scoring_version="1.1")
        assert result.corroboration_boost == 0.0
        assert result.risk_score == pytest.approx(7.5)  # 15.0 * 0.5 = 7.5
        assert result.risk_level == "low"

    def test_independent_positive_evidence_remains_capable_of_increasing_risk(self):
        """Independent positive evidence (e.g. verified C2 or malware indicator) increases the risk assessment."""
        raw_payload = {"url": "https://suspicious-login.example.com/auth"}
        f_analyst = _make_finding(
            "phishing_analyst",
            severity="medium",
            confidence=0.8,
            indicators=["https://suspicious-login.example.com/auth"],
        )

        # Baseline: only phishing analyst finding (no independent intel yet)
        evidence_baseline = correlate_findings([f_analyst], raw_payload=raw_payload)
        res_baseline = compute_risk_score(evidence_baseline, [f_analyst], raw_payload=raw_payload, scoring_version="1.1")
        assert res_baseline.risk_score == pytest.approx(28.0)  # 35.0 * 0.8
        assert res_baseline.risk_level == "medium"
        assert res_baseline.corroboration_boost == 0.0

        # Now threat intel confirms independent positive evidence (active C2 host)
        f_intel = _make_finding(
            "threat_intel",
            severity="high",
            confidence=1.0,
            indicators=["c2.malicious-network.org"],
            details={"c2_infrastructure": True},
        )
        evidence_with_intel = correlate_findings([f_analyst, f_intel], raw_payload=raw_payload)
        res_with_intel = compute_risk_score(evidence_with_intel, [f_analyst, f_intel], raw_payload=raw_payload, scoring_version="1.1")

        # Risk increased in both base score (65.0) and corroboration boost (+5.0)
        assert res_with_intel.base_score == 65.0
        assert res_with_intel.corroboration_boost == 5.0
        assert res_with_intel.risk_score == 70.0
        assert res_with_intel.risk_level == "high"
        assert res_with_intel.risk_score > res_baseline.risk_score

    def test_scoring_version_identification_and_preservation(self):
        """scoring_version identifies algorithm logic and increments from 1.0 to 1.1 while preserving historical 1.0."""
        assert DEFAULT_SCORING_VERSION == "1.1"

        f = _make_finding("phishing_analyst", severity="high", confidence=0.8)
        evidence = correlate_findings([f])

        # New unpinned assessment produces 1.1
        res_new = compute_risk_score(evidence, [f])
        assert res_new.scoring_version == "1.1"

        # Explicitly requesting legacy 1.0 preserves historical 1.0 contract
        res_legacy = compute_risk_score(evidence, [f], scoring_version="1.0")
        assert res_legacy.scoring_version == "1.0"

        # Pydantic schema deserialization preserves historical records
        historical_dict = {
            "risk_score": 57.0,
            "risk_level": "high",
            "base_score": 52.0,
            "corroboration_boost": 5.0,
            "contributing_factors": ["legacy factor"],
            "conflict_flag": False,
            "degraded": False,
            "scoring_version": "1.0",
        }
        historical_obj = RiskAssessment(**historical_dict)
        assert historical_obj.scoring_version == "1.0"
        assert historical_obj.risk_score == 57.0

    def test_original_phishing_sample_remains_high_under_v11(self):
        """Under v1.1, the exact original phishing sample remains HIGH (52.0 >= 50.0) without unearned corroboration."""
        raw_payload = {
            "sender": "payroll-security@example.invalid",
            "recipient": "finance-analyst@company.local",
            "subject": "Urgent: Verify Your Corporate Payroll Account",
            "suspicious_urls": ["https://payroll-login.example.invalid/verify?case=DEMO-001"],
            "url": "https://payroll-login.example.invalid/verify?case=DEMO-001",
        }
        # Phishing analyst detects credential harvesting & urgency
        f_phish = _make_finding(
            "phishing_analyst",
            severity="high",
            confidence=0.8,
            indicators=["https://payroll-login.example.invalid/verify?case=DEMO-001"],
            details={"attack_type": "credential_harvesting", "urgency": "high"},
            summary="Credential harvesting detected targeting corporate payroll credentials",
        )
        # Threat intel has unresolvable test domain
        f_intel = _make_finding(
            "threat_intel",
            severity="low",
            confidence=0.5,
            indicators=["https://payroll-login.example.invalid/verify?case=DEMO-001"],
            details={"dns_status": "unresolved", "evidence_status": "unavailable"},
            summary="Threat intelligence analysis: domain unresolvable",
        )

        evidence = correlate_findings([f_phish, f_intel], raw_payload=raw_payload)
        result = compute_risk_score(evidence, [f_phish, f_intel], raw_payload=raw_payload, scoring_version="1.1")

        # Substantive phishing threat indicators establish base score = 52.0
        assert result.base_score == pytest.approx(52.0)
        # Corroboration boost is 0.0 (no unearned +5)
        assert result.corroboration_boost == 0.0
        # Risk score is 52.0, solidly HIGH (>= 50.0)
        assert result.risk_score == pytest.approx(52.0)
        assert result.risk_level == "high"
        assert result.scoring_version == "1.1"
