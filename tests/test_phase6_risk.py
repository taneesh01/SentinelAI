"""
Phase 6 tests — Deterministic correlation and risk scoring.

Tests the locked scoring contract (phase6_scoring_contract.md):
- Deterministic scoring with exact expected values
- Indicator correlation (entity-presence corroboration)
- Conflict detection (severity rank difference >= 2)
- Fallback/degraded finding exclusion
- Monotonicity invariants
- Duplicate resistance
- Backward compatibility with Phase 2/5
- Security invariants (no LLM imports, details cannot affect score)
"""
from __future__ import annotations

import importlib
from typing import Any

import pytest

from backend.app.state.schemas import (
    FindingSeverity,
    SpecialistFinding,
    SynthesisReport,
)
from backend.app.risk.schemas import (
    CorrelatedEvidence,
    IndicatorCorrelation,
    RiskAssessment,
    RiskLevel,
)
from backend.app.risk.engine import (
    SEVERITY_WEIGHTS,
    SEVERITY_RANKS,
    CORROBORATION_CAP,
    CORROBORATION_POINTS_PER_EXTRA_SPECIALIST,
    CONFLICT_RANK_THRESHOLD,
    RISK_THRESHOLDS,
    correlate_findings,
    compute_risk_score,
    _is_fallback,
    _partition_findings,
    _normalize_indicators,
    _contribution,
    _classify_risk_level,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_finding(
    specialist: str,
    severity: str = "info",
    confidence: float = 1.0,
    indicators: list[str] | None = None,
    details: dict[str, Any] | None = None,
    finding_id: str | None = None,
) -> SpecialistFinding:
    """Helper to create a SpecialistFinding with minimal boilerplate."""
    return SpecialistFinding(
        specialist=specialist,
        finding_id=finding_id or f"{specialist}-finding",
        severity=severity,
        summary=f"Test finding from {specialist}",
        indicators=indicators or [],
        details=details or {},
        confidence=confidence,
    )


def _make_fallback_finding(
    specialist: str,
    fallback_type: str = "llm_call_timeout",
) -> SpecialistFinding:
    """Helper to create a fallback finding."""
    return SpecialistFinding(
        specialist=specialist,
        finding_id=f"{specialist}-fallback",
        severity="info",
        summary=f"Analysis inconclusive: {fallback_type}",
        indicators=[],
        details={"fallback_type": fallback_type, "fallback_reason": "test"},
        confidence=0.0,
    )


def _score_findings(findings: list[SpecialistFinding]) -> RiskAssessment:
    """Shortcut: correlate and score in one call (Phase 6 uses v1.0 contract)."""
    evidence = correlate_findings(findings)
    active, _ = _partition_findings(findings)
    return compute_risk_score(evidence, active, scoring_version="1.0")


# ---------------------------------------------------------------------------
# Constants verification
# ---------------------------------------------------------------------------

class TestConstants:
    """Verify locked constants match the scoring contract."""

    def test_severity_weights(self):
        assert SEVERITY_WEIGHTS == {
            "info": 0.0,
            "low": 15.0,
            "medium": 35.0,
            "high": 65.0,
            "critical": 90.0,
        }

    def test_severity_ranks(self):
        assert SEVERITY_RANKS == {
            "info": 0,
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4,
        }

    def test_corroboration_constants(self):
        assert CORROBORATION_POINTS_PER_EXTRA_SPECIALIST == 5.0
        assert CORROBORATION_CAP == 15.0

    def test_conflict_threshold(self):
        assert CONFLICT_RANK_THRESHOLD == 2

    def test_risk_thresholds(self):
        assert RISK_THRESHOLDS == [
            (75.0, "critical"),
            (50.0, "high"),
            (20.0, "medium"),
            (0.0, "low"),
        ]


# ---------------------------------------------------------------------------
# Deterministic scoring tests
# ---------------------------------------------------------------------------

class TestDeterministicScoring:
    """Exact-value scoring tests from the locked contract."""

    def test_single_high_severity(self):
        """Single high/1.0 finding → base=65.0, score=65.0, level=high."""
        findings = [_make_finding("threat_intel", severity="high", confidence=1.0)]
        result = _score_findings(findings)
        assert result.base_score == 65.0
        assert result.corroboration_boost == 0.0
        assert result.risk_score == 65.0
        assert result.risk_level == "high"

    def test_single_critical_severity(self):
        """Single critical/1.0 → base=90.0, score=90.0, level=critical."""
        findings = [_make_finding("threat_intel", severity="critical", confidence=1.0)]
        result = _score_findings(findings)
        assert result.base_score == 90.0
        assert result.risk_score == 90.0
        assert result.risk_level == "critical"

    def test_single_medium_severity(self):
        """Single medium/1.0 → base=35.0, score=35.0, level=medium."""
        findings = [_make_finding("phishing_analyst", severity="medium", confidence=1.0)]
        result = _score_findings(findings)
        assert result.base_score == 35.0
        assert result.risk_score == 35.0
        assert result.risk_level == "medium"

    def test_single_low_severity(self):
        """Single low/1.0 → base=15.0, score=15.0, level=low."""
        findings = [_make_finding("attack_surface", severity="low", confidence=1.0)]
        result = _score_findings(findings)
        assert result.base_score == 15.0
        assert result.risk_score == 15.0
        assert result.risk_level == "low"

    def test_single_info_severity(self):
        """Single info/1.0 → base=0.0, score=0.0, level=low."""
        findings = [_make_finding("phishing_analyst", severity="info", confidence=1.0)]
        result = _score_findings(findings)
        assert result.base_score == 0.0
        assert result.risk_score == 0.0
        assert result.risk_level == "low"

    def test_max_severity_selection(self):
        """Multiple findings: max(severity×confidence) drives base score."""
        findings = [
            _make_finding("phishing_analyst", severity="low", confidence=1.0),
            _make_finding("threat_intel", severity="high", confidence=0.8),
            _make_finding("attack_surface", severity="medium", confidence=1.0),
        ]
        result = _score_findings(findings)
        # max(15.0, 65.0*0.8=52.0, 35.0) = 52.0
        assert result.base_score == 52.0
        assert result.risk_score == 52.0  # no corroboration (no shared indicators)
        assert result.risk_level == "high"

    def test_confidence_reduces_contribution(self):
        """High severity at low confidence → reduced base contribution."""
        findings = [_make_finding("threat_intel", severity="high", confidence=0.3)]
        result = _score_findings(findings)
        # 65.0 * 0.3 = 19.5
        assert result.base_score == pytest.approx(19.5)
        assert result.risk_score == pytest.approx(19.5)
        assert result.risk_level == "low"  # 19.5 < 20.0

    def test_critical_half_confidence(self):
        """Critical at 0.5 confidence → 45.0 → medium."""
        findings = [_make_finding("threat_intel", severity="critical", confidence=0.5)]
        result = _score_findings(findings)
        assert result.base_score == pytest.approx(45.0)
        assert result.risk_level == "medium"


# ---------------------------------------------------------------------------
# Boundary condition tests
# ---------------------------------------------------------------------------

class TestBoundaryConditions:
    """Score at exact threshold boundaries."""

    def test_boundary_low_medium(self):
        """Score just below 20.0 → low; at 20.0 → medium."""
        # 19.5 → low
        f_low = [_make_finding("threat_intel", severity="high", confidence=0.3)]
        r = _score_findings(f_low)
        assert r.risk_score == pytest.approx(19.5)
        assert r.risk_level == "low"

        # Exactly 20.0 → medium (need medium/1.0 + corroboration of 0 → won't work)
        # medium at confidence 4/7 ≈ 0.571... → 35 * 0.571... = 20.0 — use exact fraction
        # Instead: low/1.0=15.0 + corroboration 5.0 = 20.0
        f_med = [
            _make_finding("threat_intel", severity="low", confidence=1.0,
                          indicators=["shared.com"]),
            _make_finding("attack_surface", severity="info", confidence=1.0,
                          indicators=["shared.com"]),
        ]
        r2 = _score_findings(f_med)
        assert r2.risk_score == pytest.approx(20.0)
        assert r2.risk_level == "medium"

    def test_boundary_medium_high(self):
        """Score at 50.0 → high."""
        # medium/1.0=35.0 + corroboration from 2 groups of 2 specialists = 10.0 → 45.0 still medium
        # Need: high * ~0.769 = 50.0 → 65.0 * (50/65) = 50.0
        f = [_make_finding("threat_intel", severity="high", confidence=50.0 / 65.0)]
        r = _score_findings(f)
        assert r.risk_score == pytest.approx(50.0)
        assert r.risk_level == "high"

    def test_boundary_high_critical(self):
        """Score at 75.0 → critical."""
        # high/1.0 = 65.0 + 2 correlated indicators × 5.0 = 10.0 → 75.0
        f = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["a.com", "b.com"]),
            _make_finding("attack_surface", severity="info", confidence=1.0,
                          indicators=["a.com", "b.com"]),
        ]
        r = _score_findings(f)
        # base = max(65.0, 0.0) = 65.0
        # corroboration: a.com N=2 → +5.0, b.com N=2 → +5.0, total = 10.0
        assert r.risk_score == pytest.approx(75.0)
        assert r.risk_level == "critical"

    def test_score_clamping_upper(self):
        """Score clamped to 100.0 even with extreme inputs."""
        # critical/1.0 = 90.0 + max corroboration 15.0 = 105.0 → clamped to 100.0
        f = [
            _make_finding("phishing_analyst", severity="critical", confidence=1.0,
                          indicators=["a.com", "b.com", "c.com"]),
            _make_finding("threat_intel", severity="critical", confidence=1.0,
                          indicators=["a.com", "b.com", "c.com"]),
            _make_finding("attack_surface", severity="critical", confidence=1.0,
                          indicators=["a.com", "b.com", "c.com"]),
        ]
        r = _score_findings(f)
        # base = 90.0
        # corroboration: 3 indicators × 5.0×(3-1)=10.0 each = 30.0 → capped at 15.0
        assert r.corroboration_boost == 15.0
        assert r.risk_score == 100.0  # clamped
        assert r.risk_level == "critical"

    def test_score_clamping_lower(self):
        """Score cannot go below 0.0."""
        # info/1.0 = 0.0, no corroboration → 0.0
        f = [_make_finding("phishing_analyst", severity="info", confidence=1.0)]
        r = _score_findings(f)
        assert r.risk_score == 0.0
        assert r.risk_level == "low"


# ---------------------------------------------------------------------------
# Correlation tests
# ---------------------------------------------------------------------------

class TestCorrelation:
    """Indicator correlation (entity-presence corroboration)."""

    def test_two_specialists_shared_indicator(self):
        """Two specialists, same indicator → corroboration_count=2, boost=5.0."""
        findings = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["evil.com"]),
            _make_finding("attack_surface", severity="medium", confidence=1.0,
                          indicators=["evil.com"]),
        ]
        evidence = correlate_findings(findings)
        assert len(evidence.correlations) == 1
        assert evidence.correlations[0].indicator == "evil.com"
        assert evidence.correlations[0].corroboration_count == 2
        assert set(evidence.correlations[0].reporting_specialists) == {
            "threat_intel", "attack_surface"
        }

        result = _score_findings(findings)
        assert result.corroboration_boost == 5.0

    def test_no_shared_indicators(self):
        """Distinct indicators → no correlations, zero corroboration."""
        findings = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["evil.com"]),
            _make_finding("attack_surface", severity="medium", confidence=1.0,
                          indicators=["other.org"]),
        ]
        evidence = correlate_findings(findings)
        assert len(evidence.correlations) == 0
        result = _score_findings(findings)
        assert result.corroboration_boost == 0.0

    def test_case_insensitive_matching(self):
        """'Evil.COM' and 'evil.com' must correlate."""
        findings = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["Evil.COM"]),
            _make_finding("attack_surface", severity="medium", confidence=1.0,
                          indicators=["evil.com"]),
        ]
        evidence = correlate_findings(findings)
        assert len(evidence.correlations) == 1
        assert evidence.correlations[0].indicator == "evil.com"

    def test_whitespace_normalization(self):
        """' evil.com ' and 'evil.com' must correlate."""
        findings = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["  evil.com  "]),
            _make_finding("attack_surface", severity="medium", confidence=1.0,
                          indicators=["evil.com"]),
        ]
        evidence = correlate_findings(findings)
        assert len(evidence.correlations) == 1

    def test_three_specialist_corroboration(self):
        """Three specialists on same indicator → N=3, boost=10.0."""
        findings = [
            _make_finding("phishing_analyst", severity="medium", confidence=1.0,
                          indicators=["evil.com"]),
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["evil.com"]),
            _make_finding("attack_surface", severity="low", confidence=1.0,
                          indicators=["evil.com"]),
        ]
        evidence = correlate_findings(findings)
        assert len(evidence.correlations) == 1
        assert evidence.correlations[0].corroboration_count == 3
        result = _score_findings(findings)
        assert result.corroboration_boost == 10.0

    def test_corroboration_cap(self):
        """Corroboration capped at 15.0 even with many correlated indicators."""
        findings = [
            _make_finding("phishing_analyst", severity="medium", confidence=1.0,
                          indicators=["a.com", "b.com", "c.com", "d.com"]),
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["a.com", "b.com", "c.com", "d.com"]),
        ]
        # 4 indicators × 5.0 each = 20.0 → capped at 15.0
        result = _score_findings(findings)
        assert result.corroboration_boost == 15.0


# ---------------------------------------------------------------------------
# Conflict tests
# ---------------------------------------------------------------------------

class TestConflictDetection:
    """Severity conflicts within correlated groups."""

    def test_conflict_high_vs_low(self):
        """Rank difference |3-1|=2 >= 2 → conflict."""
        findings = [
            _make_finding("threat_intel", severity="high", confidence=0.9,
                          indicators=["example.com"]),
            _make_finding("attack_surface", severity="low", confidence=1.0,
                          indicators=["example.com"]),
        ]
        evidence = correlate_findings(findings)
        assert len(evidence.conflicts) == 1
        assert evidence.conflicts[0].is_conflict is True

        result = _score_findings(findings)
        assert result.conflict_flag is True

    def test_no_conflict_high_vs_medium(self):
        """Rank difference |3-2|=1 < 2 → no conflict."""
        findings = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["example.com"]),
            _make_finding("attack_surface", severity="medium", confidence=1.0,
                          indicators=["example.com"]),
        ]
        evidence = correlate_findings(findings)
        assert len(evidence.conflicts) == 0
        result = _score_findings(findings)
        assert result.conflict_flag is False

    def test_conflict_critical_vs_low(self):
        """Rank difference |4-1|=3 >= 2 → conflict."""
        findings = [
            _make_finding("threat_intel", severity="critical", confidence=1.0,
                          indicators=["example.com"]),
            _make_finding("attack_surface", severity="low", confidence=1.0,
                          indicators=["example.com"]),
        ]
        evidence = correlate_findings(findings)
        assert len(evidence.conflicts) == 1
        assert evidence.conflicts[0].is_conflict is True

    def test_conflict_medium_vs_info(self):
        """Rank difference |2-0|=2 >= 2 → conflict."""
        findings = [
            _make_finding("threat_intel", severity="medium", confidence=1.0,
                          indicators=["example.com"]),
            _make_finding("attack_surface", severity="info", confidence=1.0,
                          indicators=["example.com"]),
        ]
        evidence = correlate_findings(findings)
        assert len(evidence.conflicts) == 1

    def test_conflict_surfaces_in_synthesis_report(self):
        """Conflict flag propagates to SynthesisReport via synthesizer node."""
        from backend.app.graph.nodes.synthesizer import synthesizer_node

        findings = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["example.com"]),
            _make_finding("attack_surface", severity="low", confidence=1.0,
                          indicators=["example.com"]),
        ]
        state = {
            "investigation_id": "test-conflict",
            "event_type": "test",
            "raw_payload": {},
            "findings": findings,
            "status": "investigating",
        }
        result = synthesizer_node(state)
        assert result["synthesis"].conflict_detected is True
        assert result["risk_assessment"].conflict_flag is True

    def test_conflict_zero_numeric_effect(self):
        """Conflict detection has ZERO effect on risk_score.

        Compare: same findings with and without conflict — only the
        severity ranking matters, not the conflict flag itself.
        """
        # Conflicted group: high + low on same indicator
        f_conflict = [
            _make_finding("threat_intel", severity="high", confidence=0.9,
                          indicators=["example.com"]),
            _make_finding("attack_surface", severity="low", confidence=1.0,
                          indicators=["example.com"]),
        ]
        r_conflict = _score_findings(f_conflict)

        # Non-conflicted group: high + medium on same indicator (same base)
        f_no_conflict = [
            _make_finding("threat_intel", severity="high", confidence=0.9,
                          indicators=["example.com"]),
            _make_finding("attack_surface", severity="medium", confidence=1.0,
                          indicators=["example.com"]),
        ]
        r_no_conflict = _score_findings(f_no_conflict)

        # Both have same base_score (max of 58.5 vs 35.0 = 58.5)
        assert r_conflict.base_score == r_no_conflict.base_score == pytest.approx(58.5)
        # Both have same corroboration (N=2, +5.0)
        assert r_conflict.corroboration_boost == r_no_conflict.corroboration_boost == 5.0
        # Same risk_score
        assert r_conflict.risk_score == r_no_conflict.risk_score == pytest.approx(63.5)
        # Only metadata differs
        assert r_conflict.conflict_flag is True
        assert r_no_conflict.conflict_flag is False


# ---------------------------------------------------------------------------
# Exact arithmetic from scoring contract
# ---------------------------------------------------------------------------

class TestContractArithmetic:
    """Exact arithmetic examples from phase6_scoring_contract.md."""

    def test_example_a_high_090_vs_low_100(self):
        """Contract Example A: high/0.90 vs low/1.00 same indicator."""
        findings = [
            _make_finding("phishing_analyst", severity="high", confidence=0.90,
                          indicators=["example.com"]),
            _make_finding("attack_surface", severity="low", confidence=1.00,
                          indicators=["example.com"]),
        ]
        r = _score_findings(findings)
        assert r.base_score == pytest.approx(58.5)
        assert r.corroboration_boost == pytest.approx(5.0)
        assert r.risk_score == pytest.approx(63.5)
        assert r.risk_level == "high"
        assert r.conflict_flag is True

    def test_example_b_critical_100_vs_low_100(self):
        """Contract Example B: critical/1.00 vs low/1.00 same indicator."""
        findings = [
            _make_finding("phishing_analyst", severity="critical", confidence=1.00,
                          indicators=["example.com"]),
            _make_finding("attack_surface", severity="low", confidence=1.00,
                          indicators=["example.com"]),
        ]
        r = _score_findings(findings)
        assert r.base_score == pytest.approx(90.0)
        assert r.corroboration_boost == pytest.approx(5.0)
        assert r.risk_score == pytest.approx(95.0)
        assert r.risk_level == "critical"
        assert r.conflict_flag is True

    def test_example_c_high_100_vs_medium_100(self):
        """Contract Example C: high/1.00 vs medium/1.00 same indicator."""
        findings = [
            _make_finding("phishing_analyst", severity="high", confidence=1.00,
                          indicators=["example.com"]),
            _make_finding("attack_surface", severity="medium", confidence=1.00,
                          indicators=["example.com"]),
        ]
        r = _score_findings(findings)
        assert r.base_score == pytest.approx(65.0)
        assert r.corroboration_boost == pytest.approx(5.0)
        assert r.risk_score == pytest.approx(70.0)
        assert r.risk_level == "high"
        assert r.conflict_flag is False

    def test_example_d_medium_100_vs_info_100(self):
        """Contract Example D: medium/1.00 vs info/1.00 same indicator."""
        findings = [
            _make_finding("phishing_analyst", severity="medium", confidence=1.00,
                          indicators=["example.com"]),
            _make_finding("attack_surface", severity="info", confidence=1.00,
                          indicators=["example.com"]),
        ]
        r = _score_findings(findings)
        assert r.base_score == pytest.approx(35.0)
        assert r.corroboration_boost == pytest.approx(5.0)
        assert r.risk_score == pytest.approx(40.0)
        assert r.risk_level == "medium"
        assert r.conflict_flag is True


# ---------------------------------------------------------------------------
# Fallback handling tests
# ---------------------------------------------------------------------------

class TestFallbackHandling:
    """Fallback/degraded findings: excluded from numeric scoring."""

    def test_fallback_excluded_from_scoring(self):
        """Active high + fallback → score from active only, degraded=True."""
        findings = [
            _make_finding("threat_intel", severity="high", confidence=1.0),
            _make_fallback_finding("attack_surface"),
        ]
        r = _score_findings(findings)
        assert r.base_score == 65.0
        assert r.risk_score == 65.0
        assert r.degraded is True

    def test_all_specialists_failed(self):
        """All fallback → score=0.0, level=unassessed, degraded=True."""
        findings = [
            _make_fallback_finding("phishing_analyst"),
            _make_fallback_finding("threat_intel"),
            _make_fallback_finding("attack_surface"),
        ]
        r = _score_findings(findings)
        assert r.base_score == 0.0
        assert r.corroboration_boost == 0.0
        assert r.risk_score == 0.0
        assert r.risk_level == "unassessed"
        assert r.degraded is True
        assert r.conflict_flag is False

    def test_fallback_not_in_corroboration(self):
        """Fallback findings cannot contribute to corroboration."""
        findings = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["evil.com"]),
            _make_fallback_finding("attack_surface"),
        ]
        evidence = correlate_findings(findings)
        # Only 1 specialist reported evil.com → no correlated group
        assert len(evidence.correlations) == 0
        assert evidence.fallback_findings == 1
        assert evidence.active_findings == 1

    def test_fallback_details_preserved(self):
        """Fallback details are preserved in correlated evidence for audit."""
        findings = [_make_fallback_finding("threat_intel", "deadline_exceeded")]
        evidence = correlate_findings(findings)
        assert len(evidence.fallback_details) == 1
        assert evidence.fallback_details[0]["fallback_type"] == "deadline_exceeded"

    def test_is_fallback_detection(self):
        """_is_fallback correctly identifies fallback findings."""
        normal = _make_finding("threat_intel", severity="high")
        fallback = _make_fallback_finding("threat_intel")
        assert _is_fallback(normal) is False
        assert _is_fallback(fallback) is True


# ---------------------------------------------------------------------------
# Zero findings
# ---------------------------------------------------------------------------

class TestZeroFindings:
    """Edge case: no findings at all."""

    def test_zero_findings_score(self):
        """Empty findings → score=0.0, level=low, degraded=False."""
        r = _score_findings([])
        assert r.base_score == 0.0
        assert r.corroboration_boost == 0.0
        assert r.risk_score == 0.0
        assert r.risk_level == "low"
        assert r.degraded is False
        assert r.conflict_flag is False

    def test_zero_findings_differs_from_all_fallback_in_risk_level(self):
        """Zero findings produces low risk, while all-fallback produces unassessed."""
        r_zero = _score_findings([])
        r_all_fb = _score_findings([
            _make_fallback_finding("phishing_analyst"),
            _make_fallback_finding("threat_intel"),
        ])
        assert r_zero.risk_score == r_all_fb.risk_score == 0.0
        assert r_zero.risk_level == "low"
        assert r_all_fb.risk_level == "unassessed"
        # Only difference is degraded flag and unassessed status
        assert r_zero.degraded is False
        assert r_all_fb.degraded is True


# ---------------------------------------------------------------------------
# Monotonicity / invariant tests
# ---------------------------------------------------------------------------

class TestMonotonicity:
    """Invariants I-1 through I-4 from the scoring contract."""

    def test_adding_lower_severity_cannot_decrease_score(self):
        """I-1: Adding lower-severity finding to correlated group → score non-decreasing."""
        # Start with just high
        f_before = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["evil.com"]),
        ]
        score_before = _score_findings(f_before).risk_score

        # Add low on same indicator
        f_after = f_before + [
            _make_finding("attack_surface", severity="low", confidence=1.0,
                          indicators=["evil.com"]),
        ]
        score_after = _score_findings(f_after).risk_score

        assert score_after >= score_before

    def test_adding_unrelated_finding_cannot_decrease_score(self):
        """I-2: Adding unrelated finding → score non-decreasing."""
        f_before = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["evil.com"]),
        ]
        score_before = _score_findings(f_before).risk_score

        f_after = f_before + [
            _make_finding("attack_surface", severity="low", confidence=0.5,
                          indicators=["unrelated.org"]),
        ]
        score_after = _score_findings(f_after).risk_score

        assert score_after >= score_before

    def test_adversarial_low_severity_cannot_reduce_critical(self):
        """I-4: Attacker adding contradictory low findings cannot reduce critical score."""
        f_critical = [
            _make_finding("threat_intel", severity="critical", confidence=1.0,
                          indicators=["evil.com"]),
        ]
        score_critical = _score_findings(f_critical).risk_score

        f_with_attacker = f_critical + [
            _make_finding("attack_surface", severity="low", confidence=1.0,
                          indicators=["evil.com"]),
        ]
        score_with_attacker = _score_findings(f_with_attacker).risk_score

        assert score_with_attacker >= score_critical
        assert _score_findings(f_with_attacker).risk_level == "critical"

    def test_multiple_weak_cannot_overwhelm_strong(self):
        """Multiple weak corroborating findings cannot reduce a strong finding's dominance."""
        # 3 low findings corroborating on indicator X
        f_weak = [
            _make_finding("phishing_analyst", severity="low", confidence=1.0,
                          indicators=["weak.com"]),
            _make_finding("threat_intel", severity="low", confidence=1.0,
                          indicators=["weak.com"]),
            _make_finding("attack_surface", severity="low", confidence=1.0,
                          indicators=["weak.com"]),
        ]
        r_weak = _score_findings(f_weak)
        # base=15.0, corroboration=5.0*(3-1)=10.0, total=25.0 → medium
        assert r_weak.base_score == 15.0
        assert r_weak.risk_score == 25.0
        assert r_weak.risk_level == "medium"

        # A single high finding on its own
        f_strong = [_make_finding("threat_intel", severity="high", confidence=1.0)]
        r_strong = _score_findings(f_strong)
        # base=65.0, no corroboration → 65.0 → high
        assert r_strong.risk_score == 65.0
        assert r_strong.risk_level == "high"

        # The strong finding dominates even the weak corroborated group
        assert r_strong.risk_score > r_weak.risk_score

    def test_critical_dominance(self):
        """Critical evidence dominates regardless of other findings."""
        f = [
            _make_finding("phishing_analyst", severity="info", confidence=1.0),
            _make_finding("threat_intel", severity="critical", confidence=1.0),
            _make_finding("attack_surface", severity="low", confidence=1.0),
        ]
        r = _score_findings(f)
        assert r.base_score == 90.0
        assert r.risk_level == "critical"


# ---------------------------------------------------------------------------
# Duplicate resistance tests
# ---------------------------------------------------------------------------

class TestDuplicateResistance:
    """I-8: Repeating indicators cannot inflate score."""

    def test_duplicate_indicators_in_single_finding(self):
        """Same indicator repeated in one finding → no extra corroboration."""
        f = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["evil.com", "Evil.COM", "EVIL.COM", "evil.com"]),
            _make_finding("attack_surface", severity="medium", confidence=1.0,
                          indicators=["evil.com"]),
        ]
        r = _score_findings(f)
        # Only 1 correlated indicator, N=2 → +5.0
        assert r.corroboration_boost == 5.0

    def test_single_specialist_cannot_self_corroborate(self):
        """One specialist with repeated indicators → no corroboration (N=1)."""
        f = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["evil.com", "evil.com", "evil.com"]),
        ]
        evidence = correlate_findings(f)
        assert len(evidence.correlations) == 0
        r = _score_findings(f)
        assert r.corroboration_boost == 0.0

    def test_duplicate_findings_same_specialist_cannot_inflate(self):
        """Regression: duplicate findings from same specialist must not inflate N(i).

        threat_intel × 2 + attack_surface × 1, all reporting evil.com:
        N("evil.com") must be 2 (distinct specialists), not 3.
        Corroboration must be +5.0, not +10.0.
        """
        f = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["evil.com"], finding_id="ti-1"),
            _make_finding("threat_intel", severity="critical", confidence=0.9,
                          indicators=["evil.com"], finding_id="ti-2"),
            _make_finding("attack_surface", severity="low", confidence=1.0,
                          indicators=["evil.com"], finding_id="as-1"),
        ]
        evidence = correlate_findings(f)
        # Only 2 distinct specialist types reported evil.com
        assert len(evidence.correlations) == 1
        assert evidence.correlations[0].corroboration_count == 2
        assert set(evidence.correlations[0].reporting_specialists) == {
            "threat_intel", "attack_surface"
        }

        r = _score_findings(f)
        # Corroboration: N=2 → 5.0 × (2-1) = 5.0
        assert r.corroboration_boost == 5.0
        # Base score: max(65*1.0=65.0, 90*0.9=81.0, 15*1.0=15.0) = 81.0
        assert r.base_score == pytest.approx(81.0)
        assert r.risk_score == pytest.approx(86.0)  # 81.0 + 5.0


# ---------------------------------------------------------------------------
# Cross-process determinism tests
# ---------------------------------------------------------------------------

class TestDeterministicOrdering:
    """Regression: correlation/conflict/contributing-factor ordering must be
    deterministic across runs, not dependent on set iteration order."""

    def test_correlation_order_is_sorted_by_indicator(self):
        """Correlations must be ordered alphabetically by normalized indicator."""
        findings = [
            _make_finding("phishing_analyst", severity="high", confidence=1.0,
                          indicators=["zebra.com", "alpha.com", "middle.org"]),
            _make_finding("threat_intel", severity="medium", confidence=1.0,
                          indicators=["zebra.com", "alpha.com", "middle.org"]),
        ]
        evidence = correlate_findings(findings)
        # All 3 indicators are correlated (N=2 each)
        assert len(evidence.correlations) == 3
        indicators_order = [c.indicator for c in evidence.correlations]
        assert indicators_order == ["alpha.com", "middle.org", "zebra.com"]

    def test_unique_indicators_are_sorted(self):
        """unique_indicators list must be sorted."""
        findings = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["Zebra.com", "Alpha.com"]),
        ]
        evidence = correlate_findings(findings)
        assert evidence.unique_indicators == ["alpha.com", "zebra.com"]

    def test_repeated_runs_produce_identical_correlation_objects(self):
        """Multiple calls with identical inputs produce identical IndicatorCorrelation lists."""
        findings = [
            _make_finding("phishing_analyst", severity="high", confidence=0.8,
                          indicators=["c.com", "a.com", "b.com"]),
            _make_finding("threat_intel", severity="low", confidence=1.0,
                          indicators=["b.com", "c.com", "a.com"]),
        ]
        results = [correlate_findings(findings) for _ in range(10)]
        # All 10 runs must produce identical correlation indicator ordering
        first_indicators = [c.indicator for c in results[0].correlations]
        for r in results[1:]:
            assert [c.indicator for c in r.correlations] == first_indicators
        # And the order must be sorted
        assert first_indicators == sorted(first_indicators)


# ---------------------------------------------------------------------------
# Security / invariant tests
# ---------------------------------------------------------------------------

class TestSecurityInvariants:
    """Security invariants from the ADR and scoring contract."""

    def test_no_llm_imports_in_risk_engine(self):
        """SI-1: risk.engine has zero imports from backend.app.llm."""
        engine_module = importlib.import_module("backend.app.risk.engine")
        source_file = engine_module.__file__
        assert source_file is not None
        with open(source_file) as f:
            source = f.read()
        assert "backend.app.llm" not in source
        assert "call_ollama" not in source

    def test_no_llm_imports_in_risk_schemas(self):
        """SI-1: risk.schemas has zero imports from backend.app.llm."""
        schema_module = importlib.import_module("backend.app.risk.schemas")
        source_file = schema_module.__file__
        assert source_file is not None
        with open(source_file) as f:
            source = f.read()
        assert "backend.app.llm" not in source

    def test_details_cannot_affect_risk_score(self):
        """SI-2: Adversarial details dict cannot influence numeric risk score."""
        # Normal finding
        f_normal = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          details={"analysis": "benign"}),
        ]
        r_normal = _score_findings(f_normal)

        # Same finding with adversarial details
        f_adversarial = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          details={"risk_score": 100.0, "risk_level": "critical",
                                   "override": True, "severity": "info"}),
        ]
        r_adversarial = _score_findings(f_adversarial)

        assert r_normal.risk_score == r_adversarial.risk_score == 65.0

    def test_scoring_version_tag(self):
        """RiskAssessment includes scoring_version (v1.0 preserved for Phase 6, v1.1 default)."""
        r = _score_findings([_make_finding("threat_intel", severity="high")])
        assert r.scoring_version == "1.0"
        # Verify default scoring_version on new unpinned calls is v1.1
        evidence = correlate_findings([_make_finding("threat_intel", severity="high")])
        r_default = compute_risk_score(evidence, [_make_finding("threat_intel", severity="high")])
        assert r_default.scoring_version == "1.1"

    def test_risk_assessment_frozen(self):
        """RiskAssessment is immutable (frozen=True)."""
        r = _score_findings([_make_finding("threat_intel", severity="high")])
        with pytest.raises(Exception):
            r.risk_score = 0.0  # type: ignore[misc]

    def test_deterministic_reproducibility(self):
        """I-6: Same inputs → same outputs, always."""
        findings = [
            _make_finding("phishing_analyst", severity="medium", confidence=0.7,
                          indicators=["x.com"]),
            _make_finding("threat_intel", severity="high", confidence=0.9,
                          indicators=["x.com", "y.com"]),
        ]
        r1 = _score_findings(findings)
        r2 = _score_findings(findings)
        assert r1.risk_score == r2.risk_score
        assert r1.risk_level == r2.risk_level
        assert r1.base_score == r2.base_score
        assert r1.corroboration_boost == r2.corroboration_boost
        assert r1.conflict_flag == r2.conflict_flag


# ---------------------------------------------------------------------------
# Graph integration / backward compatibility
# ---------------------------------------------------------------------------

class TestGraphIntegration:
    """Synthesizer node integration and Phase 2 backward compatibility."""

    def test_synthesizer_produces_risk_assessment(self):
        """Synthesizer node returns risk_assessment in state."""
        from backend.app.graph.nodes.synthesizer import synthesizer_node

        findings = [
            _make_finding("threat_intel", severity="high", confidence=1.0,
                          indicators=["evil.com"]),
            _make_finding("attack_surface", severity="low", confidence=1.0,
                          indicators=["evil.com"]),
        ]
        state = {
            "investigation_id": "test-integration",
            "event_type": "test",
            "raw_payload": {},
            "findings": findings,
            "status": "investigating",
        }
        result = synthesizer_node(state)

        assert "risk_assessment" in result
        assert "correlated_evidence" in result
        assert "synthesis" in result
        assert result["status"] == "synthesized"

        ra = result["risk_assessment"]
        assert isinstance(ra, RiskAssessment)
        assert ra.risk_score == pytest.approx(70.0)  # 65.0 + 5.0 corroboration
        assert ra.risk_level == "high"

    def test_synthesizer_backward_compatible_fields(self):
        """SynthesisReport preserves findings_count, highest_severity, summary format."""
        from backend.app.graph.nodes.synthesizer import synthesizer_node

        findings = [
            _make_finding("threat_intel", severity="high", confidence=1.0),
            _make_finding("attack_surface", severity="low", confidence=1.0),
        ]
        state = {
            "investigation_id": "test-compat",
            "event_type": "test",
            "raw_payload": {},
            "findings": findings,
            "status": "investigating",
        }
        result = synthesizer_node(state)
        report = result["synthesis"]

        # Phase 2 backward compatibility assertions
        assert report.findings_count == 2
        assert report.highest_severity == "high"
        assert report.overall_status == "synthesis_complete"
        assert "Synthesized 2 findings" in report.summary
        assert "specialist_breakdown" in report.details

    def test_synthesis_report_with_defaults(self):
        """SynthesisReport can be constructed with old-style args (no Phase 6 fields)."""
        report = SynthesisReport(
            summary="Test",
            overall_status="complete",
            findings_count=1,
            highest_severity="high",
            details={"test": True},
        )
        # Defaults for Phase 6 fields
        assert report.risk_score == 0.0
        assert report.risk_level == "low"
        assert report.conflict_detected is False
        assert report.degraded is False

    def test_zero_findings_synthesizer(self):
        """Synthesizer handles zero findings (unclassified event path)."""
        from backend.app.graph.nodes.synthesizer import synthesizer_node

        state = {
            "investigation_id": "test-zero",
            "event_type": "unknown",
            "raw_payload": {},
            "findings": [],
            "status": "investigating",
        }
        result = synthesizer_node(state)
        assert result["synthesis"].findings_count == 0
        assert result["synthesis"].risk_score == 0.0
        assert result["synthesis"].risk_level == "low"
        assert result["risk_assessment"].risk_score == 0.0
