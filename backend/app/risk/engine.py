"""
Deterministic correlation and risk-scoring engine for Phase 6.

Implements the locked 10-step scoring pipeline from phase6_scoring_contract.md.
Zero LLM involvement. Zero network access. Zero external state.
All functions are pure: identical inputs always produce identical outputs.

Scoring contract version: 1.0
"""
from __future__ import annotations

from typing import Any

from backend.app.state.schemas import (
    FindingSeverity,
    SpecialistFinding,
    SpecialistType,
)
from backend.app.risk.schemas import (
    CorrelatedEvidence,
    IndicatorCorrelation,
    RiskAssessment,
    RiskLevel,
)

# ---------------------------------------------------------------------------
# Constants (LOCKED — from phase6_scoring_contract.md)
# ---------------------------------------------------------------------------

SEVERITY_RANKS: dict[FindingSeverity, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SEVERITY_WEIGHTS: dict[FindingSeverity, float] = {
    "info": 0.0,
    "low": 15.0,
    "medium": 35.0,
    "high": 65.0,
    "critical": 90.0,
}

CORROBORATION_POINTS_PER_EXTRA_SPECIALIST: float = 5.0
CORROBORATION_CAP: float = 15.0

CONFLICT_RANK_THRESHOLD: int = 2

# Applied top-down: first threshold where risk_score >= value determines level.
RISK_THRESHOLDS: list[tuple[float, RiskLevel]] = [
    (75.0, "critical"),
    (50.0, "high"),
    (20.0, "medium"),
    (0.0, "low"),
]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _is_fallback(finding: SpecialistFinding) -> bool:
    """A finding is a fallback if deterministic Python set 'fallback_type' in details."""
    return "fallback_type" in finding.details


def _classify_risk_level(risk_score: float) -> RiskLevel:
    """Map a numeric risk score to a categorical risk level.

    Applied top-down: first threshold where risk_score >= value determines level.
    """
    for threshold, level in RISK_THRESHOLDS:
        if risk_score >= threshold:
            return level
    # Unreachable for risk_score >= 0.0 since last threshold is 0.0,
    # but satisfies the type checker.
    return "low"


# ---------------------------------------------------------------------------
# STEP 0 — Partition
# ---------------------------------------------------------------------------


def _partition_findings(
    findings: list[SpecialistFinding],
) -> tuple[list[SpecialistFinding], list[SpecialistFinding]]:
    """Partition findings into active (non-fallback) and fallback sets.

    All subsequent numeric and correlation operations operate exclusively
    on the active set.
    """
    active: list[SpecialistFinding] = []
    fallback: list[SpecialistFinding] = []
    for f in findings:
        if _is_fallback(f):
            fallback.append(f)
        else:
            active.append(f)
    return active, fallback


# ---------------------------------------------------------------------------
# STEP 1 — Normalize and Deduplicate Indicators
# ---------------------------------------------------------------------------


def _normalize_indicators(finding: SpecialistFinding) -> set[str]:
    """Normalize and deduplicate indicators within a single finding.

    Normalization: indicator.strip().lower()
    Deduplication: returns a set (duplicates removed).
    This is a derived computation for scoring purposes only.
    """
    return {ind.strip().lower() for ind in finding.indicators}


# ---------------------------------------------------------------------------
# STEP 2 — Construct Correlated Groups
# ---------------------------------------------------------------------------


def _build_indicator_map(
    active_findings: list[SpecialistFinding],
) -> dict[str, list[tuple[SpecialistType, FindingSeverity]]]:
    """Build a map from normalized indicator to reporting (specialist, severity) tuples.

    Each specialist type contributes at most one entry per indicator:
    - Step 1 deduplicates indicators within each finding (set).
    - Duplicate findings from the same specialist are deduplicated here
      using a seen-set keyed on (indicator, specialist).
    - Normalized indicators are sorted before insertion to ensure
      deterministic dict ordering across Python processes.
    """
    seen: set[tuple[str, SpecialistType]] = set()
    indicator_map: dict[str, list[tuple[SpecialistType, FindingSeverity]]] = {}
    for f in active_findings:
        normalized = sorted(_normalize_indicators(f))
        for ind in normalized:
            key = (ind, f.specialist)
            if key in seen:
                continue
            seen.add(key)
            indicator_map.setdefault(ind, []).append((f.specialist, f.severity))
    return indicator_map


# ---------------------------------------------------------------------------
# STEP 3 — Calculate Per-Finding Contributions
# ---------------------------------------------------------------------------


def _contribution(finding: SpecialistFinding) -> float:
    """contribution(f) = SEVERITY_WEIGHTS[f.severity] × f.confidence"""
    return SEVERITY_WEIGHTS[finding.severity] * finding.confidence


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def correlate_findings(
    findings: list[SpecialistFinding],
) -> CorrelatedEvidence:
    """Correlate specialist findings into a merged evidence set.

    Implements Steps 0–2 and 5 of the scoring pipeline, plus metadata assembly.
    """
    # STEP 0 — Partition
    active, fallback = _partition_findings(findings)

    # STEP 1 + 2 — Normalize, deduplicate, build indicator map
    indicator_map = _build_indicator_map(active)

    # Collect all unique normalized indicators across active findings
    all_unique_indicators: set[str] = set()
    for f in active:
        all_unique_indicators.update(_normalize_indicators(f))

    # Build IndicatorCorrelation objects for groups with N >= 2
    correlations: list[IndicatorCorrelation] = []
    conflicts: list[IndicatorCorrelation] = []

    for indicator in sorted(indicator_map.keys()):
        reports = indicator_map[indicator]
        if len(reports) < 2:
            continue

        specialists = [r[0] for r in reports]
        severities = [r[1] for r in reports]

        # STEP 5 — Detect Severity Conflicts
        ranks = [SEVERITY_RANKS[s] for s in severities]
        is_conflict = (max(ranks) - min(ranks)) >= CONFLICT_RANK_THRESHOLD

        correlation = IndicatorCorrelation(
            indicator=indicator,
            reporting_specialists=specialists,
            severities=severities,
            is_conflict=is_conflict,
            corroboration_count=len(reports),
        )
        correlations.append(correlation)
        if is_conflict:
            conflicts.append(correlation)

    # Compute highest severity among ALL findings (active + fallback)
    highest_severity: FindingSeverity = "info"
    max_rank = 0
    for f in findings:
        rank = SEVERITY_RANKS.get(f.severity, 0)
        if rank > max_rank:
            max_rank = rank
            highest_severity = f.severity

    # Specialist summaries (preserved for audit/UI)
    specialist_summaries: dict[str, str] = {}
    for f in active:
        specialist_summaries[f.specialist] = f.summary

    # Fallback details (metadata only)
    fallback_details: list[dict[str, Any]] = [dict(f.details) for f in fallback]

    return CorrelatedEvidence(
        total_findings=len(findings),
        active_findings=len(active),
        fallback_findings=len(fallback),
        highest_severity=highest_severity,
        unique_indicators=sorted(all_unique_indicators),
        correlations=correlations,
        conflicts=conflicts,
        specialist_summaries=specialist_summaries,
        fallback_details=fallback_details,
    )


def compute_risk_score(
    correlated_evidence: CorrelatedEvidence,
    active_findings: list[SpecialistFinding],
) -> RiskAssessment:
    """Compute deterministic risk score from correlated evidence.

    Implements Steps 3–4, 6–10 of the scoring pipeline.

    Args:
        correlated_evidence: Output from correlate_findings().
        active_findings: The active (non-fallback) findings list.
            Passed separately to avoid re-partitioning.
    """
    contributing_factors: list[str] = []

    # STEP 3 — Calculate Per-Finding Contributions
    contributions: list[tuple[str, float]] = []
    for f in active_findings:
        contrib = _contribution(f)
        contributions.append((f.specialist, contrib))

    # STEP 6 — Compute Base Score
    if contributions:
        base_score = max(c for _, c in contributions)
        # Record the contributing finding(s)
        for specialist, contrib in contributions:
            contributing_factors.append(
                f"specialist={specialist}: "
                f"severity_weight={SEVERITY_WEIGHTS[next(f.severity for f in active_findings if f.specialist == specialist)]:.1f} "
                f"× confidence={next(f.confidence for f in active_findings if f.specialist == specialist):.2f} "
                f"= {contrib:.1f}"
            )
    else:
        base_score = 0.0
        if correlated_evidence.fallback_findings > 0:
            contributing_factors.append(
                "All specialists produced fallback findings; risk cannot be assessed"
            )
        else:
            contributing_factors.append("No findings to score")

    # STEP 4 + 7 — Calculate Entity-Presence Corroboration
    total_corroboration = 0.0
    for corr in correlated_evidence.correlations:
        boost = CORROBORATION_POINTS_PER_EXTRA_SPECIALIST * (corr.corroboration_count - 1)
        total_corroboration += boost
        contributing_factors.append(
            f"indicator='{corr.indicator}': corroborated by {corr.corroboration_count} specialists, "
            f"boost=+{boost:.1f}"
            + (f" [CONFLICT]" if corr.is_conflict else "")
        )

    total_corroboration = min(total_corroboration, CORROBORATION_CAP)

    # STEP 8 — Compute Risk Score
    raw_score = base_score + total_corroboration
    risk_score = max(0.0, min(100.0, raw_score))  # clamp

    # STEP 9 — Map to Risk Level
    risk_level = _classify_risk_level(risk_score)

    # STEP 10 — Set Metadata
    conflict_flag = any(c.is_conflict for c in correlated_evidence.correlations)
    degraded = correlated_evidence.fallback_findings > 0

    return RiskAssessment(
        risk_score=risk_score,
        risk_level=risk_level,
        base_score=base_score,
        corroboration_boost=total_corroboration,
        contributing_factors=contributing_factors,
        conflict_flag=conflict_flag,
        degraded=degraded,
        scoring_version="1.0",
    )
