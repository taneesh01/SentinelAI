"""
Pydantic schemas for Phase 6 correlation and risk assessment.

All schemas are frozen and forbid extra fields.
Zero LLM involvement. Zero network access.
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from backend.app.state.schemas import FindingSeverity, SpecialistType

RiskLevel = Literal["low", "medium", "high", "critical", "unassessed"]


class IndicatorCorrelation(BaseModel):
    """Records cross-specialist agreement or conflict on a shared indicator.

    Corroboration is entity/indicator-presence corroboration: it rewards
    the fact that multiple independent specialists identified the same
    normalized observable entity. It does NOT represent agreement on
    severity, confidence, risk, or any analytical conclusion.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    indicator: str = Field(description="The shared normalized observable")
    reporting_specialists: list[SpecialistType] = Field(
        description="Which specialists reported this indicator"
    )
    severities: list[FindingSeverity] = Field(
        description="The severity each reporting specialist assigned to their finding"
    )
    is_conflict: bool = Field(
        description="True if reporting specialists disagree on severity by >= 2 ranks"
    )
    corroboration_count: int = Field(
        ge=1,
        description="Number of distinct specialist types that independently reported this indicator",
    )
    correlation_type: Literal["agreement", "independent_corroboration"] = Field(
        default="independent_corroboration",
        description="Whether this correlation reflects agent agreement on a shared input observable or independent corroboration",
    )


class CorrelatedEvidence(BaseModel):
    """Merged evidence set from all specialist findings with conflict detection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    total_findings: int = Field(ge=0)
    active_findings: int = Field(
        ge=0,
        description="Findings from specialists that completed successfully (not fallbacks)",
    )
    fallback_findings: int = Field(
        ge=0,
        description="Findings from specialists that failed (timeout, schema error, etc.)",
    )
    highest_severity: FindingSeverity
    unique_indicators: list[str] = Field(
        description="Deduplicated list of all normalized indicators across active findings"
    )
    correlations: list[IndicatorCorrelation] = Field(
        default_factory=list,
        description="Cross-specialist indicator overlaps",
    )
    conflicts: list[IndicatorCorrelation] = Field(
        default_factory=list,
        description="Subset of correlations where specialists disagree on severity",
    )
    specialist_summaries: dict[str, str] = Field(
        default_factory=dict,
        description="Per-specialist summary string (preserved for audit/UI)",
    )
    fallback_details: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Structured details from any fallback findings",
    )
    distinct_indicator_corroboration: bool = Field(
        default=False,
        description="True if multiple active specialists independently established distinct supporting threat indicators",
    )
    distinct_indicators_by_specialist: dict[str, list[str]] = Field(
        default_factory=dict,
        description="Mapping of specialist to distinct supporting threat indicators established",
    )


class RiskAssessment(BaseModel):
    """Deterministic risk score and classification. Python-computed, never LLM-assigned.

    Scoring contract versions:
    - Version 1.0 (Phase 6 legacy):
        * base_score = max(severity_weight × confidence) across active findings
        * corroboration_boost = min(sum of per-indicator boosts, 15.0)
        * risk_score = clamp(base_score + corroboration_boost, 0.0, 100.0)
    - Version 1.1 (Phase 13.4):
        * Distinguishes Agent Agreement (shared input URLs) from Independent Corroboration.
        * Agent agreement on same input observable awards +0.0 corroboration bonus.
        * Genuinely distinct supporting indicators across specialists award +5.0 corroboration.
        * Unavailable/missing evidence awards +0.0 corroboration.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    risk_score: float = Field(ge=0.0, le=100.0)
    risk_level: RiskLevel
    base_score: float = Field(ge=0.0)
    corroboration_boost: float = Field(ge=0.0)
    contributing_factors: list[str]
    conflict_flag: bool
    degraded: bool
    scoring_version: str = Field(default="1.1")
