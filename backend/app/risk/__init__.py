"""
Risk assessment package for SentinelAI Phase 6.

Provides deterministic correlation and risk-scoring functions.
Zero LLM involvement. Zero network access.
"""
from backend.app.risk.schemas import (
    CorrelatedEvidence,
    IndicatorCorrelation,
    RiskAssessment,
    RiskLevel,
)
from backend.app.risk.engine import correlate_findings, compute_risk_score

__all__ = [
    "CorrelatedEvidence",
    "IndicatorCorrelation",
    "RiskAssessment",
    "RiskLevel",
    "correlate_findings",
    "compute_risk_score",
]
