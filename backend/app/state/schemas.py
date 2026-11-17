"""
Strongly-typed schemas and state definitions for SentinelAI SecOps investigation graph.

Phase 2 Contract:
- Structured Pydantic models for findings, triage decisions, and reports.
- Reducer-based TypedDict state for LangGraph concurrent fan-out / fan-in.
"""
from __future__ import annotations

import operator
from typing import Annotated, Any, Literal
from typing_extensions import TypedDict
from pydantic import BaseModel, ConfigDict, Field

FindingSeverity = Literal["info", "low", "medium", "high", "critical"]
SpecialistType = Literal["phishing_analyst", "threat_intel", "attack_surface"]
InvestigationStatus = Literal[
    "received",
    "triaged",
    "investigating",
    "synthesized",
    "completed",
    "failed",
    "inconclusive",
]


class SpecialistFinding(BaseModel):
    """Structured finding emitted by an individual specialist agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    specialist: SpecialistType
    finding_id: str = Field(description="Unique identifier for the finding")
    severity: FindingSeverity = Field(default="info", description="Assessed severity level")
    summary: str = Field(description="Human-readable finding summary")
    indicators: list[str] = Field(default_factory=list, description="Extracted observables/IoCs")
    details: dict[str, Any] = Field(default_factory=dict, description="Specialist-specific structured evidence")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Confidence score between 0.0 and 1.0")


class TriageDecision(BaseModel):
    """Decision produced by the supervisor node determining specialist routing."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_type: str = Field(description="Normalized event classification")
    selected_specialists: list[SpecialistType] = Field(
        default_factory=list,
        description="Specialists selected to investigate the event",
    )
    rationale: str = Field(description="Reasoning behind the specialist selection")
    priority: str = Field(default="normal", description="Investigation priority level")


class SynthesisReport(BaseModel):
    """Consolidated summary produced by the synthesis node from all specialist findings."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    summary: str = Field(description="Consolidated investigation summary")
    overall_status: str = Field(description="Status of the synthesis")
    findings_count: int = Field(ge=0, description="Total number of collected specialist findings")
    highest_severity: FindingSeverity = Field(default="info", description="Highest severity among all findings")
    # Phase 6 additions — all have defaults for backward compatibility
    risk_score: float = Field(default=0.0, ge=0.0, le=100.0, description="Deterministic composite risk score")
    risk_level: Literal["low", "medium", "high", "critical", "unassessed"] = Field(
        default="low", description="Categorical risk level from deterministic scoring"
    )
    conflict_detected: bool = Field(default=False, description="True if cross-specialist severity conflict found")
    degraded: bool = Field(default=False, description="True if any specialist produced a fallback finding")
    details: dict[str, Any] = Field(default_factory=dict, description="Aggregated evidence payload")


class SecOpsInvestigationState(TypedDict, total=False):
    """
    Typed graph state for SecOps investigations.

    Uses Annotated[list[SpecialistFinding], operator.add] reducer pattern
    to support concurrent specialist node writes without data loss or race conditions.
    """

    investigation_id: str
    event_type: str
    raw_payload: dict[str, Any]
    triage: TriageDecision | None
    findings: Annotated[list[SpecialistFinding], operator.add]
    synthesis: SynthesisReport | None
    # Phase 6 additions — typed as Any to avoid circular import with risk.schemas;
    # runtime type safety enforced by RiskAssessment / CorrelatedEvidence Pydantic models.
    risk_assessment: Any
    correlated_evidence: Any
    # Phase 7 additions — typed as Any to avoid circular import with response.schemas;
    # runtime type safety enforced by ResponsePlan / ValidationResult Pydantic models.
    response_plan: Any
    validation_result: Any
    # Phase 8 additions — typed as Any to avoid circular import with approval.schemas;
    # runtime type safety enforced by ApprovalDecision Pydantic model.
    approval_decision: Any
    # Phase 9 additions — typed as Any to avoid circular import with execution.schemas;
    # runtime type safety enforced by ExecutionResult Pydantic model.
    execution_result: Any
    # Phase 14.3.3 additions — investigation-wide deadline and retry accounting
    investigation_start_utc: str | None
    investigation_deadline_utc: str | None
    transport_retries: Annotated[list[dict[str, Any]], operator.add]
    status: InvestigationStatus
    error: str | None

