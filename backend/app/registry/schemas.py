"""
Phase 12 Investigation Registry & Read API Schemas.

Locked Contract:
- Structured Pydantic V2 schemas for investigation listing, pending approvals, and summary statistics.
- Strict validation, forbidden extra fields, and bounded pagination limits.
- Zero private credentials, zero internal LLM reasoning, zero prompt exposure.
"""
from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field

InvestigationStatus = Literal[
    "pending_approval",
    "completed",
    "rejected",
    "failed",
    "indeterminate",
    "inconclusive",
]

InvestigationRiskLevel = Literal[
    "low",
    "medium",
    "high",
    "critical",
    "unassessed",
]


class InvestigationSummary(BaseModel):
    """Authoritative projection summary of an investigation."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: str = Field(description="Unique investigation identifier")
    event_type: str = Field(description="Trigger event type (e.g. phishing, brute_force)")
    status: InvestigationStatus = Field(description="Current investigation lifecycle status")
    risk_level: InvestigationRiskLevel | None = Field(
        default=None, description="Deterministic risk classification"
    )
    risk_score: float | None = Field(
        default=None, ge=0.0, le=100.0, description="Composite risk score (0.0 to 100.0)"
    )
    plan_id: str | None = Field(default=None, description="Response plan identifier if formulated")
    content_hash: str | None = Field(
        default=None, description="Canonical SHA-256 hash of response plan"
    )
    has_pending_approval: bool = Field(
        default=False, description="True if investigation is currently waiting for human approval"
    )
    created_at: str = Field(description="ISO 8601 UTC creation timestamp")
    updated_at: str = Field(description="ISO 8601 UTC last update timestamp")
    completed_at: str | None = Field(
        default=None, description="ISO 8601 UTC completion/termination timestamp"
    )
    outcome_summary: str | None = Field(
        default=None, description="Summary of execution outcome or termination cause"
    )
    is_test: bool = Field(
        default=False, description="True if investigation is a test or demonstration fixture"
    )


class PaginatedInvestigationsResponse(BaseModel):
    """Paginated collection of investigation summaries."""

    model_config = ConfigDict(extra="forbid")

    total: int = Field(ge=0, description="Total matching investigations across all pages")
    limit: int = Field(ge=1, le=100, description="Applied page size limit")
    offset: int = Field(ge=0, description="Applied page offset")
    items: list[InvestigationSummary] = Field(description="Page items")


class PendingApprovalItem(BaseModel):
    """Review packet for an investigation awaiting human approval decision."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: str = Field(description="Associated investigation identifier")
    plan_id: str = Field(description="Response plan identifier requiring decision")
    content_hash: str = Field(description="Canonical plan content hash for verification")
    risk_score: float = Field(ge=0.0, le=100.0, description="Assessed risk score")
    risk_level: str = Field(description="Assessed risk level")
    actions_summary: list[dict[str, Any]] = Field(
        default_factory=list, description="Projected summaries of actions requiring approval"
    )
    valid_until: str = Field(description="ISO 8601 expiration timestamp for plan approval")
    created_at: str = Field(description="ISO 8601 creation timestamp of investigation")


class PaginatedPendingApprovalsResponse(BaseModel):
    """Paginated collection of pending approvals awaiting decision."""

    model_config = ConfigDict(extra="forbid")

    total: int = Field(ge=0, description="Total pending approvals count")
    limit: int = Field(ge=1, le=100, description="Applied page size limit")
    offset: int = Field(ge=0, description="Applied page offset")
    items: list[PendingApprovalItem] = Field(description="Pending approval review items")


class SummaryStatsResponse(BaseModel):
    """Operational summary statistics for the SecOps investigation registry."""

    model_config = ConfigDict(extra="forbid")

    total_investigations: int = Field(ge=0, description="Total recorded valid investigations")
    pending_approvals: int = Field(ge=0, description="Current count of pending approvals")
    by_status: dict[str, int] = Field(
        description="Counts grouped by lifecycle status (pending_approval, completed, rejected, failed, indeterminate)"
    )
    by_risk_level: dict[str, int] = Field(
        description="Counts grouped by risk level (critical, high, medium, low, unassigned)"
    )
    total_test_investigations: int = Field(
        default=0, ge=0, description="Total count of test/demo investigations"
    )
