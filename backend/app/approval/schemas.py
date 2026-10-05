"""
Phase 8 approval schemas.

Contract v3.0 §4: ActionSummary, ApprovalRequest, ApprovalInput,
ApprovalVerdict, ApprovalDecision.

No LLM, no network, no subprocess, no side effects.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


# ── §4.1 ActionSummary — informational projection ───────────────────


class ActionSummary(BaseModel):
    """Read-only projection of a ValidatedAction for the approval request.

    Informational only — never independently hashed, never stored in state.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    action_index: int
    action_type: str
    action_class: str
    target_namespace: str
    targets: list[str]
    rationale: str
    priority: str
    validation_decision: Literal["VALIDATED", "BLOCKED"]


# ── §4.2 ApprovalRequest — interrupt value sent to client ────────────


class ApprovalRequest(BaseModel):
    """Value surfaced to the client via interrupt().

    Read-only. Not stored in state. Not hashed.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    plan_id: str
    investigation_id: str
    content_hash: str
    risk_score: float
    risk_level: str
    degraded: bool
    conflict_detected: bool
    actions_summary: list[ActionSummary]
    valid_until: str
    schema_version: str = "8.0"


# ── §4.3 ApprovalInput — UNTRUSTED human input ──────────────────────


class ApprovalInput(BaseModel):
    """Parsed from Command(resume=...) — ALL fields UNTRUSTED until validated.

    NOT frozen (mutable parse target).
    extra="forbid" rejects unknown fields (P8-I9).
    "SKIPPED" and "DENIED" are NOT valid human decisions — system-assigned only.
    """

    model_config = ConfigDict(extra="forbid")

    decision: Literal["APPROVED", "REJECTED"]
    plan_id: str
    content_hash: str
    reviewer_id: str
    reviewer_comment: str = ""


# ── §4.4 ApprovalVerdict — pure deterministic intermediate ──────────


class ApprovalVerdict(BaseModel):
    """Output of validate_approval() — the pure deterministic stage.

    Intermediate value feeding stamp_approval(). Not stored independently.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    plan_id: str
    content_hash: str
    investigation_id: str
    decision: Literal["APPROVED", "REJECTED", "DENIED"]
    denial_reasons: list[str] = Field(default_factory=list)
    reviewer_id: str
    reviewer_comment: str
    risk_level: str
    risk_score: float
    plan_valid_until: str


# ── §4.5 ApprovalDecision — final immutable record ──────────────────


class ApprovalDecision(BaseModel):
    """Final approval record written to investigation state.

    Frozen and extra='forbid'. approval_hash covers all fields
    except itself (circular dependency exclusion).

    approval_hash provides INTEGRITY, not signer authenticity.
    Signer authenticity is Phase 11's responsibility.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: str
    plan_id: str
    content_hash: str
    investigation_id: str
    decision: Literal["APPROVED", "REJECTED", "SKIPPED", "DENIED"]
    denial_reasons: list[str] = Field(default_factory=list)
    reviewer_id: str
    reviewer_comment: str
    decided_at: str
    plan_valid_until: str
    risk_level: str
    risk_score: float
    approval_hash: str
    schema_version: str = "8.0"
