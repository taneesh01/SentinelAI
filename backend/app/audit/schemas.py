"""
Phase 10 Audit Event and Payload Schemas.

Locked Contract v1.6 §3:
- Strongly-typed, frozen Pydantic schemas.
- 21 dedicated payload models with 'event_type' discriminator and per-element bounds.
- Genuine Pydantic V2 discriminated union 'AuditEventPayload'.
- Bounded error metadata 'SafeErrorMetadata' with regex credential stripping.
"""
from __future__ import annotations

import re
from enum import Enum
from typing import Annotated, Literal, Self, Union

from pydantic import BaseModel, ConfigDict, Field, model_validator


# ── Closed Event Taxonomy (§3.1) ─────────────────────────────────────


class AuditEventType(str, Enum):
    # Investigation lifecycle (1)
    INVESTIGATION_STARTED = "INVESTIGATION_STARTED"

    # Risk assessment (1)
    RISK_ASSESSED = "RISK_ASSESSED"

    # Response planning (2)
    PLAN_VALIDATED = "PLAN_VALIDATED"
    PLAN_BLOCKED = "PLAN_BLOCKED"

    # Human-in-the-loop approval (5)
    APPROVAL_REQUESTED = "APPROVAL_REQUESTED"
    APPROVAL_GRANTED = "APPROVAL_GRANTED"
    APPROVAL_REJECTED = "APPROVAL_REJECTED"
    APPROVAL_DENIED = "APPROVAL_DENIED"
    APPROVAL_SKIPPED = "APPROVAL_SKIPPED"

    # Execution authorization & lifecycle (4)
    EXECUTION_AUTHORIZED = "EXECUTION_AUTHORIZED"
    EXECUTION_DENIED = "EXECUTION_DENIED"
    EXECUTION_SKIPPED = "EXECUTION_SKIPPED"
    EXECUTION_STARTED = "EXECUTION_STARTED"

    # Three-stage per-action execution accounting (6)
    ACTION_DISPATCH_STARTED = "ACTION_DISPATCH_STARTED"
    ACTION_EXECUTED = "ACTION_EXECUTED"
    ACTION_FAILED = "ACTION_FAILED"
    ACTION_VERIFIED = "ACTION_VERIFIED"
    ACTION_VERIFICATION_MISMATCH = "ACTION_VERIFICATION_MISMATCH"
    ACTION_VERIFICATION_UNAVAILABLE = "ACTION_VERIFICATION_UNAVAILABLE"

    # Execution finalization (1)
    EXECUTION_COMPLETED = "EXECUTION_COMPLETED"

    # System security boundary error (1)
    SECURITY_BOUNDARY_ERROR = "SECURITY_BOUNDARY_ERROR"


# ── Safe Bounded Error Metadata (§3.3) ───────────────────────────────


class SafeErrorMetadata(BaseModel):
    """Sanitized, length-bounded error descriptor for audit records."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    error_type: str = Field(max_length=64, description="Standard exception class name")
    error_code: str = Field(max_length=64, description="Standard machine-readable error identifier")
    sanitized_message: str = Field(max_length=256, description="Sanitized, truncated message without secrets or paths")

    @classmethod
    def sanitize(
        cls,
        error_type: str,
        error_code: str,
        message: str,
    ) -> SafeErrorMetadata:
        """Construct SafeErrorMetadata with automated regex sanitization and bounds enforcement."""
        clean_msg = message

        # 1. Strip tracebacks
        if "Traceback (most recent call last)" in clean_msg:
            clean_msg = clean_msg.split("Traceback (most recent call last)")[0]

        # 2. Strip Bearer tokens
        clean_msg = re.sub(r"Bearer\s+[A-Za-z0-9_\-\.]+", "[REDACTED_BEARER]", clean_msg)

        # 3. Strip key/token/secret patterns
        clean_msg = re.sub(
            r"(?i)(?:api[_-]?key|token|secret|password|credential)\s*[:=]\s*\S+",
            "[REDACTED_SECRET]",
            clean_msg,
        )

        # 4. Strip filesystem paths
        clean_msg = re.sub(r"/(?:Users|home|var|tmp|etc)/[^\s:]+", "[REDACTED_PATH]", clean_msg)
        clean_msg = re.sub(r"[A-Za-z]:\\[^\s:]+", "[REDACTED_PATH]", clean_msg)

        # 5. Strip control chars and replace newlines with spaces
        clean_msg = re.sub(r"[\r\n\t]+", " ", clean_msg)
        clean_msg = "".join(c for c in clean_msg if c.isprintable())
        clean_msg = clean_msg.strip()

        # 6. Truncate fields to schema maximums
        return cls(
            error_type=error_type[:64],
            error_code=error_code[:64],
            sanitized_message=clean_msg[:256],
        )

    @classmethod
    def from_exception(
        cls,
        exc: Exception,
        error_code: str = "SYSTEM_ERROR",
    ) -> SafeErrorMetadata:
        """Create a SafeErrorMetadata instance from an exception."""
        return cls.sanitize(
            error_type=type(exc).__name__,
            error_code=error_code,
            message=str(exc),
        )


# ── Dedicated Event Payload Schemas (§3.4) — Exactly 21 Models ───────


class InvestigationStartedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.INVESTIGATION_STARTED] = AuditEventType.INVESTIGATION_STARTED
    trigger_type: str = Field(max_length=64)
    selected_specialists: list[Annotated[str, Field(max_length=32)]] = Field(max_length=10)
    priority: str = Field(max_length=32)


class RiskAssessedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.RISK_ASSESSED] = AuditEventType.RISK_ASSESSED
    scoring_version: str = Field(max_length=32, default="v1.0")
    risk_score: float = Field(ge=0.0, le=100.0)
    risk_level: str = Field(max_length=16)
    base_score: float = Field(ge=0.0, le=100.0)
    corroboration_boost: float = Field(ge=0.0, le=100.0)
    degraded: bool
    conflict_flag: bool
    findings_count: int = Field(ge=0)


class PlanValidatedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.PLAN_VALIDATED] = AuditEventType.PLAN_VALIDATED
    plan_id: str = Field(max_length=64)
    content_hash: str = Field(max_length=128)
    action_count: int = Field(ge=0)
    validation_status: str = Field(max_length=32)
    policy_config_hash: str = Field(max_length=128)


class PlanBlockedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.PLAN_BLOCKED] = AuditEventType.PLAN_BLOCKED
    plan_id: str = Field(max_length=64)
    blocking_rules: list[Annotated[str, Field(max_length=64)]] = Field(max_length=20)
    action_count: int = Field(ge=0)


class ApprovalRequestedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.APPROVAL_REQUESTED] = AuditEventType.APPROVAL_REQUESTED
    plan_id: str = Field(max_length=64)
    content_hash: str = Field(max_length=128)
    risk_level: str = Field(max_length=16)
    risk_score: float = Field(ge=0.0, le=100.0)
    valid_until: str = Field(max_length=64)


class ApprovalGrantedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.APPROVAL_GRANTED] = AuditEventType.APPROVAL_GRANTED
    plan_id: str = Field(max_length=64)
    content_hash: str = Field(max_length=128)
    approval_id: str = Field(max_length=64)
    reviewer_id_claim: str = Field(max_length=64)
    reviewer_comment: str = Field(max_length=256, default="")


class ApprovalRejectedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.APPROVAL_REJECTED] = AuditEventType.APPROVAL_REJECTED
    plan_id: str = Field(max_length=64)
    content_hash: str = Field(max_length=128)
    approval_id: str = Field(max_length=64)
    reviewer_id_claim: str = Field(max_length=64)
    reason: str = Field(max_length=256, default="")


class ApprovalDeniedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.APPROVAL_DENIED] = AuditEventType.APPROVAL_DENIED
    plan_id: str = Field(max_length=64)
    content_hash: str = Field(max_length=128)
    denial_reasons: list[Annotated[str, Field(max_length=128)]] = Field(max_length=20)


class ApprovalSkippedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.APPROVAL_SKIPPED] = AuditEventType.APPROVAL_SKIPPED
    plan_id: str = Field(max_length=64)
    skip_reason: str = Field(max_length=64)


class ExecutionAuthorizedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.EXECUTION_AUTHORIZED] = AuditEventType.EXECUTION_AUTHORIZED
    authorization_id: str = Field(max_length=64)
    approval_id: str = Field(max_length=64)
    plan_id: str = Field(max_length=64)
    content_hash: str = Field(max_length=128)
    authorized_actions_count: int = Field(ge=0)


class ExecutionDeniedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.EXECUTION_DENIED] = AuditEventType.EXECUTION_DENIED
    plan_id: str = Field(max_length=64)
    denial_reason: str = Field(max_length=64)


class ExecutionSkippedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.EXECUTION_SKIPPED] = AuditEventType.EXECUTION_SKIPPED
    plan_id: str = Field(max_length=64)
    skip_reason: str = Field(max_length=64)


class ExecutionStartedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.EXECUTION_STARTED] = AuditEventType.EXECUTION_STARTED
    execution_id: str = Field(max_length=64)
    authorization_id: str = Field(max_length=64)
    plan_id: str = Field(max_length=64)
    total_actions: int = Field(ge=0)


class ActionDispatchStartedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.ACTION_DISPATCH_STARTED] = AuditEventType.ACTION_DISPATCH_STARTED
    action_index: int = Field(ge=0)
    attempt_index: int = Field(ge=0, default=0)
    action_type: str = Field(max_length=64)
    target_namespace: str = Field(max_length=64)
    targets: list[Annotated[str, Field(max_length=256)]] = Field(max_length=25)


class ActionExecutedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.ACTION_EXECUTED] = AuditEventType.ACTION_EXECUTED
    action_index: int = Field(ge=0)
    attempt_index: int = Field(ge=0, default=0)
    action_type: str = Field(max_length=64)
    executor_success: bool
    target_system: str = Field(max_length=64)
    target_resource: str = Field(max_length=128)
    execution_status_code: str = Field(max_length=32, default="SUCCESS")
    details_summary: str = Field(max_length=256, default="")


class ActionFailedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.ACTION_FAILED] = AuditEventType.ACTION_FAILED
    action_index: int = Field(ge=0)
    attempt_index: int = Field(ge=0, default=0)
    action_type: str = Field(max_length=64)
    error: SafeErrorMetadata


class ActionVerifiedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.ACTION_VERIFIED] = AuditEventType.ACTION_VERIFIED
    action_index: int = Field(ge=0)
    attempt_index: int = Field(ge=0, default=0)
    action_type: str = Field(max_length=64)
    verified: bool
    observer_system: str = Field(max_length=64)
    observed_resource: str = Field(max_length=128)
    observation_method: str = Field(max_length=64)
    details_summary: str = Field(max_length=256, default="")


class ActionVerificationMismatchPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.ACTION_VERIFICATION_MISMATCH] = AuditEventType.ACTION_VERIFICATION_MISMATCH
    action_index: int = Field(ge=0)
    attempt_index: int = Field(ge=0, default=0)
    action_type: str = Field(max_length=64)
    executor_claimed: bool
    observer_found: bool
    target_identifier: str = Field(max_length=128)
    details_summary: str = Field(max_length=256, default="")


class ActionVerificationUnavailablePayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.ACTION_VERIFICATION_UNAVAILABLE] = AuditEventType.ACTION_VERIFICATION_UNAVAILABLE
    action_index: int = Field(ge=0)
    attempt_index: int = Field(ge=0, default=0)
    action_type: str = Field(max_length=64)
    error: SafeErrorMetadata


class ExecutionCompletedPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.EXECUTION_COMPLETED] = AuditEventType.EXECUTION_COMPLETED
    execution_id: str = Field(max_length=64)
    authorization_id: str = Field(max_length=64)
    decision: str = Field(max_length=32)
    verified_count: int = Field(ge=0)
    total_actions: int = Field(ge=0)
    execution_hash: str = Field(max_length=128)


class SecurityBoundaryErrorPayload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    event_type: Literal[AuditEventType.SECURITY_BOUNDARY_ERROR] = AuditEventType.SECURITY_BOUNDARY_ERROR
    component: str = Field(max_length=64)
    boundary_name: str = Field(max_length=64)
    attempt_index: int = Field(ge=0, default=0)
    error: SafeErrorMetadata


# ── Genuine Discriminated Union (§3.5) ───────────────────────────────

AuditEventPayload = Annotated[
    Union[
        InvestigationStartedPayload,
        RiskAssessedPayload,
        PlanValidatedPayload,
        PlanBlockedPayload,
        ApprovalRequestedPayload,
        ApprovalGrantedPayload,
        ApprovalRejectedPayload,
        ApprovalDeniedPayload,
        ApprovalSkippedPayload,
        ExecutionAuthorizedPayload,
        ExecutionDeniedPayload,
        ExecutionSkippedPayload,
        ExecutionStartedPayload,
        ActionDispatchStartedPayload,
        ActionExecutedPayload,
        ActionFailedPayload,
        ActionVerifiedPayload,
        ActionVerificationMismatchPayload,
        ActionVerificationUnavailablePayload,
        ExecutionCompletedPayload,
        SecurityBoundaryErrorPayload,
    ],
    Field(discriminator="event_type"),
]


# ── Top-Level AuditEvent Schema (§3.5) ───────────────────────────────


class AuditEvent(BaseModel):
    """Immutable, hash-chained security audit event with discriminated payload union."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(description="UUID4 unique identifier")
    sequence_number: int = Field(ge=0, description="Contiguous global sequence number")
    idempotency_key: str = Field(max_length=128, description="Deterministic deduplication key")
    event_type: AuditEventType
    timestamp: str = Field(description="ISO 8601 UTC timestamp")

    investigation_id: str = Field(max_length=64)
    component: str = Field(max_length=64)

    plan_id: str | None = Field(default=None, max_length=64)
    approval_id: str | None = Field(default=None, max_length=64)
    authorization_id: str | None = Field(default=None, max_length=64)
    execution_id: str | None = Field(default=None, max_length=64)

    actor: str = Field(max_length=64, description="Identity claim of actor or component")
    actor_type: Literal["system_component", "human_claim"]

    outcome: Literal["SUCCESS", "FAILURE", "DENIED", "SKIPPED", "MISMATCH", "ERROR"]
    outcome_detail: str = Field(default="", max_length=256)

    payload: AuditEventPayload = Field(description="Strictly discriminated payload model")

    event_hash: str = Field(description="Canonical SHA-256 hash covering all fields except event_hash")
    previous_event_hash: str = Field(description="event_hash of preceding event or 'sha256:genesis'")
    schema_version: str = Field(default="10.0")

    @model_validator(mode="after")
    def validate_payload_matches_event_type(self) -> Self:
        if self.payload.event_type != self.event_type:
            raise ValueError(
                f"Payload event_type '{self.payload.event_type}' does not match "
                f"AuditEvent.event_type '{self.event_type}'."
            )
        return self
