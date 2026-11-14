"""
Phase 9 execution engine schemas.

Contract v3.0 §4: ExecutionAuthorization, ActionExecutionResult,
ExecutionResult.

No LLM, no network, no subprocess, no side effects.
"""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


# ── §4.1 ExecutionAuthorization — internal capability boundary ───────


class ExecutionAuthorization(BaseModel):
    """Single-use execution capability token issued upon atomic consumption.

    Created exclusively by the atomic consumption gate (Gate E7) after
    successful SQLite INSERT.  Passed in-memory to the execution worker.

    This is an internal architectural capability boundary (F6, F10):
    - Issuance guaranteed at-most-once per approval_id by SQLite PRIMARY KEY.
    - Not an external API bearer token.
    - Does NOT assert human identity, credentials, or RBAC (Phase 11).
    - Python object identity does not cryptographically enforce single-use;
      single-use is guaranteed by SQLite transaction atomicity and graph flow.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    authorization_id: str  # UUID4
    approval_id: str  # Bound to consumed approval
    plan_id: str  # Bound to target plan
    content_hash: str  # Bound to plan content
    investigation_id: str
    consumed_at: str  # ISO 8601 UTC
    authorized_actions_count: int
    schema_version: str = "9.0"


# ── §4.2 ActionExecutionResult — per-action outcome ─────────────────


class ActionExecutionResult(BaseModel):
    """Per-action execution and verification outcome.

    Status semantics (F1):
    - EXECUTED_VERIFIED: Executor success AND independent observation confirmed.
    - FAILED: Executor failure or exception.
    - VERIFICATION_MISMATCH: Executor success, observation shows no change.
    - VERIFICATION_UNAVAILABLE: Observation API unreachable (treated as failure).
    - NOT_ATTEMPTED: Halted due to prior action failure.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    action_index: int
    action_type: str
    status: Literal[
        "EXECUTED_VERIFIED",
        "FAILED",
        "VERIFICATION_MISMATCH",
        "VERIFICATION_UNAVAILABLE",
        "NOT_ATTEMPTED",
        "INDETERMINATE",
    ]
    executor_result: dict[str, Any] | None = None
    verification_result: dict[str, Any] | None = None
    error: str | None = None
    audit_persisted: bool = True


# ── §4.3 ExecutionResult — final immutable state record ──────────────


class ExecutionResult(BaseModel):
    """Final execution record written to investigation state.

    Frozen and extra='forbid'.  execution_hash covers all fields
    except itself (circular dependency exclusion).

    Decision semantics (F12):
    1. EXECUTION_SKIPPED: 0 dispatched, 0 consumed.
    2. EXECUTION_DENIED: 0 dispatched, pre-execution check failed.
    3. EXECUTION_FAILED: Auth issued, 0 actions EXECUTED_VERIFIED.
    4. PARTIALLY_EXECUTED: >=1 EXECUTED_VERIFIED, then halt.
    5. EXECUTED: ALL actions EXECUTED_VERIFIED.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    execution_id: str  # UUID4
    authorization_id: str  # Bound to ExecutionAuthorization
    approval_id: str  # Bound to consumed ApprovalDecision
    plan_id: str
    content_hash: str
    investigation_id: str
    decision: Literal[
        "EXECUTED",
        "PARTIALLY_EXECUTED",
        "EXECUTION_FAILED",
        "EXECUTION_DENIED",
        "EXECUTION_SKIPPED",
    ]
    denial_reason: str = ""
    action_results: list[ActionExecutionResult] = Field(default_factory=list)
    executed_at: str
    completed_at: str
    execution_hash: str  # canonical_hash of record excluding execution_hash
    schema_version: str = "9.0"
