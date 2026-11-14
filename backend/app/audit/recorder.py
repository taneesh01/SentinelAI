"""
Phase 10 Synchronous Audit Recorder.

Locked Contract v1.6 §2.3, §3.2, §11 (Slice 2):
- Synchronous audit event emission.
- Deterministic complete-component hashed idempotency key computation (length <= 77 chars).
- Mandatory co-transactional recording API for approval consumption (record_authorization_in_tx).
- Participates in caller's active SQLite transaction without opening secondary connections.
"""
from __future__ import annotations

import sqlite3
from typing import TYPE_CHECKING, Any

from backend.app.audit.schemas import (
    AuditEvent,
    AuditEventPayload,
    AuditEventType,
    ExecutionAuthorizedPayload,
)
from backend.app.audit.store import AuditStore, DEFAULT_AUDIT_DB_PATH
from backend.app.policy.canonicalize import canonical_hash

if TYPE_CHECKING:
    from backend.app.approval.schemas import ApprovalDecision
    from backend.app.execution.schemas import ExecutionAuthorization
    from backend.app.response.schemas import ResponsePlan


class AuditRecorder:
    """Synchronous recorder for security audit events with deterministic idempotency keys."""

    def __init__(self, store: AuditStore | None = None):
        self.store = store or AuditStore(DEFAULT_AUDIT_DB_PATH)

    @staticmethod
    def compute_idempotency_key(event_type: AuditEventType, **kwargs: Any) -> str:
        """Compute bounded, collision-resistant idempotency key via complete-component hashing.

        Locked Contract v1.6 §3.2:
        Format: f"{prefix}:{canonical_hash(logical_components)}"
        Total key length is strictly <= 77 characters (well under 128-char schema limit).
        Zero string truncation.
        """
        if event_type == AuditEventType.INVESTIGATION_STARTED:
            return f"inv-start:{canonical_hash([kwargs['investigation_id']])}"

        elif event_type == AuditEventType.RISK_ASSESSED:
            return f"risk-assess:{canonical_hash([kwargs['investigation_id'], kwargs.get('scoring_version', 'v1.0'), kwargs['payload']])}"

        elif event_type == AuditEventType.PLAN_VALIDATED:
            return f"plan-val:{canonical_hash([kwargs['plan_id'], kwargs['content_hash']])}"

        elif event_type == AuditEventType.PLAN_BLOCKED:
            return f"plan-blk:{canonical_hash([kwargs['investigation_id'], kwargs['plan_id'], sorted(kwargs['blocking_rules'])])}"

        elif event_type == AuditEventType.APPROVAL_REQUESTED:
            return f"appr-req:{canonical_hash([kwargs['plan_id'], kwargs['content_hash']])}"

        elif event_type == AuditEventType.APPROVAL_GRANTED:
            return f"appr-grant:{canonical_hash([kwargs['approval_id']])}"

        elif event_type == AuditEventType.APPROVAL_REJECTED:
            return f"appr-reject:{canonical_hash([kwargs['approval_id']])}"

        elif event_type == AuditEventType.APPROVAL_DENIED:
            reasons = kwargs.get("denial_reasons") or [kwargs.get("denial_reason", "")]
            return f"appr-denied:{canonical_hash([kwargs['investigation_id'], kwargs['plan_id'], sorted(reasons)])}"

        elif event_type == AuditEventType.APPROVAL_SKIPPED:
            return f"appr-skip:{canonical_hash([kwargs['investigation_id'], kwargs['plan_id'], kwargs['skip_reason']])}"

        elif event_type == AuditEventType.EXECUTION_AUTHORIZED:
            return f"exec-auth:{canonical_hash([kwargs['approval_id']])}"

        elif event_type == AuditEventType.EXECUTION_DENIED:
            return f"exec-denied:{canonical_hash([kwargs['investigation_id'], kwargs['plan_id'], kwargs['denial_reason']])}"

        elif event_type == AuditEventType.EXECUTION_SKIPPED:
            return f"exec-skip:{canonical_hash([kwargs['investigation_id'], kwargs['plan_id'], kwargs['skip_reason']])}"

        elif event_type == AuditEventType.EXECUTION_STARTED:
            return f"exec-start:{canonical_hash([kwargs['execution_id']])}"

        elif event_type == AuditEventType.ACTION_DISPATCH_STARTED:
            return f"act-disp:{canonical_hash([kwargs['execution_id'], kwargs['action_index'], kwargs.get('attempt_index', 0)])}"

        elif event_type == AuditEventType.ACTION_EXECUTED:
            return f"act-exec:{canonical_hash([kwargs['execution_id'], kwargs['action_index'], kwargs.get('attempt_index', 0)])}"

        elif event_type == AuditEventType.ACTION_FAILED:
            return f"act-fail:{canonical_hash([kwargs['execution_id'], kwargs['action_index'], kwargs.get('attempt_index', 0)])}"

        elif event_type == AuditEventType.ACTION_VERIFIED:
            return f"act-ver:{canonical_hash([kwargs['execution_id'], kwargs['action_index'], kwargs.get('attempt_index', 0)])}"

        elif event_type == AuditEventType.ACTION_VERIFICATION_MISMATCH:
            return f"act-mismatch:{canonical_hash([kwargs['execution_id'], kwargs['action_index'], kwargs.get('attempt_index', 0)])}"

        elif event_type == AuditEventType.ACTION_VERIFICATION_UNAVAILABLE:
            return f"act-unavail:{canonical_hash([kwargs['execution_id'], kwargs['action_index'], kwargs.get('attempt_index', 0)])}"

        elif event_type == AuditEventType.EXECUTION_COMPLETED:
            return f"exec-comp:{canonical_hash([kwargs['execution_id']])}"

        elif event_type == AuditEventType.SECURITY_BOUNDARY_ERROR:
            return f"bound-err:{canonical_hash([kwargs['investigation_id'], kwargs['component'], kwargs['boundary_name'], kwargs['error_code'], kwargs.get('attempt_index', 0), kwargs['sanitized_message']])}"

        raise ValueError(f"Unknown audit event type: {event_type}")

    def record_authorization_in_tx(
        self,
        conn: sqlite3.Connection,
        authorization: ExecutionAuthorization,
        approval: ApprovalDecision,
        plan: ResponsePlan,
        investigation_id: str,
        timestamp: str,
    ) -> AuditEvent:
        """Record EXECUTION_AUTHORIZED inside an existing caller-managed SQLite transaction.

        Mandatory co-transactional API for atomic_consume_and_authorize() (P10-I2).
        Uses the caller's connection; does NOT commit or close.
        """
        payload = ExecutionAuthorizedPayload(
            authorization_id=authorization.authorization_id,
            approval_id=approval.approval_id,
            plan_id=plan.plan_id,
            content_hash=plan.content_hash,
            authorized_actions_count=len(plan.actions),
        )

        idempotency_key = self.compute_idempotency_key(
            AuditEventType.EXECUTION_AUTHORIZED,
            approval_id=approval.approval_id,
        )

        return self.store.record_event_in_transaction(
            conn=conn,
            event_type=AuditEventType.EXECUTION_AUTHORIZED,
            timestamp=timestamp,
            investigation_id=investigation_id,
            component="execution_engine",
            actor="execution_engine",
            actor_type="system_component",
            outcome="SUCCESS",
            outcome_detail="Execution authorized and approval consumed",
            payload=payload,
            idempotency_key=idempotency_key,
            plan_id=plan.plan_id,
            approval_id=approval.approval_id,
            authorization_id=authorization.authorization_id,
        )

    def emit(
        self,
        event_type: AuditEventType,
        timestamp: str,
        investigation_id: str,
        component: str,
        actor: str,
        actor_type: str,
        outcome: str,
        payload: AuditEventPayload,
        idempotency_key: str | None = None,
        outcome_detail: str = "",
        plan_id: str | None = None,
        approval_id: str | None = None,
        authorization_id: str | None = None,
        execution_id: str | None = None,
        event_id: str | None = None,
        **extra_kwargs: Any,
    ) -> AuditEvent:
        """Synchronously emit an audit event in a standalone atomic transaction."""
        if idempotency_key:
            key = idempotency_key
        else:
            payload_data = payload.model_dump()
            payload_data.pop("event_type", None)
            key_kwargs: dict[str, Any] = {
                "investigation_id": investigation_id,
                "plan_id": plan_id,
                "approval_id": approval_id,
                "authorization_id": authorization_id,
                "execution_id": execution_id,
                "payload": payload.model_dump(),
                **payload_data,
                **extra_kwargs,
            }
            key = self.compute_idempotency_key(event_type=event_type, **key_kwargs)

        return self.store.record_event(
            event_type=event_type,
            timestamp=timestamp,
            investigation_id=investigation_id,
            component=component,
            actor=actor,
            actor_type=actor_type,
            outcome=outcome,
            outcome_detail=outcome_detail,
            payload=payload,
            idempotency_key=key,
            plan_id=plan_id,
            approval_id=approval_id,
            authorization_id=authorization_id,
            execution_id=execution_id,
            event_id=event_id,
        )


EMERGENCY_LOG_PATH = "audit_emergency.log"


def write_emergency_diagnostic(
    timestamp: str,
    investigation_id: str,
    execution_id: str,
    action_index: int,
    action_type: str,
    error_type: str,
    error_code: str,
    log_path: str = EMERGENCY_LOG_PATH,
) -> None:
    """Write non-sensitive emergency diagnostic entry out-of-band upon audit failure (P10 §8.2).

    Strictly excludes: credentials, API keys, tokens, target payloads, and raw exception tracebacks.
    """
    import json
    import sys

    diagnostic = {
        "timestamp": timestamp,
        "investigation_id": investigation_id,
        "execution_id": execution_id,
        "action_index": action_index,
        "action_type": action_type,
        "error_type": error_type,
        "error_code": error_code,
    }
    line = json.dumps(diagnostic) + "\n"
    try:
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        sys.stderr.write(line)
