"""
Phase 9 execution engine graph node.

Contract v3.0 §3: Execution Engine Algorithm — Stage A/B/C.

Topology: approval_gate → execution_engine → END

Stage A: Pre-consumption revalidation (V1–V6) + atomic consumption (V7).
Stage B/C: Delegated to execute_authorized_plan() (Slices 2–4).

No LLM.  No network (beyond SQLite file I/O for consumption).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from backend.app.approval.schemas import ApprovalDecision
from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.schemas import (
    AuditEventType,
    ExecutionDeniedPayload,
    ExecutionSkippedPayload,
)
from backend.app.audit.store import AuditStore
from backend.app.execution import consumption
from backend.app.execution.consumption import (
    DatabaseLockTimeoutError,
    atomic_consume_and_authorize,
    ensure_consumption_table,
)
from backend.app.execution.engine import (
    build_failed_execution_result,
    execute_authorized_plan,
)
from backend.app.execution.schemas import ExecutionResult
from backend.app.policy.canonicalize import canonical_hash
from backend.app.response.schemas import ResponsePlan


def execution_engine_node(state: dict[str, Any]) -> dict[str, Any]:
    """LangGraph node: Stage A revalidation → consumption → execution.

    Contract v3.0 §3:
    - Stage A (pre-consumption): V1–V6 revalidation, V7 atomic consumption.
      Failures produce EXECUTION_SKIPPED or EXECUTION_DENIED.
    - Stage B/C (post-consumption): Delegated to execute_authorized_plan().
      Failures produce EXECUTION_FAILED or PARTIALLY_EXECUTED, NEVER
      EXECUTION_DENIED (F8, P9-I13).
    """
    # Defensive variable initialization (F2)
    plan = None
    investigation_id = "unknown"
    auth = None
    audit_db = consumption.get_effective_audit_db_path()
    audit_recorder = state.get("audit_recorder") or AuditRecorder(
        AuditStore(audit_db)
    )

    try:
        plan = state.get("response_plan")
        approval = state.get("approval_decision")
        risk_assessment = state.get("risk_assessment")
        correlated_evidence = state.get("correlated_evidence")
        investigation_id = state.get("investigation_id", "unknown")

        # ── STAGE A: PRE-CONSUMPTION CHECKS ──────────────────────
        # Gate E1: Structural prerequisites
        if (
            plan is None
            or approval is None
            or risk_assessment is None
            or correlated_evidence is None
        ):
            return _skip(investigation_id, "MISSING_PREREQUISITES", plan=plan, audit_recorder=audit_recorder)

        # Deserialize checkpoint state if needed (D3 alignment)
        if isinstance(plan, dict):
            plan = ResponsePlan(**plan)
        if isinstance(approval, dict):
            approval = ApprovalDecision(**approval)

        # Gate E2: V1 — Decision must be APPROVED
        if approval.decision != "APPROVED":
            return _skip(investigation_id, "NOT_APPROVED", plan=plan, audit_recorder=audit_recorder)

        # Gate E2b: Zero-action plans cannot be executed (EN3 defense-in-depth, TA9).
        # Phase 8 auto-skips these (SKIPPED_NO_ACTIONS), but we guard here too
        # to ensure no consumption occurs for empty plans regardless of path.
        if len(plan.actions) == 0:
            return _skip(investigation_id, "EMPTY_PLAN_NO_ACTIONS", plan=plan, audit_recorder=audit_recorder)

        # Gate E3: V2–V3 — Plan binding
        if (
            approval.content_hash != plan.content_hash
            or approval.plan_id != plan.plan_id
        ):
            return _deny(investigation_id, "APPROVAL_PLAN_BINDING_MISMATCH", plan=plan, audit_recorder=audit_recorder)

        # Gate E4: V4 — Temporal validity
        now = datetime.now(timezone.utc)
        if now >= datetime.fromisoformat(plan.valid_until):
            return _deny(investigation_id, "PLAN_EXPIRED_AT_EXECUTION", plan=plan, audit_recorder=audit_recorder)

        # Gate E5: V5 — Risk binding
        if canonical_hash(risk_assessment) != plan.risk_assessment_hash:
            return _deny(investigation_id, "STALE_RISK_AT_EXECUTION", plan=plan, audit_recorder=audit_recorder)

        # Gate E6: V6 — Evidence binding
        if canonical_hash(correlated_evidence) != plan.evidence_set_id:
            return _deny(investigation_id, "STALE_EVIDENCE_AT_EXECUTION", plan=plan, audit_recorder=audit_recorder)

        # Gate E7: V7 — Atomic Consumption & Authorization
        ensure_consumption_table()
        auth = atomic_consume_and_authorize(
            approval=approval,
            plan=plan,
            investigation_id=investigation_id,
            now=now,
            audit_recorder=audit_recorder,
        )
        if auth is None:
            return _deny(investigation_id, "APPROVAL_ALREADY_CONSUMED", plan=plan, audit_recorder=audit_recorder)

    except DatabaseLockTimeoutError:
        return _deny(investigation_id, "DATABASE_LOCK_TIMEOUT", plan=plan, audit_recorder=audit_recorder)
    except Exception:
        # Failure in Stage A: No consumption, no actions dispatched
        return _deny(investigation_id, "INTERNAL_EXECUTION_ERROR", plan=plan, audit_recorder=audit_recorder)

    # ── POINT OF CONSUMPTION: consumed != executed ───────────
    # Beyond this line, auth is minted. Any failure must produce
    # EXECUTION_FAILED or PARTIALLY_EXECUTED, NEVER EXECUTION_DENIED (F8).

    try:
        result = execute_authorized_plan(auth, plan, investigation_id, audit_recorder=audit_recorder)
        return {"execution_result": result}
    except Exception as e:
        # Failure in Stage B/C outside the localized worker try/catch:
        # Extracts any partial action_results attached to the exception,
        # preserving prior outcomes
        partial_results = getattr(e, "partial_action_results", None)
        result = build_failed_execution_result(
            investigation_id=investigation_id,
            auth=auth,
            plan=plan,
            error=(
                f"UNEXPECTED_POST_CONSUMPTION_EXCEPTION:"
                f" {type(e).__name__}: {str(e)}"
            ),
            action_results=partial_results,
        )
        return {"execution_result": result}


def _skip(
    investigation_id: str,
    reason: str,
    plan: ResponsePlan | None = None,
    audit_recorder: AuditRecorder | None = None,
) -> dict[str, ExecutionResult]:
    """Helper: build EXECUTION_SKIPPED result for pre-consumption failures (TA9)."""
    from backend.app.execution.schemas import ExecutionResult
    from backend.app.policy.canonicalize import canonical_hash_excluding
    import uuid

    now_str = datetime.now(timezone.utc).isoformat()
    plan_id = (
        plan.plan_id
        if isinstance(plan, ResponsePlan)
        else plan.get("plan_id", "")
        if isinstance(plan, dict)
        else ""
    )
    content_hash = (
        plan.content_hash
        if isinstance(plan, ResponsePlan)
        else plan.get("content_hash", "")
        if isinstance(plan, dict)
        else ""
    )
    result_data = {
        "execution_id": str(uuid.uuid4()),
        "authorization_id": "",
        "approval_id": "",
        "plan_id": plan_id,
        "content_hash": content_hash,
        "investigation_id": investigation_id,
        "decision": "EXECUTION_SKIPPED",
        "denial_reason": reason,
        "action_results": [],
        "executed_at": now_str,
        "completed_at": now_str,
        "schema_version": "9.0",
    }
    result_data["execution_hash"] = canonical_hash_excluding(
        result_data, {"execution_hash"}
    )

    if audit_recorder:
        try:
            audit_recorder.emit(
                event_type=AuditEventType.EXECUTION_SKIPPED,
                timestamp=now_str,
                investigation_id=investigation_id,
                component="execution_engine",
                actor="execution_engine",
                actor_type="system_component",
                outcome="SKIPPED",
                outcome_detail=f"Execution skipped: {reason}",
                payload=ExecutionSkippedPayload(
                    plan_id=plan_id or "none",
                    skip_reason=reason,
                ),
                plan_id=plan_id if plan_id else None,
                execution_id=result_data["execution_id"],
            )
        except Exception:
            pass

    return {"execution_result": ExecutionResult(**result_data)}


def _deny(
    investigation_id: str,
    reason: str,
    plan: ResponsePlan | None = None,
    audit_recorder: AuditRecorder | None = None,
) -> dict[str, ExecutionResult]:
    """Helper: build EXECUTION_DENIED result for pre-consumption failures (TA10)."""
    from backend.app.execution.schemas import ExecutionResult
    from backend.app.policy.canonicalize import canonical_hash_excluding
    import uuid

    now_str = datetime.now(timezone.utc).isoformat()
    plan_id = (
        plan.plan_id
        if isinstance(plan, ResponsePlan)
        else plan.get("plan_id", "")
        if isinstance(plan, dict)
        else ""
    )
    content_hash = (
        plan.content_hash
        if isinstance(plan, ResponsePlan)
        else plan.get("content_hash", "")
        if isinstance(plan, dict)
        else ""
    )
    result_data = {
        "execution_id": str(uuid.uuid4()),
        "authorization_id": "",
        "approval_id": "",
        "plan_id": plan_id,
        "content_hash": content_hash,
        "investigation_id": investigation_id,
        "decision": "EXECUTION_DENIED",
        "denial_reason": reason,
        "action_results": [],
        "executed_at": now_str,
        "completed_at": now_str,
        "schema_version": "9.0",
    }
    result_data["execution_hash"] = canonical_hash_excluding(
        result_data, {"execution_hash"}
    )

    if audit_recorder:
        try:
            audit_recorder.emit(
                event_type=AuditEventType.EXECUTION_DENIED,
                timestamp=now_str,
                investigation_id=investigation_id,
                component="execution_engine",
                actor="execution_engine",
                actor_type="system_component",
                outcome="DENIED",
                outcome_detail=f"Execution denied: {reason}",
                payload=ExecutionDeniedPayload(
                    plan_id=plan_id or "none",
                    denial_reason=reason,
                ),
                plan_id=plan_id if plan_id else None,
                execution_id=result_data["execution_id"],
            )
        except Exception:
            pass

    return {"execution_result": ExecutionResult(**result_data)}
