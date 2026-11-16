"""
Phase 8 approval gate graph node.

Contract v3.0 §3: Approval Gate Algorithm.
Gates 1–9 (pre-interrupt) → interrupt() → validate_approval() → stamp_approval().

Phase 10 §4, §8.1:
- Emits APPROVAL_REQUESTED upon interrupt
- Emits APPROVAL_GRANTED, APPROVAL_REJECTED, or APPROVAL_DENIED upon resume
- Emits APPROVAL_SKIPPED for zero-action or ineligible plans
- Fail-closed on AuditPersistenceError

No LLM. No network. Clock and UUID only (via helpers).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from langgraph.errors import GraphBubbleUp
from langgraph.types import interrupt

from backend.app.approval.gate import (
    build_approval_request,
    build_deny_decision,
    build_skip_decision,
    stamp_approval,
    validate_approval,
)
from backend.app.approval.schemas import ApprovalDecision
from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.schemas import (
    ApprovalDeniedPayload,
    ApprovalGrantedPayload,
    ApprovalRejectedPayload,
    ApprovalRequestedPayload,
    ApprovalSkippedPayload,
    AuditEventType,
)
from backend.app.audit.store import AuditPersistenceError, AuditStore
from backend.app.execution import consumption
from backend.app.graph.nodes.response_planner import _get_default_policy
from backend.app.policy.canonicalize import canonical_hash
from backend.app.policy.validator import VALIDATOR_CONFIG_VERSION
from backend.app.response.schemas import ResponsePlan, ValidationResult


def approval_gate_node(state: dict[str, Any]) -> dict[str, Any]:
    """LangGraph node: Gates 1–9 → interrupt → validate → stamp.

    Contract v3.0 §3:
    - Gates 1–9 run pre-interrupt (and re-run on resume via D3)
    - interrupt() pauses the graph until human submits Command(resume=...)
    - validate_approval() runs 11 checks on the human input
    - stamp_approval() generates the final ApprovalDecision
    - Fail closed: any unexpected exception → DENIED + INTERNAL_VALIDATION_ERROR
    """
    plan = None
    investigation_id = "unknown"
    audit_recorder = state.get("audit_recorder")
    if audit_recorder is None:
        audit_db = consumption.get_effective_audit_db_path()
        audit_recorder = AuditRecorder(AuditStore(audit_db))
    consumption.ensure_consumption_table(audit_recorder.store.db_path)

    try:
        plan = state.get("response_plan")
        validation_result = state.get("validation_result")
        risk_assessment = state.get("risk_assessment")
        correlated_evidence = state.get("correlated_evidence")
        investigation_id = state.get("investigation_id", "unknown")

        # ── Gate 1: Structural prerequisites ─────────────────────
        if plan is None or validation_result is None:
            return _skip(investigation_id, plan, "MISSING_VALIDATION", audit_recorder=audit_recorder)
        if risk_assessment is None or correlated_evidence is None:
            return _skip(investigation_id, plan, "MISSING_VALIDATION", audit_recorder=audit_recorder)

        # LangGraph checkpoint serializes Pydantic models to dicts.
        # On resume, reconstruct them for attribute access.
        if isinstance(plan, dict):
            plan = ResponsePlan(**plan)
        if isinstance(validation_result, dict):
            validation_result = ValidationResult(**validation_result)

        # ── Gate 2: BLOCKED plans are never approved ─────────────
        if plan.overall_decision == "BLOCKED":
            return _skip(investigation_id, plan, "BLOCKED_PLAN_NOT_ELIGIBLE", audit_recorder=audit_recorder)

        # ── Gate 3: Zero-action plans auto-skipped (D1) ──────────
        has_actionable = any(
            (a.get("action_type") if isinstance(a, dict) else getattr(a, "action_type", None)) != "no_action_recommended"
            for a in plan.actions
        )
        if len(plan.actions) == 0 or not has_actionable:
            return _skip(investigation_id, plan, "SKIPPED_NO_ACTIONS", audit_recorder=audit_recorder)

        # ── Gate 4: Plan TTL ─────────────────────────────────────
        now = datetime.now(timezone.utc)
        valid_until = datetime.fromisoformat(plan.valid_until)
        if now >= valid_until:
            return _deny(investigation_id, plan, "PLAN_EXPIRED", audit_recorder=audit_recorder)

        # ── Gate 5: Risk binding ─────────────────────────────────
        current_ra_hash = canonical_hash(risk_assessment)
        if current_ra_hash != plan.risk_assessment_hash:
            return _deny(investigation_id, plan, "STALE_RISK_BINDING", audit_recorder=audit_recorder)

        # ── Gate 6: Evidence binding ─────────────────────────────
        current_ev_hash = canonical_hash(correlated_evidence)
        if current_ev_hash != plan.evidence_set_id:
            return _deny(investigation_id, plan, "STALE_EVIDENCE_BINDING", audit_recorder=audit_recorder)

        # ── Gate 7: Policy binding consistency ───────────────────
        current_policy = _get_default_policy()
        if current_policy.content_hash != plan.policy_config_hash:
            return _deny(investigation_id, plan, "STALE_POLICY_BINDING", audit_recorder=audit_recorder)

        # ── Gate 8: Validator version binding consistency ────────
        if VALIDATOR_CONFIG_VERSION != plan.validator_config_version:
            return _deny(investigation_id, plan, "STALE_VALIDATOR_BINDING", audit_recorder=audit_recorder)

        # ── Gate 9: Phase 7 cross-field consistency ──────────────
        if validation_result.plan_id != plan.plan_id:
            return _deny(investigation_id, plan, "PHASE7_CONSISTENCY_VIOLATION", audit_recorder=audit_recorder)
        if validation_result.decision != plan.overall_decision:
            return _deny(investigation_id, plan, "PHASE7_CONSISTENCY_VIOLATION", audit_recorder=audit_recorder)
        if validation_result.content_hash != plan.content_hash:
            return _deny(investigation_id, plan, "PHASE7_CONSISTENCY_VIOLATION", audit_recorder=audit_recorder)

        # ── Build approval request and pause ─────────────────────
        request = build_approval_request(plan)

        # Emit APPROVAL_REQUESTED prior to interrupt (TU4)
        if audit_recorder:
            now_str = datetime.now(timezone.utc).isoformat()
            audit_recorder.emit(
                event_type=AuditEventType.APPROVAL_REQUESTED,
                timestamp=now_str,
                investigation_id=investigation_id,
                component="approval_gate",
                actor="approval_gate",
                actor_type="system_component",
                outcome="SUCCESS",
                outcome_detail="Approval requested from human operator",
                payload=ApprovalRequestedPayload(
                    plan_id=plan.plan_id,
                    content_hash=plan.content_hash,
                    risk_level=plan.risk_level,
                    risk_score=float(plan.risk_score),
                    valid_until=plan.valid_until,
                ),
                plan_id=plan.plan_id,
            )

        # FIRST CALL: raises GraphInterrupt — graph pauses.
        # ON RESUME: returns the human's input — continues.
        # Gates 1–9 have already re-executed on resume (D3).
        raw_input = interrupt(request.model_dump())

        # ── Post-resume: validate human input ────────────────────
        now_at_decision = datetime.now(timezone.utc)
        verdict = validate_approval(
            raw_input=raw_input,
            response_plan=plan,
            validation_result=validation_result,
            risk_assessment=risk_assessment,
            correlated_evidence=correlated_evidence,
            current_policy=current_policy,
            now=now_at_decision,
        )

        # Thin nondeterministic stamping
        decision = stamp_approval(verdict, now=now_at_decision)

        # Emit post-resume decision audit event (TU5)
        if audit_recorder:
            if decision.decision == "APPROVED":
                audit_recorder.emit(
                    event_type=AuditEventType.APPROVAL_GRANTED,
                    timestamp=decision.decided_at,
                    investigation_id=investigation_id,
                    component="approval_gate",
                    actor=decision.reviewer_id or "reviewer",
                    actor_type="human_claim",
                    outcome="SUCCESS",
                    outcome_detail="Approval granted by human reviewer",
                    payload=ApprovalGrantedPayload(
                        plan_id=plan.plan_id,
                        content_hash=plan.content_hash,
                        approval_id=decision.approval_id,
                        reviewer_id_claim=decision.reviewer_id,
                        reviewer_comment=decision.reviewer_comment or "",
                    ),
                    plan_id=plan.plan_id,
                    approval_id=decision.approval_id,
                )
            elif decision.decision == "REJECTED":
                audit_recorder.emit(
                    event_type=AuditEventType.APPROVAL_REJECTED,
                    timestamp=decision.decided_at,
                    investigation_id=investigation_id,
                    component="approval_gate",
                    actor=decision.reviewer_id or "reviewer",
                    actor_type="human_claim",
                    outcome="FAILURE",
                    outcome_detail="Approval rejected by human reviewer",
                    payload=ApprovalRejectedPayload(
                        plan_id=plan.plan_id,
                        content_hash=plan.content_hash,
                        approval_id=decision.approval_id,
                        reviewer_id_claim=decision.reviewer_id,
                        reason=decision.reviewer_comment or "REJECTED",
                    ),
                    plan_id=plan.plan_id,
                    approval_id=decision.approval_id,
                )
            elif decision.decision == "DENIED":
                audit_recorder.emit(
                    event_type=AuditEventType.APPROVAL_DENIED,
                    timestamp=decision.decided_at,
                    investigation_id=investigation_id,
                    component="approval_gate",
                    actor="approval_gate",
                    actor_type="system_component",
                    outcome="DENIED",
                    outcome_detail=f"Approval denied: {', '.join(decision.denial_reasons)}",
                    payload=ApprovalDeniedPayload(
                        plan_id=plan.plan_id,
                        content_hash=plan.content_hash,
                        denial_reasons=decision.denial_reasons[:20],
                    ),
                    plan_id=plan.plan_id,
                    approval_id=decision.approval_id,
                    denial_reasons=decision.denial_reasons[:20],
                )

        return {"approval_decision": decision}

    except GraphBubbleUp:
        # GraphInterrupt (and other LangGraph control-flow exceptions)
        # inherit from Exception. They MUST be re-raised so LangGraph
        # can manage the interrupt/resume lifecycle.
        raise
    except AuditPersistenceError:
        # Pre-dispatch fail-closed: audit store failure halts workflow (§8.1, TF1)
        raise
    except Exception:
        # Fail closed: unexpected internal error → DENIED (§8, D4)
        # Do NOT include exception details in the ApprovalDecision
        # (information leakage risk). Log server-side at ERROR level.
        return _deny(investigation_id, plan, "INTERNAL_VALIDATION_ERROR", audit_recorder=audit_recorder)


def _skip(
    investigation_id: str,
    plan: Any | None,
    reason: str,
    audit_recorder: AuditRecorder | None = None,
) -> dict[str, ApprovalDecision]:
    """Helper: build SKIPPED decision and return state update (TU6)."""
    decision = build_skip_decision(investigation_id, plan, reason)
    if audit_recorder:
        now_str = datetime.now(timezone.utc).isoformat()
        plan_id = (
            plan.get("plan_id", "none")
            if isinstance(plan, dict)
            else getattr(plan, "plan_id", "none")
            if plan
            else "none"
        )
        audit_recorder.emit(
            event_type=AuditEventType.APPROVAL_SKIPPED,
            timestamp=now_str,
            investigation_id=investigation_id,
            component="approval_gate",
            actor="approval_gate",
            actor_type="system_component",
            outcome="SKIPPED",
            outcome_detail=f"Approval skipped: {reason}",
            payload=ApprovalSkippedPayload(
                plan_id=plan_id,
                skip_reason=reason,
            ),
            plan_id=plan_id,
            skip_reason=reason,
        )
    return {"approval_decision": decision}


def _deny(
    investigation_id: str,
    plan: Any | None,
    reason: str,
    audit_recorder: AuditRecorder | None = None,
) -> dict[str, ApprovalDecision]:
    """Helper: build DENIED decision and return state update."""
    decision = build_deny_decision(investigation_id, plan, reason)
    if audit_recorder:
        now_str = datetime.now(timezone.utc).isoformat()
        plan_id = (
            plan.get("plan_id", "none")
            if isinstance(plan, dict)
            else getattr(plan, "plan_id", "none")
            if plan
            else "none"
        )
        content_hash = (
            plan.get("content_hash", "none")
            if isinstance(plan, dict)
            else getattr(plan, "content_hash", "none")
            if plan
            else "none"
        )
        audit_recorder.emit(
            event_type=AuditEventType.APPROVAL_DENIED,
            timestamp=now_str,
            investigation_id=investigation_id,
            component="approval_gate",
            actor="approval_gate",
            actor_type="system_component",
            outcome="DENIED",
            outcome_detail=f"Approval denied: {reason}",
            payload=ApprovalDeniedPayload(
                plan_id=plan_id,
                content_hash=content_hash,
                denial_reasons=[reason],
            ),
            plan_id=plan_id,
            denial_reasons=[reason],
        )
    return {"approval_decision": decision}
