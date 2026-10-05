"""
Phase 8 approval gate graph node.

Contract v3.0 §3: Approval Gate Algorithm.
Gates 1–9 (pre-interrupt) → interrupt() → validate_approval() → stamp_approval().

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
    try:
        plan = state.get("response_plan")
        validation_result = state.get("validation_result")
        risk_assessment = state.get("risk_assessment")
        correlated_evidence = state.get("correlated_evidence")
        investigation_id = state.get("investigation_id", "unknown")

        # ── Gate 1: Structural prerequisites ─────────────────────
        if plan is None or validation_result is None:
            return _skip(investigation_id, plan, "MISSING_VALIDATION")
        if risk_assessment is None or correlated_evidence is None:
            return _skip(investigation_id, plan, "MISSING_VALIDATION")

        # LangGraph checkpoint serializes Pydantic models to dicts.
        # On resume, reconstruct them for attribute access.
        if isinstance(plan, dict):
            plan = ResponsePlan(**plan)
        if isinstance(validation_result, dict):
            validation_result = ValidationResult(**validation_result)

        # ── Gate 2: BLOCKED plans are never approved ─────────────
        if plan.overall_decision == "BLOCKED":
            return _skip(investigation_id, plan, "BLOCKED_PLAN_NOT_ELIGIBLE")

        # ── Gate 3: Zero-action plans auto-skipped (D1) ──────────
        if len(plan.actions) == 0:
            return _skip(investigation_id, plan, "SKIPPED_NO_ACTIONS")

        # ── Gate 4: Plan TTL ─────────────────────────────────────
        now = datetime.now(timezone.utc)
        valid_until = datetime.fromisoformat(plan.valid_until)
        if now >= valid_until:
            return _deny(investigation_id, plan, "PLAN_EXPIRED")

        # ── Gate 5: Risk binding ─────────────────────────────────
        current_ra_hash = canonical_hash(risk_assessment)
        if current_ra_hash != plan.risk_assessment_hash:
            return _deny(investigation_id, plan, "STALE_RISK_BINDING")

        # ── Gate 6: Evidence binding ─────────────────────────────
        current_ev_hash = canonical_hash(correlated_evidence)
        if current_ev_hash != plan.evidence_set_id:
            return _deny(investigation_id, plan, "STALE_EVIDENCE_BINDING")

        # ── Gate 7: Policy binding consistency ───────────────────
        current_policy = _get_default_policy()
        if current_policy.content_hash != plan.policy_config_hash:
            return _deny(investigation_id, plan, "STALE_POLICY_BINDING")

        # ── Gate 8: Validator version binding consistency ────────
        if VALIDATOR_CONFIG_VERSION != plan.validator_config_version:
            return _deny(investigation_id, plan, "STALE_VALIDATOR_BINDING")

        # ── Gate 9: Phase 7 cross-field consistency ──────────────
        if validation_result.plan_id != plan.plan_id:
            return _deny(investigation_id, plan, "PHASE7_CONSISTENCY_VIOLATION")
        if validation_result.decision != plan.overall_decision:
            return _deny(investigation_id, plan, "PHASE7_CONSISTENCY_VIOLATION")
        if validation_result.content_hash != plan.content_hash:
            return _deny(investigation_id, plan, "PHASE7_CONSISTENCY_VIOLATION")

        # ── Build approval request and pause ─────────────────────
        request = build_approval_request(plan)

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
        return {"approval_decision": decision}

    except GraphBubbleUp:
        # GraphInterrupt (and other LangGraph control-flow exceptions)
        # inherit from Exception. They MUST be re-raised so LangGraph
        # can manage the interrupt/resume lifecycle.
        raise
    except Exception:
        # Fail closed: unexpected internal error → DENIED (§8, D4)
        # Do NOT include exception details in the ApprovalDecision
        # (information leakage risk). Log server-side at ERROR level.
        return _deny(investigation_id, plan, "INTERNAL_VALIDATION_ERROR")


def _skip(
    investigation_id: str,
    plan: Any | None,
    reason: str,
) -> dict[str, ApprovalDecision]:
    """Helper: build SKIPPED decision and return state update."""
    decision = build_skip_decision(investigation_id, plan, reason)
    return {"approval_decision": decision}


def _deny(
    investigation_id: str,
    plan: Any | None,
    reason: str,
) -> dict[str, ApprovalDecision]:
    """Helper: build DENIED decision and return state update."""
    decision = build_deny_decision(investigation_id, plan, reason)
    return {"approval_decision": decision}
