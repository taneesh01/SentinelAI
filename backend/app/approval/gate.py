"""
Phase 8 approval gate logic.

Contract v3.0 §6: validate_approval() — pure deterministic function.
Contract v3.0 §6: stamp_approval() — thin nondeterministic stamper.
Contract v3.0 §6: build_approval_request() — pure projection.
Contract v3.0 §5: build_skip_decision(), build_deny_decision() — helpers.

Reuses canonical_hash() and sanitize_rationale() from Phase 7.
No LLM, no network, no subprocess, no filesystem write.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import ValidationError

from backend.app.approval.schemas import (
    ActionSummary,
    ApprovalDecision,
    ApprovalInput,
    ApprovalRequest,
    ApprovalVerdict,
)
from backend.app.policy.canonicalize import canonical_hash
from backend.app.policy.sanitize import SanitizationError, sanitize_rationale
from backend.app.policy.validator import VALIDATOR_CONFIG_VERSION
from backend.app.response.schemas import ResponsePlan, ValidationResult


# ── validate_approval() — pure deterministic (§6) ───────────────────


def validate_approval(
    raw_input: Any,
    response_plan: ResponsePlan,
    validation_result: ValidationResult,
    risk_assessment: Any,
    correlated_evidence: Any,
    current_policy: Any,
    now: datetime,
) -> ApprovalVerdict:
    """Validate human approval input against the response plan.

    Pure function: no clock reads (receives ``now``), no UUID, no I/O.
    Deterministic: identical inputs → byte-identical ApprovalVerdict.

    Check 1 (schema parse) is a PREREQUISITE. If it fails, checks 2–11
    cannot be evaluated because there is no parsed ApprovalInput.

    Checks 2–11 run unconditionally if check 1 succeeds. All denial
    reasons are accumulated (not short-circuit).
    """
    # ── Check 1: Schema parse (prerequisite) ─────────────────────
    try:
        approval_input = ApprovalInput.model_validate(raw_input)
    except (ValidationError, TypeError, ValueError):
        return ApprovalVerdict(
            plan_id=response_plan.plan_id,
            content_hash=response_plan.content_hash,
            investigation_id=response_plan.investigation_id,
            decision="DENIED",
            denial_reasons=["INVALID_APPROVAL_INPUT"],
            reviewer_id="",
            reviewer_comment="",
            risk_level=response_plan.risk_level,
            risk_score=response_plan.risk_score,
            plan_valid_until=response_plan.valid_until,
        )

    # ── Checks 2–11: accumulated denial reasons ─────────────────
    denial_reasons: list[str] = []

    # Check 2: plan_id binding
    if approval_input.plan_id != response_plan.plan_id:
        denial_reasons.append("PLAN_ID_MISMATCH")

    # Check 3: content_hash binding
    if approval_input.content_hash != response_plan.content_hash:
        denial_reasons.append("CONTENT_HASH_MISMATCH")

    # Check 4: plan decision must be VALIDATED (defense in depth)
    if response_plan.overall_decision != "VALIDATED":
        denial_reasons.append("BLOCKED_PLAN_NOT_ELIGIBLE")

    # Check 5: plan TTL (belt-and-suspenders with Gate 4)
    valid_until = datetime.fromisoformat(response_plan.valid_until)
    if now >= valid_until:
        denial_reasons.append("PLAN_EXPIRED")

    # Check 6: risk binding (belt-and-suspenders with Gate 5)
    current_ra_hash = canonical_hash(risk_assessment)
    if current_ra_hash != response_plan.risk_assessment_hash:
        denial_reasons.append("STALE_RISK_BINDING")

    # Check 7: evidence binding (belt-and-suspenders with Gate 6)
    current_ev_hash = canonical_hash(correlated_evidence)
    if current_ev_hash != response_plan.evidence_set_id:
        denial_reasons.append("STALE_EVIDENCE_BINDING")

    # Check 8: policy binding consistency (belt-and-suspenders with Gate 7)
    if current_policy.content_hash != response_plan.policy_config_hash:
        denial_reasons.append("STALE_POLICY_BINDING")

    # Check 9: validator version consistency (belt-and-suspenders with Gate 8)
    if VALIDATOR_CONFIG_VERSION != response_plan.validator_config_version:
        denial_reasons.append("STALE_VALIDATOR_BINDING")

    # Check 10: reviewer identity claim (non-empty)
    if not approval_input.reviewer_id.strip():
        denial_reasons.append("MISSING_REVIEWER_IDENTITY")

    # Check 11: comment sanitization
    sanitized_comment = ""
    try:
        sanitized_comment = sanitize_rationale(approval_input.reviewer_comment)
    except SanitizationError:
        denial_reasons.append("INVALID_COMMENT")

    # ── Decision logic ───────────────────────────────────────────
    if denial_reasons:
        decision = "DENIED"
    elif approval_input.decision == "APPROVED":
        decision = "APPROVED"
    else:
        decision = "REJECTED"

    return ApprovalVerdict(
        plan_id=response_plan.plan_id,
        content_hash=response_plan.content_hash,
        investigation_id=response_plan.investigation_id,
        decision=decision,
        denial_reasons=denial_reasons,
        reviewer_id=approval_input.reviewer_id,
        reviewer_comment=sanitized_comment,
        risk_level=response_plan.risk_level,
        risk_score=response_plan.risk_score,
        plan_valid_until=response_plan.valid_until,
    )


# ── stamp_approval() — thin nondeterministic (§6) ───────────────────


def stamp_approval(
    verdict: ApprovalVerdict,
    *,
    now: datetime | None = None,
    approval_uuid: str | None = None,
) -> ApprovalDecision:
    """Stamp an ApprovalVerdict into a final ApprovalDecision.

    Only nondeterministic operations:
    - approval_id = approval_uuid or uuid.uuid4()
    - decided_at = now or datetime.now(UTC)
    - approval_hash = canonical_hash(record excluding approval_hash)
    """
    approval_id = approval_uuid or str(uuid.uuid4())
    decided_at = (now or datetime.now(timezone.utc)).isoformat()

    # Build the record data for hashing (all fields except approval_hash)
    record_data = {
        "approval_id": approval_id,
        "plan_id": verdict.plan_id,
        "content_hash": verdict.content_hash,
        "investigation_id": verdict.investigation_id,
        "decision": verdict.decision,
        "denial_reasons": list(verdict.denial_reasons),
        "reviewer_id": verdict.reviewer_id,
        "reviewer_comment": verdict.reviewer_comment,
        "decided_at": decided_at,
        "plan_valid_until": verdict.plan_valid_until,
        "risk_level": verdict.risk_level,
        "risk_score": verdict.risk_score,
        "schema_version": "8.0",
    }

    approval_hash = canonical_hash(record_data)

    return ApprovalDecision(
        approval_id=approval_id,
        plan_id=verdict.plan_id,
        content_hash=verdict.content_hash,
        investigation_id=verdict.investigation_id,
        decision=verdict.decision,
        denial_reasons=list(verdict.denial_reasons),
        reviewer_id=verdict.reviewer_id,
        reviewer_comment=verdict.reviewer_comment,
        decided_at=decided_at,
        plan_valid_until=verdict.plan_valid_until,
        risk_level=verdict.risk_level,
        risk_score=verdict.risk_score,
        approval_hash=approval_hash,
        schema_version="8.0",
    )


# ── build_approval_request() — pure projection (§6) ─────────────────


def build_approval_request(plan: ResponsePlan) -> ApprovalRequest:
    """Build the ApprovalRequest surfaced to the client via interrupt().

    Pure projection of plan.actions → ActionSummary list. No decisions.
    """
    actions_summary = [
        ActionSummary(
            action_index=action.action_index,
            action_type=action.action_type,
            action_class=action.action_class,
            target_namespace=action.target_namespace,
            targets=list(action.targets),
            rationale=action.rationale,
            priority=action.priority,
            validation_decision=action.validation_decision,
        )
        for action in plan.actions
    ]

    return ApprovalRequest(
        plan_id=plan.plan_id,
        investigation_id=plan.investigation_id,
        content_hash=plan.content_hash,
        risk_score=plan.risk_score,
        risk_level=plan.risk_level,
        degraded=plan.degraded,
        conflict_detected=plan.conflict_detected,
        actions_summary=actions_summary,
        valid_until=plan.valid_until,
    )


# ── Skip / Deny helpers (§5) ────────────────────────────────────────


def _safe_attr(obj: Any, attr: str, default: Any = "") -> Any:
    """Safely extract an attribute, catching ALL exceptions.

    Required by P8-I13 (FAIL_CLOSED): the skip/deny helpers are called
    from the exception handler in approval_gate_node. If attribute
    access raises (e.g., a property raises RuntimeError), we must not
    propagate the exception — we return the default instead.
    """
    if obj is None:
        return default
    try:
        return getattr(obj, attr, default)
    except Exception:
        return default


def build_skip_decision(
    investigation_id: str,
    plan: Any | None,
    reason: str,
    *,
    now: datetime | None = None,
    approval_uuid: str | None = None,
) -> ApprovalDecision:
    """Build an ApprovalDecision for SKIPPED cases (Gates 1–3).

    No human input was received. reviewer_id and reviewer_comment are empty.
    """
    approval_id = approval_uuid or str(uuid.uuid4())
    decided_at = (now or datetime.now(timezone.utc)).isoformat()

    plan_id = _safe_attr(plan, "plan_id")
    content_hash_val = _safe_attr(plan, "content_hash")
    plan_valid_until = _safe_attr(plan, "valid_until")
    risk_level = _safe_attr(plan, "risk_level")
    risk_score = _safe_attr(plan, "risk_score", 0.0)

    record_data = {
        "approval_id": approval_id,
        "plan_id": plan_id,
        "content_hash": content_hash_val,
        "investigation_id": investigation_id,
        "decision": "SKIPPED",
        "denial_reasons": [reason],
        "reviewer_id": "",
        "reviewer_comment": "",
        "decided_at": decided_at,
        "plan_valid_until": plan_valid_until,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "schema_version": "8.0",
    }

    approval_hash = canonical_hash(record_data)

    return ApprovalDecision(
        approval_id=approval_id,
        plan_id=plan_id,
        content_hash=content_hash_val,
        investigation_id=investigation_id,
        decision="SKIPPED",
        denial_reasons=[reason],
        reviewer_id="",
        reviewer_comment="",
        decided_at=decided_at,
        plan_valid_until=plan_valid_until,
        risk_level=risk_level,
        risk_score=risk_score,
        approval_hash=approval_hash,
        schema_version="8.0",
    )


def build_deny_decision(
    investigation_id: str,
    plan: Any | None,
    reason: str,
    *,
    now: datetime | None = None,
    approval_uuid: str | None = None,
) -> ApprovalDecision:
    """Build an ApprovalDecision for pre-interrupt DENIED cases (Gates 4–9).

    No human input was received yet. reviewer_id and reviewer_comment are empty.
    """
    approval_id = approval_uuid or str(uuid.uuid4())
    decided_at = (now or datetime.now(timezone.utc)).isoformat()

    plan_id = _safe_attr(plan, "plan_id")
    content_hash_val = _safe_attr(plan, "content_hash")
    plan_valid_until = _safe_attr(plan, "valid_until")
    risk_level = _safe_attr(plan, "risk_level")
    risk_score = _safe_attr(plan, "risk_score", 0.0)

    record_data = {
        "approval_id": approval_id,
        "plan_id": plan_id,
        "content_hash": content_hash_val,
        "investigation_id": investigation_id,
        "decision": "DENIED",
        "denial_reasons": [reason],
        "reviewer_id": "",
        "reviewer_comment": "",
        "decided_at": decided_at,
        "plan_valid_until": plan_valid_until,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "schema_version": "8.0",
    }

    approval_hash = canonical_hash(record_data)

    return ApprovalDecision(
        approval_id=approval_id,
        plan_id=plan_id,
        content_hash=content_hash_val,
        investigation_id=investigation_id,
        decision="DENIED",
        denial_reasons=[reason],
        reviewer_id="",
        reviewer_comment="",
        decided_at=decided_at,
        plan_valid_until=plan_valid_until,
        risk_level=risk_level,
        risk_score=risk_score,
        approval_hash=approval_hash,
        schema_version="8.0",
    )
