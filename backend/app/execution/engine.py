"""
Phase 9 execution worker: content validation and action dispatch loop.

Contract v3.0 §3 (Stages B–C), §4 (Schemas), §6 (Mock Targets).

This module implements:
  - compute_plan_content_hash()  — F9 independent plan hash recomputation
  - build_execution_result()     — stamps immutable ExecutionResult with hash
  - build_failed_execution_result() — preserves accumulated action results (F8/EX5)
  - execute_authorized_plan()    — Stage B validation + Stage C dispatch loop

Constraints:
  - Accepts only ExecutionAuthorization + ResponsePlan (P9-I4).
  - No LLM, no approval consumption, no SQLite, no graph integration.
  - Mock targets are injected via the `targets` parameter for testability.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from backend.app.execution.mock_targets import (
    MockAssetRegistry,
    MockEDR,
    MockFirewall,
    MockIAM,
    MockNoOp,
    MockNotification,
    MockTicketSystem,
    MockWatchlist,
    VerificationUnavailableError,
)
from backend.app.execution.schemas import (
    ActionExecutionResult,
    ExecutionAuthorization,
    ExecutionResult,
)
from backend.app.policy.canonicalize import canonical_hash, canonical_hash_excluding

if TYPE_CHECKING:
    from backend.app.response.schemas import ResponsePlan, ValidatedAction


# ── Plan content hash recomputation (F9) ─────────────────────────────


def compute_plan_content_hash(plan: ResponsePlan) -> str:
    """Independently recompute the canonical content hash of a ResponsePlan.

    Uses Phase 7 canonical_hash_excluding to hash plan data while strictly
    excluding 'content_hash' (self-referential) and 'raw_planner_output_ref'
    (untrusted planner payload), exactly matching Phase 7 validator logic.
    """
    return canonical_hash_excluding(
        plan.model_dump(), {"content_hash", "raw_planner_output_ref"}
    )


# ── Default mock target instances ────────────────────────────────────
# In production (Phase 14+), these would be replaced by real target APIs.
# For Phase 9, fresh in-memory mocks are used per execution.


def _default_targets() -> dict[str, Any]:
    """Create a fresh set of mock target instances."""
    return {
        "recommend_indicator_block": MockFirewall(),
        "recommend_credential_reset": MockIAM(),
        "recommend_endpoint_isolation": MockEDR(),
        "tag_asset": MockAssetRegistry(),
        "open_ticket": MockTicketSystem(),
        "notify_analyst": MockNotification(),
        "monitor_indicator": MockWatchlist(),
        "no_action_recommended": MockNoOp(),
        "enrich_investigation": MockNoOp(),
    }


# ── Action dispatch and verification ─────────────────────────────────


def _dispatch_action(
    action: ValidatedAction,
    target: Any,
) -> dict[str, Any]:
    """Execute a single action against its mock target.

    Returns a dict with 'success' and any additional data from the target.
    """
    action_type = action.action_type

    if action_type == "recommend_indicator_block":
        val = action.targets[0] if action.targets else "unknown"
        success = target.block_indicator(val)
        return {"success": success, "indicator": val}

    elif action_type == "recommend_credential_reset":
        user = action.targets[0] if action.targets else "unknown"
        success = target.reset_credentials(user)
        return {"success": success, "user": user}

    elif action_type == "recommend_endpoint_isolation":
        endpoint_id = action.targets[0] if action.targets else "unknown"
        success = target.isolate_endpoint(endpoint_id)
        return {"success": success, "endpoint_id": endpoint_id}

    elif action_type == "tag_asset":
        asset_id = action.targets[0] if action.targets else "unknown"
        tag = action.targets[1] if len(action.targets) > 1 else "tagged"
        success = target.apply_tag(asset_id, tag)
        return {"success": success, "asset_id": asset_id, "tag": tag}

    elif action_type == "open_ticket":
        data = {
            "investigation_id": "ctx",
            "action_index": action.action_index,
            "rationale": action.rationale,
        }
        result = target.create_ticket(data)
        return {"success": result.get("created", False), "ticket_id": result.get("ticket_id")}

    elif action_type == "notify_analyst":
        msg = action.rationale or "alert"
        success = target.send_alert(msg)
        return {"success": success, "message": msg}

    elif action_type == "monitor_indicator":
        val = action.targets[0] if action.targets else "unknown"
        success = target.add_watchlist(val)
        return {"success": success, "indicator": val}

    elif action_type in ("no_action_recommended", "enrich_investigation"):
        success = target.execute()
        return {"success": success}

    else:
        raise ValueError(f"Unknown action type: {action_type}")


def _verify_action(
    action: ValidatedAction,
    target: Any,
    exec_result: dict[str, Any],
) -> dict[str, Any]:
    """Independently verify that the action's expected state change occurred.

    Returns a dict with 'verified' bool and details.
    Raises VerificationUnavailableError if observation API is unavailable.
    """
    action_type = action.action_type

    if action_type == "recommend_indicator_block":
        val = exec_result.get("indicator", "unknown")
        verified = target.is_indicator_blocked(val)
        return {"verified": verified, "indicator": val}

    elif action_type == "recommend_credential_reset":
        user = exec_result.get("user", "unknown")
        verified = target.is_credential_revoked(user)
        return {"verified": verified, "user": user}

    elif action_type == "recommend_endpoint_isolation":
        endpoint_id = exec_result.get("endpoint_id", "unknown")
        verified = target.is_endpoint_isolated(endpoint_id)
        return {"verified": verified, "endpoint_id": endpoint_id}

    elif action_type == "tag_asset":
        asset_id = exec_result.get("asset_id", "unknown")
        tag = exec_result.get("tag", "tagged")
        verified = target.has_tag(asset_id, tag)
        return {"verified": verified, "asset_id": asset_id, "tag": tag}

    elif action_type == "open_ticket":
        ticket_id = exec_result.get("ticket_id", "")
        verified = target.ticket_exists(ticket_id)
        return {"verified": verified, "ticket_id": ticket_id}

    elif action_type == "notify_analyst":
        msg = exec_result.get("message", "")
        verified = target.alert_logged(msg)
        return {"verified": verified, "message": msg}

    elif action_type == "monitor_indicator":
        val = exec_result.get("indicator", "unknown")
        verified = target.is_on_watchlist(val)
        return {"verified": verified, "indicator": val}

    elif action_type in ("no_action_recommended", "enrich_investigation"):
        verified = target.verify()
        return {"verified": verified}

    else:
        raise ValueError(f"Unknown action type for verification: {action_type}")


def _determine_status(
    exec_result: dict[str, Any],
    verify_result: dict[str, Any],
) -> str:
    """Determine per-action status from execution and verification results."""
    if not exec_result.get("success", False):
        return "FAILED"
    if verify_result.get("verified", False):
        return "EXECUTED_VERIFIED"
    return "VERIFICATION_MISMATCH"


# ── ExecutionResult builder ──────────────────────────────────────────


def build_execution_result(
    investigation_id: str,
    auth: ExecutionAuthorization,
    plan: ResponsePlan,
    decision: str,
    action_results: list[ActionExecutionResult],
    denial_reason: str = "",
) -> ExecutionResult:
    """Build a stamped, hash-sealed ExecutionResult."""
    now_str = datetime.now(timezone.utc).isoformat()

    # Build the dict first, then compute execution_hash over it
    result_data = {
        "execution_id": str(uuid.uuid4()),
        "authorization_id": auth.authorization_id,
        "approval_id": auth.approval_id,
        "plan_id": plan.plan_id,
        "content_hash": plan.content_hash,
        "investigation_id": investigation_id,
        "decision": decision,
        "denial_reason": denial_reason,
        "action_results": [a.model_dump() for a in action_results],
        "executed_at": now_str,
        "completed_at": now_str,
        "schema_version": "9.0",
    }

    execution_hash = canonical_hash_excluding(result_data, {"execution_hash"})
    result_data["execution_hash"] = execution_hash

    return ExecutionResult(**result_data)


# ── Failed execution result builder (F8/EX5) ────────────────────────


def build_failed_execution_result(
    investigation_id: str,
    auth: ExecutionAuthorization,
    plan: ResponsePlan,
    error: str,
    action_results: list[ActionExecutionResult] | None = None,
) -> ExecutionResult:
    """Build an execution failure result, strictly preserving prior action outcomes.

    - Preserves already accumulated action_results from actions executed before failure.
    - If action_results contains >= 1 EXECUTED_VERIFIED, decision is PARTIALLY_EXECUTED.
    - If action_results contains 0 EXECUTED_VERIFIED, decision is EXECUTION_FAILED.
    - Any remaining uncompleted actions are appended as NOT_ATTEMPTED.
    - Guarantees truthful accounting under unexpected exceptions (EX5).
    """
    accumulated = list(action_results or [])
    completed_indices = {a.action_index for a in accumulated}

    for action in plan.actions:
        if action.action_index not in completed_indices:
            accumulated.append(
                ActionExecutionResult(
                    action_index=action.action_index,
                    action_type=action.action_type,
                    status="NOT_ATTEMPTED",
                    executor_result=None,
                    verification_result=None,
                    error=None,
                )
            )

    accumulated.sort(key=lambda a: a.action_index)

    verified_count = sum(
        1 for a in accumulated if a.status == "EXECUTED_VERIFIED"
    )
    decision = "PARTIALLY_EXECUTED" if verified_count > 0 else "EXECUTION_FAILED"

    return build_execution_result(
        investigation_id=investigation_id,
        auth=auth,
        plan=plan,
        decision=decision,
        denial_reason=error,
        action_results=accumulated,
    )


# ── Worker execution loop (Stages B–C) ───────────────────────────────


def execute_authorized_plan(
    auth: ExecutionAuthorization,
    plan: ResponsePlan,
    investigation_id: str,
    targets: dict[str, Any] | None = None,
) -> ExecutionResult:
    """Execute a validated, authorized plan against mock target systems.

    Stage B: Validates worker-level authorization binding (F5, F9).
    Stage C: Sequential action dispatch with independent verification.

    Args:
        auth: ExecutionAuthorization token from atomic consumption.
        plan: The ResponsePlan to execute.
        investigation_id: Investigation context ID.
        targets: Optional dict mapping action_type → mock target instance.
                 Defaults to fresh mock instances if not provided.

    Returns:
        ExecutionResult with truthful per-action accounting.
    """
    if targets is None:
        targets = _default_targets()

    # ── STAGE B: WORKER CONTENT-HASHING VALIDATION (F5, F9) ───
    recomputed_hash = compute_plan_content_hash(plan)
    if (
        auth.plan_id != plan.plan_id
        or auth.content_hash != plan.content_hash
        or auth.content_hash != recomputed_hash  # F9: Independent content proof
        or auth.authorized_actions_count != len(plan.actions)
    ):
        return build_failed_execution_result(
            investigation_id=investigation_id,
            auth=auth,
            plan=plan,
            error="AUTHORIZATION_PLAN_HASH_MISMATCH",
            action_results=[],
        )

    # ── STAGE C: ACTION DISPATCH LOOP (F8) ────────────────────
    action_results: list[ActionExecutionResult] = []
    halted = False

    for action in plan.actions:
        if halted:
            action_results.append(
                ActionExecutionResult(
                    action_index=action.action_index,
                    action_type=action.action_type,
                    status="NOT_ATTEMPTED",
                    executor_result=None,
                    verification_result=None,
                    error=None,
                )
            )
            continue

        # Execute and verify within localized try-catch so exceptions
        # preserve already-known action outcomes (F8).
        try:
            target = targets.get(action.action_type)
            if target is None:
                raise ValueError(f"No target for action type: {action.action_type}")

            exec_result = _dispatch_action(action, target)
            try:
                verify_result = _verify_action(action, target, exec_result)
            except VerificationUnavailableError as ve:
                status = "VERIFICATION_UNAVAILABLE"
                action_results.append(
                    ActionExecutionResult(
                        action_index=action.action_index,
                        action_type=action.action_type,
                        status=status,
                        executor_result=exec_result,
                        verification_result=None,
                        error=str(ve),
                    )
                )
                halted = True
                continue

            status = _determine_status(exec_result, verify_result)
            error_msg = None
        except VerificationUnavailableError:
            raise  # Should not reach here but safety re-raise
        except Exception as e:
            status = "FAILED"
            exec_result = None
            verify_result = None
            error_msg = (
                f"ACTION_DISPATCH_EXCEPTION: {type(e).__name__}: {str(e)}"
            )

        action_results.append(
            ActionExecutionResult(
                action_index=action.action_index,
                action_type=action.action_type,
                status=status,
                executor_result=exec_result,
                verification_result=verify_result,
                error=error_msg,
            )
        )

        # Halt immediately on any failure, mismatch, or unavailable (OD7, F1)
        if status in ("FAILED", "VERIFICATION_MISMATCH", "VERIFICATION_UNAVAILABLE"):
            halted = True

    # ── EXHAUSTIVE DECISION TAXONOMY (F12) ────────────────────
    verified_count = sum(
        1 for a in action_results if a.status == "EXECUTED_VERIFIED"
    )

    if verified_count == len(plan.actions):
        decision = "EXECUTED"
    elif verified_count > 0:
        decision = "PARTIALLY_EXECUTED"
    else:
        decision = "EXECUTION_FAILED"

    return build_execution_result(
        investigation_id=investigation_id,
        auth=auth,
        plan=plan,
        decision=decision,
        action_results=action_results,
    )
