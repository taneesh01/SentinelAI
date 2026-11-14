"""
Phase 9 execution engine tests — Slice 4.

Covers:
  - compute_plan_content_hash correctness
  - Authorization binding mismatches (plan_id, content_hash, recomputed hash, action count)
  - No dispatch on any pre-dispatch validation failure
  - Successful sequential execution → EXECUTED
  - Halt-on-first-failure → EXECUTION_FAILED / PARTIALLY_EXECUTED
  - False-success detection → VERIFICATION_MISMATCH
  - Verification-unavailable → VERIFICATION_UNAVAILABLE
  - Unexpected exception preserving earlier verified results (EX5)
  - Correct NOT_ATTEMPTED records
  - Decision taxonomy (zero, some, all verified)
  - Complete action-result accounting for every action in the plan

No LLM, no consumption, no SQLite, no graph.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import pytest

from backend.app.execution.engine import (
    build_execution_result,
    build_failed_execution_result,
    compute_plan_content_hash,
    execute_authorized_plan,
)
from backend.app.execution.mock_targets import (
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
from backend.app.policy.canonicalize import canonical_hash_excluding
from backend.app.response.schemas import (
    RawPlannerOutputRef,
    ResponsePlan,
    ValidatedAction,
)


# ── Helper factories ─────────────────────────────────────────────────

NOW_STR = datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc).isoformat()
FAR_FUTURE = "2099-12-31T23:59:59+00:00"

_RAW_REF = RawPlannerOutputRef(
    storage_uri=None,
    content_sha256="sha256:deadbeef",
    planner_model_id="llama3.1:8b",
    planner_model_version="1.0",
    invocation_timestamp=NOW_STR,
)


def _make_action(
    index: int = 0,
    action_type: str = "notify_analyst",
    targets: list[str] | None = None,
    rationale: str = "test rationale",
) -> ValidatedAction:
    return ValidatedAction(
        action_index=index,
        action_type=action_type,
        action_class="REVERSIBLE_LOW",
        target_namespace="NONE",
        targets=targets or [],
        indicator_type=None,
        rationale=rationale,
        priority="low",
        evidence_binding=[],
        conflict_status={"stale_data": False, "conflicting_plan": False},
        validation_decision="VALIDATED",
        blocking_rules=[],
    )


def _make_plan(
    actions: list[ValidatedAction] | None = None,
    plan_id: str = "plan-1",
    valid_until: str = FAR_FUTURE,
) -> ResponsePlan:
    if actions is None:
        actions = [_make_action(0)]

    # Build plan WITHOUT content_hash first, compute it, then rebuild
    plan_data = {
        "plan_id": plan_id,
        "investigation_id": "inv-1",
        "schema_version": "7.0",
        "created_at": NOW_STR,
        "valid_until": valid_until,
        "risk_score": 0.3,
        "risk_level": "low",
        "degraded": False,
        "conflict_detected": False,
        "actions": [a.model_dump() for a in actions],
        "risk_assessment_hash": "sha256:riskhash",
        "evidence_set_id": "sha256:evidencehash",
        "inventory_snapshot_id": None,
        "policy_version": "dev-1.0",
        "policy_config_hash": "sha256:policyhash",
        "validator_config_version": "7.0.0",
        "overall_decision": "VALIDATED",
        "plan_blocking_rules": [],
        "raw_planner_output_ref": _RAW_REF.model_dump(),
    }
    content_hash = canonical_hash_excluding(
        {**plan_data, "content_hash": "placeholder"},
        {"content_hash", "raw_planner_output_ref"},
    )
    plan_data["content_hash"] = content_hash
    return ResponsePlan(**plan_data)


def _make_auth(
    plan: ResponsePlan,
    plan_id_override: str | None = None,
    content_hash_override: str | None = None,
    actions_count_override: int | None = None,
) -> ExecutionAuthorization:
    return ExecutionAuthorization(
        authorization_id="auth-uuid-1",
        approval_id="approval-1",
        plan_id=plan_id_override or plan.plan_id,
        content_hash=content_hash_override or plan.content_hash,
        investigation_id="inv-1",
        consumed_at=NOW_STR,
        authorized_actions_count=(
            actions_count_override
            if actions_count_override is not None
            else len(plan.actions)
        ),
    )


# ═══════════════════════════════════════════════════════════════════════
# compute_plan_content_hash Tests
# ═══════════════════════════════════════════════════════════════════════


class TestComputePlanContentHash:
    def test_matches_plan_content_hash(self):
        plan = _make_plan()
        assert compute_plan_content_hash(plan) == plan.content_hash

    def test_excludes_content_hash_and_raw_ref(self):
        """Changing raw_planner_output_ref should not change the hash."""
        plan1 = _make_plan()
        # Build plan2 with different raw ref but same content
        plan2_data = plan1.model_dump()
        plan2_data["raw_planner_output_ref"]["content_sha256"] = "sha256:different"
        plan2 = ResponsePlan(**plan2_data)
        assert compute_plan_content_hash(plan1) == compute_plan_content_hash(plan2)

    def test_differs_on_action_change(self):
        plan1 = _make_plan([_make_action(0, rationale="original")])
        plan2 = _make_plan([_make_action(0, rationale="modified")])
        assert compute_plan_content_hash(plan1) != compute_plan_content_hash(plan2)


# ═══════════════════════════════════════════════════════════════════════
# Authorization Binding Mismatch Tests (Stage B)
# ═══════════════════════════════════════════════════════════════════════


class TestAuthorizationBindingMismatch:
    def test_plan_id_mismatch(self):
        plan = _make_plan()
        auth = _make_auth(plan, plan_id_override="wrong-plan-id")
        result = execute_authorized_plan(auth, plan, "inv-1")
        assert result.decision == "EXECUTION_FAILED"
        assert result.denial_reason == "AUTHORIZATION_PLAN_HASH_MISMATCH"
        # All actions NOT_ATTEMPTED
        for ar in result.action_results:
            assert ar.status == "NOT_ATTEMPTED"

    def test_content_hash_mismatch(self):
        plan = _make_plan()
        auth = _make_auth(plan, content_hash_override="sha256:wrong")
        result = execute_authorized_plan(auth, plan, "inv-1")
        assert result.decision == "EXECUTION_FAILED"
        assert result.denial_reason == "AUTHORIZATION_PLAN_HASH_MISMATCH"

    def test_action_count_mismatch(self):
        plan = _make_plan([_make_action(0), _make_action(1)])
        auth = _make_auth(plan, actions_count_override=99)
        result = execute_authorized_plan(auth, plan, "inv-1")
        assert result.decision == "EXECUTION_FAILED"
        assert result.denial_reason == "AUTHORIZATION_PLAN_HASH_MISMATCH"

    def test_no_dispatch_on_binding_failure(self):
        """Verify targets are NOT invoked when binding fails."""
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="msg1"),
        ])
        auth = _make_auth(plan, plan_id_override="wrong")
        notif = MockNotification()
        targets = {"notify_analyst": notif}

        execute_authorized_plan(auth, plan, "inv-1", targets=targets)
        # Notification should NOT have been sent
        assert notif.alert_logged("msg1") is False


# ═══════════════════════════════════════════════════════════════════════
# Successful Sequential Execution Tests
# ═══════════════════════════════════════════════════════════════════════


class TestSuccessfulExecution:
    def test_single_action_executed(self):
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="alert1"),
        ])
        auth = _make_auth(plan)
        result = execute_authorized_plan(auth, plan, "inv-1")

        assert result.decision == "EXECUTED"
        assert len(result.action_results) == 1
        assert result.action_results[0].status == "EXECUTED_VERIFIED"
        assert result.action_results[0].action_type == "notify_analyst"

    def test_multiple_actions_all_verified(self):
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="msg1"),
            _make_action(1, action_type="monitor_indicator", targets=["evil.com"]),
        ])
        auth = _make_auth(plan)
        notif = MockNotification()
        wl = MockWatchlist()
        targets = {"notify_analyst": notif, "monitor_indicator": wl}

        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)

        assert result.decision == "EXECUTED"
        assert len(result.action_results) == 2
        assert result.action_results[0].status == "EXECUTED_VERIFIED"
        assert result.action_results[1].status == "EXECUTED_VERIFIED"

    def test_noop_action_verified(self):
        plan = _make_plan([
            _make_action(0, action_type="no_action_recommended"),
        ])
        auth = _make_auth(plan)
        result = execute_authorized_plan(auth, plan, "inv-1")

        assert result.decision == "EXECUTED"
        assert result.action_results[0].status == "EXECUTED_VERIFIED"

    def test_enrich_investigation_verified(self):
        plan = _make_plan([
            _make_action(0, action_type="enrich_investigation"),
        ])
        auth = _make_auth(plan)
        result = execute_authorized_plan(auth, plan, "inv-1")

        assert result.decision == "EXECUTED"
        assert result.action_results[0].status == "EXECUTED_VERIFIED"

    def test_all_nine_action_types(self):
        """Every action type can execute and verify successfully."""
        actions = [
            _make_action(0, action_type="no_action_recommended"),
            _make_action(1, action_type="monitor_indicator", targets=["1.2.3.4"]),
            _make_action(2, action_type="enrich_investigation"),
            _make_action(3, action_type="notify_analyst", rationale="alert"),
            _make_action(4, action_type="open_ticket", rationale="ticket data"),
            _make_action(5, action_type="tag_asset", targets=["host-1", "compromised"]),
            _make_action(6, action_type="recommend_credential_reset", targets=["alice"]),
            _make_action(7, action_type="recommend_indicator_block", targets=["evil.com"]),
            _make_action(8, action_type="recommend_endpoint_isolation", targets=["ep-1"]),
        ]
        plan = _make_plan(actions)
        auth = _make_auth(plan)

        result = execute_authorized_plan(auth, plan, "inv-1")
        assert result.decision == "EXECUTED"
        assert len(result.action_results) == 9
        for ar in result.action_results:
            assert ar.status == "EXECUTED_VERIFIED", f"Action {ar.action_index} ({ar.action_type}) not verified"

    def test_result_fields_populated(self):
        plan = _make_plan([_make_action(0, action_type="notify_analyst", rationale="msg")])
        auth = _make_auth(plan)
        result = execute_authorized_plan(auth, plan, "inv-1")

        assert isinstance(result, ExecutionResult)
        assert result.authorization_id == auth.authorization_id
        assert result.approval_id == auth.approval_id
        assert result.plan_id == plan.plan_id
        assert result.content_hash == plan.content_hash
        assert result.investigation_id == "inv-1"
        assert result.schema_version == "9.0"
        assert result.execution_hash != ""
        assert result.denial_reason == ""


# ═══════════════════════════════════════════════════════════════════════
# Halt-on-First-Failure Tests (OD7)
# ═══════════════════════════════════════════════════════════════════════


class TestHaltOnFailure:
    def test_first_action_fails_execution_failed(self):
        """EX4: Action 0 fails → EXECUTION_FAILED."""
        plan = _make_plan([
            _make_action(0, action_type="recommend_indicator_block", targets=["bad.com"]),
            _make_action(1, action_type="notify_analyst", rationale="msg"),
        ])
        auth = _make_auth(plan)
        fw = MockFirewall()
        fw.set_false_success(True)  # Claims success but doesn't mutate → mismatch
        targets = {
            "recommend_indicator_block": fw,
            "notify_analyst": MockNotification(),
        }

        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)
        assert result.decision == "EXECUTION_FAILED"
        assert result.action_results[0].status == "VERIFICATION_MISMATCH"
        assert result.action_results[1].status == "NOT_ATTEMPTED"

    def test_second_action_fails_partially_executed(self):
        """EX1-like: Action 0 succeeds, Action 1 fails → PARTIALLY_EXECUTED."""
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="msg1"),
            _make_action(1, action_type="recommend_indicator_block", targets=["bad.com"]),
            _make_action(2, action_type="notify_analyst", rationale="msg2"),
        ])
        auth = _make_auth(plan)
        notif = MockNotification()
        fw = MockFirewall()
        fw.set_false_success(True)  # Action 1 → VERIFICATION_MISMATCH
        targets = {
            "notify_analyst": notif,
            "recommend_indicator_block": fw,
        }

        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)
        assert result.decision == "PARTIALLY_EXECUTED"
        assert result.action_results[0].status == "EXECUTED_VERIFIED"
        assert result.action_results[1].status == "VERIFICATION_MISMATCH"
        assert result.action_results[2].status == "NOT_ATTEMPTED"


# ═══════════════════════════════════════════════════════════════════════
# False-Success Detection (ET6 / P9-I8)
# ═══════════════════════════════════════════════════════════════════════


class TestFalseSuccessDetection:
    def test_false_success_produces_verification_mismatch(self):
        """EX2: Mutator claims success but state unchanged → VERIFICATION_MISMATCH."""
        plan = _make_plan([
            _make_action(0, action_type="recommend_credential_reset", targets=["bob"]),
        ])
        auth = _make_auth(plan)
        iam = MockIAM()
        iam.set_false_success(True)
        targets = {"recommend_credential_reset": iam}

        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)
        assert result.decision == "EXECUTION_FAILED"
        assert result.action_results[0].status == "VERIFICATION_MISMATCH"

    def test_false_success_after_verified_action(self):
        """EX2: Action 0 verified, Action 1 false success → PARTIALLY_EXECUTED."""
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="alert1"),
            _make_action(1, action_type="recommend_credential_reset", targets=["bob"]),
            _make_action(2, action_type="notify_analyst", rationale="alert2"),
        ])
        auth = _make_auth(plan)
        notif = MockNotification()
        iam = MockIAM()
        iam.set_false_success(True)
        targets = {"notify_analyst": notif, "recommend_credential_reset": iam}

        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)
        assert result.decision == "PARTIALLY_EXECUTED"
        assert result.action_results[0].status == "EXECUTED_VERIFIED"
        assert result.action_results[1].status == "VERIFICATION_MISMATCH"
        assert result.action_results[2].status == "NOT_ATTEMPTED"


# ═══════════════════════════════════════════════════════════════════════
# Verification-Unavailable Tests (ET7 / P9-I9)
# ═══════════════════════════════════════════════════════════════════════


class TestVerificationUnavailable:
    def test_verification_unavailable_single_action(self):
        """EX3-like: Verification unavailable → halt."""
        plan = _make_plan([
            _make_action(0, action_type="recommend_indicator_block", targets=["evil.com"]),
        ])
        auth = _make_auth(plan)
        fw = MockFirewall()
        fw.set_verification_unavailable(True)
        targets = {"recommend_indicator_block": fw}

        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)
        assert result.decision == "EXECUTION_FAILED"
        assert result.action_results[0].status == "VERIFICATION_UNAVAILABLE"

    def test_verification_unavailable_after_verified(self):
        """EX3: Action 0 verified, Action 1 verification unavailable → PARTIALLY_EXECUTED."""
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="alert"),
            _make_action(1, action_type="recommend_indicator_block", targets=["evil.com"]),
            _make_action(2, action_type="notify_analyst", rationale="msg"),
        ])
        auth = _make_auth(plan)
        notif = MockNotification()
        fw = MockFirewall()
        fw.set_verification_unavailable(True)
        targets = {"notify_analyst": notif, "recommend_indicator_block": fw}

        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)
        assert result.decision == "PARTIALLY_EXECUTED"
        assert result.action_results[0].status == "EXECUTED_VERIFIED"
        assert result.action_results[1].status == "VERIFICATION_UNAVAILABLE"
        assert result.action_results[2].status == "NOT_ATTEMPTED"

    def test_verification_unavailable_executor_result_preserved(self):
        """Executor result is preserved even when verification fails."""
        plan = _make_plan([
            _make_action(0, action_type="recommend_indicator_block", targets=["1.2.3.4"]),
        ])
        auth = _make_auth(plan)
        fw = MockFirewall()
        fw.set_verification_unavailable(True)
        targets = {"recommend_indicator_block": fw}

        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)
        ar = result.action_results[0]
        assert ar.executor_result is not None
        assert ar.executor_result.get("success") is True
        assert ar.verification_result is None
        assert ar.error is not None


# ═══════════════════════════════════════════════════════════════════════
# Unexpected Exception Preserving Earlier Results (EX5 / F8 / P9-I13)
# ═══════════════════════════════════════════════════════════════════════


class _ExplodingTarget:
    """A mock target that raises on dispatch for testing EX5."""

    def send_alert(self, msg: str) -> bool:
        raise RuntimeError("Unexpected target explosion")

    def alert_logged(self, msg: str) -> bool:
        return False


class TestUnexpectedExceptionPreservation:
    def test_ex5_exception_preserves_earlier_verified(self):
        """EX5: Action 0 verified, Action 1 exception → PARTIALLY_EXECUTED.

        The exception during Action 1 dispatch must not erase Action 0's
        EXECUTED_VERIFIED result, and must not produce EXECUTION_DENIED.
        """
        plan = _make_plan([
            _make_action(0, action_type="monitor_indicator", targets=["evil.com"]),
            _make_action(1, action_type="notify_analyst", rationale="boom"),
            _make_action(2, action_type="monitor_indicator", targets=["bad.com"]),
        ])
        auth = _make_auth(plan)
        wl = MockWatchlist()
        targets = {
            "monitor_indicator": wl,
            "notify_analyst": _ExplodingTarget(),
        }

        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)

        assert result.decision == "PARTIALLY_EXECUTED"
        assert result.action_results[0].status == "EXECUTED_VERIFIED"
        assert result.action_results[1].status == "FAILED"
        assert "ACTION_DISPATCH_EXCEPTION" in result.action_results[1].error
        assert "RuntimeError" in result.action_results[1].error
        assert result.action_results[2].status == "NOT_ATTEMPTED"

    def test_ex5_never_produces_execution_denied(self):
        """Post-dispatch exception must NEVER produce EXECUTION_DENIED."""
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="boom"),
        ])
        auth = _make_auth(plan)
        targets = {"notify_analyst": _ExplodingTarget()}

        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)

        assert result.decision != "EXECUTION_DENIED"
        assert result.decision == "EXECUTION_FAILED"

    def test_first_action_exception_execution_failed(self):
        """EX4: Exception at Action 0 → EXECUTION_FAILED (0 verified)."""
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="crash"),
            _make_action(1, action_type="monitor_indicator", targets=["x"]),
        ])
        auth = _make_auth(plan)
        targets = {
            "notify_analyst": _ExplodingTarget(),
            "monitor_indicator": MockWatchlist(),
        }

        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)
        assert result.decision == "EXECUTION_FAILED"
        assert result.action_results[0].status == "FAILED"
        assert result.action_results[1].status == "NOT_ATTEMPTED"


# ═══════════════════════════════════════════════════════════════════════
# NOT_ATTEMPTED Accounting
# ═══════════════════════════════════════════════════════════════════════


class TestNotAttemptedAccounting:
    def test_all_actions_after_failure_are_not_attempted(self):
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="msg1"),
            _make_action(1, action_type="notify_analyst", rationale="crash"),
            _make_action(2, action_type="monitor_indicator", targets=["a"]),
            _make_action(3, action_type="monitor_indicator", targets=["b"]),
        ])
        auth = _make_auth(plan)
        notif = MockNotification()
        targets = {
            "notify_analyst": _ExplodingTarget(),
            "monitor_indicator": MockWatchlist(),
        }
        # Override: first action uses real notif, second uses exploding
        # For simplicity, since both use same key, use the exploding one
        # Action 0 will explode → all remaining NOT_ATTEMPTED
        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)

        assert result.action_results[0].status == "FAILED"
        assert result.action_results[1].status == "NOT_ATTEMPTED"
        assert result.action_results[2].status == "NOT_ATTEMPTED"
        assert result.action_results[3].status == "NOT_ATTEMPTED"

    def test_every_action_in_plan_has_result(self):
        """Every action in plan.actions must have a corresponding result."""
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="msg"),
            _make_action(1, action_type="monitor_indicator", targets=["x"]),
            _make_action(2, action_type="no_action_recommended"),
        ])
        auth = _make_auth(plan)

        result = execute_authorized_plan(auth, plan, "inv-1")
        assert len(result.action_results) == 3
        result_indices = {ar.action_index for ar in result.action_results}
        assert result_indices == {0, 1, 2}


# ═══════════════════════════════════════════════════════════════════════
# Decision Taxonomy (F12)
# ═══════════════════════════════════════════════════════════════════════


class TestDecisionTaxonomy:
    def test_all_verified_is_executed(self):
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="msg"),
        ])
        auth = _make_auth(plan)
        result = execute_authorized_plan(auth, plan, "inv-1")
        assert result.decision == "EXECUTED"

    def test_zero_verified_is_execution_failed(self):
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="crash"),
        ])
        auth = _make_auth(plan)
        targets = {"notify_analyst": _ExplodingTarget()}
        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)
        assert result.decision == "EXECUTION_FAILED"

    def test_some_verified_is_partially_executed(self):
        plan = _make_plan([
            _make_action(0, action_type="monitor_indicator", targets=["evil.com"]),
            _make_action(1, action_type="notify_analyst", rationale="crash"),
        ])
        auth = _make_auth(plan)
        targets = {
            "monitor_indicator": MockWatchlist(),
            "notify_analyst": _ExplodingTarget(),
        }
        result = execute_authorized_plan(auth, plan, "inv-1", targets=targets)
        assert result.decision == "PARTIALLY_EXECUTED"

    def test_binding_mismatch_is_execution_failed(self):
        """Stage B binding failure → EXECUTION_FAILED (not EXECUTION_DENIED)."""
        plan = _make_plan()
        auth = _make_auth(plan, plan_id_override="wrong")
        result = execute_authorized_plan(auth, plan, "inv-1")
        assert result.decision == "EXECUTION_FAILED"


# ═══════════════════════════════════════════════════════════════════════
# build_failed_execution_result Tests
# ═══════════════════════════════════════════════════════════════════════


class TestBuildFailedExecutionResult:
    def test_preserves_prior_action_results(self):
        plan = _make_plan([
            _make_action(0, action_type="notify_analyst", rationale="msg"),
            _make_action(1, action_type="monitor_indicator", targets=["x"]),
            _make_action(2, action_type="no_action_recommended"),
        ])
        auth = _make_auth(plan)

        # Simulate: action 0 verified, then crash
        prior = [
            ActionExecutionResult(
                action_index=0,
                action_type="notify_analyst",
                status="EXECUTED_VERIFIED",
                executor_result={"success": True},
                verification_result={"verified": True},
                error=None,
            ),
        ]

        result = build_failed_execution_result(
            investigation_id="inv-1",
            auth=auth,
            plan=plan,
            error="UNEXPECTED_POST_CONSUMPTION_EXCEPTION",
            action_results=prior,
        )

        assert result.decision == "PARTIALLY_EXECUTED"
        assert len(result.action_results) == 3
        assert result.action_results[0].status == "EXECUTED_VERIFIED"
        assert result.action_results[1].status == "NOT_ATTEMPTED"
        assert result.action_results[2].status == "NOT_ATTEMPTED"

    def test_no_verified_is_execution_failed(self):
        plan = _make_plan([_make_action(0), _make_action(1)])
        auth = _make_auth(plan)

        result = build_failed_execution_result(
            investigation_id="inv-1",
            auth=auth,
            plan=plan,
            error="SOME_ERROR",
            action_results=[],
        )

        assert result.decision == "EXECUTION_FAILED"
        assert len(result.action_results) == 2
        for ar in result.action_results:
            assert ar.status == "NOT_ATTEMPTED"

    def test_none_action_results_treated_as_empty(self):
        plan = _make_plan([_make_action(0)])
        auth = _make_auth(plan)

        result = build_failed_execution_result(
            investigation_id="inv-1",
            auth=auth,
            plan=plan,
            error="ERROR",
            action_results=None,
        )

        assert result.decision == "EXECUTION_FAILED"
        assert len(result.action_results) == 1
        assert result.action_results[0].status == "NOT_ATTEMPTED"


# ═══════════════════════════════════════════════════════════════════════
# ExecutionResult Hash Integrity
# ═══════════════════════════════════════════════════════════════════════


class TestExecutionResultHash:
    def test_execution_hash_is_recomputable(self):
        plan = _make_plan([_make_action(0, action_type="notify_analyst", rationale="msg")])
        auth = _make_auth(plan)
        result = execute_authorized_plan(auth, plan, "inv-1")

        recomputed = canonical_hash_excluding(
            result.model_dump(), {"execution_hash"}
        )
        assert result.execution_hash == recomputed

    def test_execution_hash_non_empty(self):
        plan = _make_plan()
        auth = _make_auth(plan)
        result = execute_authorized_plan(auth, plan, "inv-1")
        assert result.execution_hash != ""
        assert result.execution_hash.startswith("sha256:")
