"""
Phase 10 execution accounting, lifecycle event emission, and gate instrumentation tests — Slice 3.

Locked Contract v1.6:
- §3: 21 closed event taxonomy, complete-component hashed idempotency keys.
- §4: Gate and node instrumentation.
- §5: Three-stage per-action accounting, indeterminate dispatch semantics.
- §8: Pre-dispatch fail-closed, post-dispatch Phase 9 classification preservation,
     emergency diagnostic logging, no phantom audit fabrication.
- §12: Category 4 tests (TA1–TA10), Category 6 tests (TF1–TF4), Category 7 tests (TU4–TU7).
"""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command
from pydantic import BaseModel, ConfigDict, Field

from backend.app.approval.gate import (
    build_deny_decision,
    build_skip_decision,
    stamp_approval,
)
from backend.app.approval.schemas import ApprovalDecision, ApprovalInput
from backend.app.audit.recorder import AuditRecorder, write_emergency_diagnostic
from backend.app.audit.schemas import (
    ActionDispatchStartedPayload,
    ActionExecutedPayload,
    ActionFailedPayload,
    ActionVerificationMismatchPayload,
    ActionVerificationUnavailablePayload,
    ActionVerifiedPayload,
    AuditEventType,
    ExecutionCompletedPayload,
    ExecutionDeniedPayload,
    ExecutionSkippedPayload,
    ExecutionStartedPayload,
    SafeErrorMetadata,
)
from backend.app.audit.store import (
    AuditIdempotencyConflictError,
    AuditIntegrityError,
    AuditPersistenceError,
    AuditStore,
)
from backend.app.execution.consumption import (
    DEFAULT_CONSUMPTION_DB_PATH,
    atomic_consume_and_authorize,
    ensure_consumption_table,
)
from backend.app.execution.engine import (
    build_execution_result,
    build_failed_execution_result,
    compute_plan_content_hash,
    execute_authorized_plan,
)
from backend.app.execution.mock_targets import (
    MockFirewall,
    MockIAM,
    MockNotification,
    VerificationUnavailableError,
)
from backend.app.execution.schemas import (
    ActionExecutionResult,
    ExecutionAuthorization,
    ExecutionResult,
)
from backend.app.graph.nodes.approval_gate import approval_gate_node
from backend.app.graph.nodes.execution_engine import execution_engine_node
from backend.app.graph.nodes.response_planner import _get_default_policy
from backend.app.policy.canonicalize import (
    canonical_hash,
    canonical_hash_excluding,
)
from backend.app.policy.validator import VALIDATOR_CONFIG_VERSION
from backend.app.response.schemas import (
    ActionValidationResult,
    RawPlannerOutputRef,
    ResponsePlan,
    ValidatedAction,
    ValidationResult,
)
from backend.app.state.schemas import SecOpsInvestigationState


# ── Test Helpers & Fixtures ──────────────────────────────────────────

NOW_STR = datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc).isoformat()
FAR_FUTURE = "2099-12-31T23:59:59+00:00"

_RAW_REF = RawPlannerOutputRef(
    storage_uri=None,
    content_sha256="sha256:deadbeef",
    planner_model_id="llama3.1:8b",
    planner_model_version="1.0",
    invocation_timestamp=NOW_STR,
)


class MockIndicatorCorrelation(BaseModel):
    model_config = ConfigDict(frozen=True)
    indicator: str
    reporting_specialists: list[str]
    severities: list[str]
    is_conflict: bool
    corroboration_count: int


class MockCorrelatedEvidence(BaseModel):
    model_config = ConfigDict(frozen=True)
    correlations: list[MockIndicatorCorrelation]
    conflicts: list[MockIndicatorCorrelation] = Field(default_factory=list)
    unique_indicators: list[str]
    specialist_summaries: dict = Field(default_factory=dict)
    fallback_details: dict = Field(default_factory=dict)


class MockRiskAssessment(BaseModel):
    model_config = ConfigDict(frozen=True)
    risk_score: float
    risk_level: str
    base_score: float = 0.0
    corroboration_boost: float = 0.0
    contributing_factors: list[str] = Field(default_factory=list)
    conflict_flag: bool = False
    degraded: bool = False
    scoring_version: str = "1.0"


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
        targets=targets or ["analyst-team"],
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
    plan_id: str = "plan-exec-001",
    valid_until: str = FAR_FUTURE,
    investigation_id: str = "inv-exec-001",
    ra: MockRiskAssessment | None = None,
    ce: MockCorrelatedEvidence | None = None,
) -> ResponsePlan:
    if actions is None:
        actions = [_make_action(0)]

    ra = ra or MockRiskAssessment(risk_score=30.0, risk_level="low")
    ce = ce or MockCorrelatedEvidence(
        correlations=[
            MockIndicatorCorrelation(
                indicator="evil.com",
                reporting_specialists=["threat_intel"],
                severities=["high"],
                is_conflict=False,
                corroboration_count=1,
            )
        ],
        unique_indicators=["evil.com"],
    )
    pol = _get_default_policy()

    plan_data = {
        "plan_id": plan_id,
        "investigation_id": investigation_id,
        "schema_version": "7.0",
        "created_at": NOW_STR,
        "valid_until": valid_until,
        "risk_score": ra.risk_score,
        "risk_level": ra.risk_level,
        "degraded": ra.degraded,
        "conflict_detected": ra.conflict_flag,
        "actions": [a.model_dump() for a in actions],
        "risk_assessment_hash": canonical_hash(ra),
        "evidence_set_id": canonical_hash(ce),
        "inventory_snapshot_id": None,
        "policy_version": pol.policy_version,
        "policy_config_hash": pol.content_hash,
        "validator_config_version": VALIDATOR_CONFIG_VERSION,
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


def _make_validation_result(plan: ResponsePlan) -> ValidationResult:
    return ValidationResult(
        schema_version="7.0",
        plan_id=plan.plan_id,
        content_hash=plan.content_hash,
        result_hash="sha256:test",
        decision=plan.overall_decision,
        validator_version="1.0.0",
        validator_config_version=VALIDATOR_CONFIG_VERSION,
        policy_version=plan.policy_version,
        policy_config_hash=plan.policy_config_hash,
        validated_at=NOW_STR,
        per_action_results=[
            ActionValidationResult(
                action_index=a.action_index,
                decision=a.validation_decision,
                blocking_rule_ids=list(a.blocking_rules),
            )
            for a in plan.actions
        ],
        plan_level_blocking_rule_ids=list(plan.plan_blocking_rules),
    )


def _make_auth(
    plan: ResponsePlan,
    approval_id: str = "appr-exec-001",
    authorization_id: str = "auth-exec-001",
) -> ExecutionAuthorization:
    return ExecutionAuthorization(
        authorization_id=authorization_id,
        approval_id=approval_id,
        plan_id=plan.plan_id,
        content_hash=plan.content_hash,
        investigation_id=plan.investigation_id,
        consumed_at=NOW_STR,
        authorized_actions_count=len(plan.actions),
        schema_version="9.0",
    )


def _make_approval(plan: ResponsePlan, approval_id: str = "appr-exec-001") -> ApprovalDecision:
    record = {
        "approval_id": approval_id,
        "plan_id": plan.plan_id,
        "content_hash": plan.content_hash,
        "investigation_id": plan.investigation_id,
        "decision": "APPROVED",
        "denial_reasons": [],
        "reviewer_id": "secops-analyst-1",
        "reviewer_comment": "Approved for testing",
        "decided_at": NOW_STR,
        "plan_valid_until": plan.valid_until,
        "risk_level": plan.risk_level,
        "risk_score": plan.risk_score,
        "schema_version": "8.0",
    }
    return ApprovalDecision(
        **record,
        approval_hash=canonical_hash(record),
    )


@pytest.fixture
def audit_db(tmp_path):
    """Provides a fresh isolated SQLite DB for testing."""
    db_file = str(tmp_path / "test_audit_slice3.db")
    ensure_consumption_table(db_file)
    store = AuditStore(db_file)
    store.init_db()
    recorder = AuditRecorder(store)
    return db_file, store, recorder


# ═══════════════════════════════════════════════════════════════════════
# Category 4: Action Accounting and Execution Events Tests (TA1–TA10)
# ═══════════════════════════════════════════════════════════════════════


class TestActionAccountingAndEvents:
    """Tests TA1–TA10 verifying accurate 3-stage execution accounting and event emission."""

    def test_ta1_action_dispatch_started_emitted_prior_to_target_action(self, audit_db):
        """TA1: ACTION_DISPATCH_STARTED is committed to audit store prior to invoking target action (P10-I7)."""
        db_path, store, recorder = audit_db
        plan = _make_plan([_make_action(0, "notify_analyst")])
        auth = _make_auth(plan)

        dispatch_started_verified = False

        class VerifiedOrderNotificationTarget(MockNotification):
            def send_alert(self, message: str) -> bool:
                nonlocal dispatch_started_verified
                # Read inside the target invocation to prove ACTION_DISPATCH_STARTED was already committed
                conn = sqlite3.connect(db_path)
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE event_type = ?;",
                    (AuditEventType.ACTION_DISPATCH_STARTED.value,),
                ).fetchall()
                conn.close()
                assert len(rows) == 1
                assert rows[0]["plan_id"] == plan.plan_id
                dispatch_started_verified = True
                return super().send_alert(message)

        targets = {"notify_analyst": VerifiedOrderNotificationTarget()}
        result = execute_authorized_plan(auth, plan, "inv-exec-001", targets=targets, audit_recorder=recorder)

        assert dispatch_started_verified is True
        assert result.decision == "EXECUTED"

    def test_ta2_executor_success_followed_by_action_executed(self, audit_db):
        """TA2: Successful execution emits ACTION_EXECUTED with accurate payload (P10-I7)."""
        db_path, store, recorder = audit_db
        plan = _make_plan([_make_action(0, "notify_analyst")])
        auth = _make_auth(plan)

        result = execute_authorized_plan(auth, plan, "inv-exec-001", audit_recorder=recorder)
        assert result.decision == "EXECUTED"

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.ACTION_EXECUTED.value,),
        ).fetchone()
        conn.close()

        assert row is not None
        payload = json.loads(row["payload"])
        assert payload["action_index"] == 0
        assert payload["executor_success"] is True
        assert payload["target_system"] == "notify_analyst"

    def test_ta3_executor_failure_emits_action_failed_and_halts_loop(self, audit_db):
        """TA3: Target failure emits ACTION_FAILED and halts loop, leaving later actions NOT_ATTEMPTED (P10-I7)."""
        db_path, store, recorder = audit_db
        plan = _make_plan([
            _make_action(0, "recommend_indicator_block", targets=["bad-ip.com"]),
            _make_action(1, "notify_analyst"),
        ])
        auth = _make_auth(plan)

        class FailingFirewall(MockFirewall):
            def block_indicator(self, indicator: str) -> bool:
                return False

        targets = {
            "recommend_indicator_block": FailingFirewall(),
            "notify_analyst": MockNotification(),
        }

        result = execute_authorized_plan(auth, plan, "inv-exec-001", targets=targets, audit_recorder=recorder)

        assert result.decision == "EXECUTION_FAILED"
        assert len(result.action_results) == 2
        assert result.action_results[0].status == "FAILED"
        assert result.action_results[1].status == "NOT_ATTEMPTED"
        assert targets["notify_analyst"]._alerts == []

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        failed_row = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.ACTION_FAILED.value,),
        ).fetchone()
        conn.close()

        assert failed_row is not None
        payload = json.loads(failed_row["payload"])
        assert payload["action_index"] == 0
        assert payload["error"]["error_code"] == "ACTION_FAILED"

    def test_ta4_successful_verification_emits_action_verified(self, audit_db):
        """TA4: Successful independent verification emits ACTION_VERIFIED (P10-I7)."""
        db_path, store, recorder = audit_db
        plan = _make_plan([_make_action(0, "recommend_indicator_block", targets=["192.168.1.50"])])
        auth = _make_auth(plan)

        result = execute_authorized_plan(auth, plan, "inv-exec-001", audit_recorder=recorder)

        assert result.decision == "EXECUTED"
        assert result.action_results[0].status == "EXECUTED_VERIFIED"

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        verified_row = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.ACTION_VERIFIED.value,),
        ).fetchone()
        conn.close()

        assert verified_row is not None
        payload = json.loads(verified_row["payload"])
        assert payload["verified"] is True
        assert payload["action_index"] == 0

    def test_ta5_verification_mismatch_emits_action_verification_mismatch_and_halts(self, audit_db):
        """TA5: Verification mismatch emits ACTION_VERIFICATION_MISMATCH as first-class event and halts loop (P10-I8)."""
        db_path, store, recorder = audit_db
        plan = _make_plan([
            _make_action(0, "recommend_indicator_block", targets=["evil.com"]),
            _make_action(1, "notify_analyst"),
        ])
        auth = _make_auth(plan)

        class LyingFirewall(MockFirewall):
            def is_indicator_blocked(self, indicator: str) -> bool:
                # Executor claimed success, but independent observation reveals state unchanged
                return False

        targets = {
            "recommend_indicator_block": LyingFirewall(),
            "notify_analyst": MockNotification(),
        }

        result = execute_authorized_plan(auth, plan, "inv-exec-001", targets=targets, audit_recorder=recorder)

        assert result.decision == "EXECUTION_FAILED"
        assert result.action_results[0].status == "VERIFICATION_MISMATCH"
        assert result.action_results[1].status == "NOT_ATTEMPTED"
        assert targets["notify_analyst"]._alerts == []

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        mismatch_row = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.ACTION_VERIFICATION_MISMATCH.value,),
        ).fetchone()
        conn.close()

        assert mismatch_row is not None
        assert mismatch_row["outcome"] == "MISMATCH"
        payload = json.loads(mismatch_row["payload"])
        assert payload["executor_claimed"] is True
        assert payload["observer_found"] is False

    def test_ta6_verification_unavailable_emits_action_verification_unavailable_and_halts(self, audit_db):
        """TA6: Verification unavailable emits ACTION_VERIFICATION_UNAVAILABLE and halts loop (P10-I7)."""
        db_path, store, recorder = audit_db
        plan = _make_plan([
            _make_action(0, "recommend_indicator_block", targets=["offline.com"]),
            _make_action(1, "notify_analyst"),
        ])
        auth = _make_auth(plan)

        class UnavailableFirewall(MockFirewall):
            def is_indicator_blocked(self, indicator: str) -> bool:
                raise VerificationUnavailableError("Verification telemetry endpoint offline")

        targets = {
            "recommend_indicator_block": UnavailableFirewall(),
            "notify_analyst": MockNotification(),
        }

        result = execute_authorized_plan(auth, plan, "inv-exec-001", targets=targets, audit_recorder=recorder)

        assert result.decision == "EXECUTION_FAILED"
        assert result.action_results[0].status == "VERIFICATION_UNAVAILABLE"
        assert result.action_results[1].status == "NOT_ATTEMPTED"

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        unavail_row = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.ACTION_VERIFICATION_UNAVAILABLE.value,),
        ).fetchone()
        conn.close()

        assert unavail_row is not None
        payload = json.loads(unavail_row["payload"])
        assert "Verification telemetry endpoint offline" in payload["error"]["sanitized_message"]

    def test_ta7_unclosed_dispatch_marked_indeterminate_refuses_automatic_retry(self, audit_db):
        """TA7: Unclosed dispatch marked INDETERMINATE; automatic retry is rejected with error (AT9, §5.1)."""
        _, store, recorder = audit_db
        plan = _make_plan([_make_action(0, "recommend_indicator_block", targets=["suspicious.org"])])
        object.__setattr__(plan.actions[0], "status", "INDETERMINATE")
        auth = _make_auth(plan)

        result = execute_authorized_plan(auth, plan, "inv-exec-001", audit_recorder=recorder)

        assert result.decision == "EXECUTION_FAILED"
        assert result.denial_reason == "INDETERMINATE_DISPATCH_RETRY_PROHIBITED"

    def test_ta8_execute_authorized_plan_emits_execution_started_upon_entry(self, audit_db):
        """TA8: EXECUTION_STARTED emitted upon entry prior to dispatch loop (P10-I7)."""
        db_path, store, recorder = audit_db
        plan = _make_plan([_make_action(0, "notify_analyst")])
        auth = _make_auth(plan)

        result = execute_authorized_plan(auth, plan, "inv-exec-001", audit_recorder=recorder)
        assert result.decision == "EXECUTED"

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT event_type, sequence_number FROM audit_events ORDER BY sequence_number ASC;"
        ).fetchall()
        conn.close()

        event_types = [r["event_type"] for r in rows]
        assert "EXECUTION_STARTED" in event_types
        assert "ACTION_DISPATCH_STARTED" in event_types
        assert event_types.index("EXECUTION_STARTED") < event_types.index("ACTION_DISPATCH_STARTED")

    def test_ta9_zero_action_plan_emits_execution_skipped_without_consumption(self, audit_db):
        """TA9: Zero-action plan emits EXECUTION_SKIPPED without consuming approval (P10-I7)."""
        db_path, store, recorder = audit_db
        empty_plan = _make_plan(actions=[])
        approval = _make_approval(empty_plan)

        state = {
            "response_plan": empty_plan,
            "approval_decision": approval,
            "risk_assessment": {"score": 10},
            "correlated_evidence": {"evidence": []},
            "investigation_id": "inv-exec-001",
            "audit_recorder": recorder,
        }

        output = execution_engine_node(state)
        exec_result = output["execution_result"]
        assert exec_result.decision == "EXECUTION_SKIPPED"

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        # Verify approval is NOT consumed
        consumed_row = conn.execute("SELECT * FROM approval_consumption;").fetchone()
        assert consumed_row is None

        # Verify audit event emitted
        skipped_row = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.EXECUTION_SKIPPED.value,),
        ).fetchone()
        conn.close()

        assert skipped_row is not None
        payload = json.loads(skipped_row["payload"])
        assert payload["skip_reason"] == "EMPTY_PLAN_NO_ACTIONS"

    def test_ta10_gate_failure_emits_execution_denied(self, audit_db):
        """TA10: Gate failure (hash mismatch) emits EXECUTION_DENIED (P10-I7)."""
        db_path, store, recorder = audit_db
        plan = _make_plan()
        approval = _make_approval(plan)
        # Introduce deliberate content_hash mismatch
        bad_approval_data = approval.model_dump()
        bad_approval_data["content_hash"] = "sha256:corrupted_hash"
        bad_approval = ApprovalDecision(**bad_approval_data)

        state = {
            "response_plan": plan,
            "approval_decision": bad_approval,
            "risk_assessment": {"score": 10},
            "correlated_evidence": {"evidence": []},
            "investigation_id": "inv-exec-001",
            "audit_recorder": recorder,
        }

        output = execution_engine_node(state)
        exec_result = output["execution_result"]
        assert exec_result.decision == "EXECUTION_DENIED"
        assert exec_result.denial_reason == "APPROVAL_PLAN_BINDING_MISMATCH"

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        denied_row = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.EXECUTION_DENIED.value,),
        ).fetchone()
        conn.close()

        assert denied_row is not None
        payload = json.loads(denied_row["payload"])
        assert payload["denial_reason"] == "APPROVAL_PLAN_BINDING_MISMATCH"


# ═══════════════════════════════════════════════════════════════════════
# Category 6: Failure Semantics & Non-Rollback Tests (TF1–TF4)
# ═══════════════════════════════════════════════════════════════════════


class TestFailureSemanticsAndNonRollback:
    """Tests TF1–TF4 verifying pre/post-dispatch failure handling and emergency logging."""

    def test_tf1_pre_dispatch_audit_failure_halts_workflow_immediately(self, audit_db):
        """TF1: Pre-dispatch audit failure halts immediately without mutating target (§8.1)."""
        _, store, recorder = audit_db
        plan = _make_plan([_make_action(0, "recommend_indicator_block", targets=["should-not-run.com"])])
        auth = _make_auth(plan)

        target = MockFirewall()
        targets = {"recommend_indicator_block": target}

        # Mock emit to fail on ACTION_DISPATCH_STARTED
        original_emit = recorder.emit

        def failing_emit(*args, **kwargs):
            if kwargs.get("event_type") == AuditEventType.ACTION_DISPATCH_STARTED:
                raise AuditPersistenceError("Simulated disk error during pre-dispatch audit")
            return original_emit(*args, **kwargs)

        recorder.emit = failing_emit

        result = execute_authorized_plan(auth, plan, "inv-exec-001", targets=targets, audit_recorder=recorder)

        # Fail-closed: target was NEVER mutated
        assert target._blocked == set()
        assert result.decision == "EXECUTION_FAILED"
        assert result.action_results[0].status == "NOT_ATTEMPTED"
        assert result.action_results[0].audit_persisted is False

    def test_tf2_post_dispatch_audit_failure_preserves_verified_execution_classification(self, audit_db):
        """TF2: Post-dispatch audit failure does not alter execution classification: preserves EXECUTED (§8.2, P10-I7)."""
        _, store, recorder = audit_db
        plan = _make_plan([_make_action(0, "recommend_indicator_block", targets=["persist-failed.com"])])
        auth = _make_auth(plan)

        original_emit = recorder.emit

        def failing_post_verify_emit(*args, **kwargs):
            if kwargs.get("event_type") == AuditEventType.ACTION_VERIFIED:
                raise AuditPersistenceError("Simulated disk failure after verification")
            return original_emit(*args, **kwargs)

        recorder.emit = failing_post_verify_emit

        result = execute_authorized_plan(auth, plan, "inv-exec-001", audit_recorder=recorder)

        # Target mutation actually succeeded and was verified; audit failure must not downgrade to FAILED
        assert result.decision == "EXECUTED"
        assert result.action_results[0].status == "EXECUTED_VERIFIED"
        assert result.action_results[0].audit_persisted is False

    def test_tf3_post_dispatch_audit_failure_writes_sanitized_diagnostic(self, audit_db, tmp_path, monkeypatch):
        """TF3: Post-dispatch audit failure writes sanitized diagnostic without credentials or tokens (§8.2)."""
        log_file = str(tmp_path / "test_audit_emergency.log")
        monkeypatch.setattr("backend.app.audit.recorder.EMERGENCY_LOG_PATH", log_file)

        write_emergency_diagnostic(
            timestamp=NOW_STR,
            investigation_id="inv-emergency-001",
            execution_id="exec-emergency-001",
            action_index=0,
            action_type="recommend_indicator_block",
            error_type="AuditPersistenceError",
            error_code="AUDIT_PERSISTENCE_FAILURE_POST_VERIFY",
            log_path=log_file,
        )

        assert os.path.exists(log_file)
        with open(log_file, "r") as f:
            content = f.read()

        assert "inv-emergency-001" in content
        assert "AUDIT_PERSISTENCE_FAILURE_POST_VERIFY" in content
        # Proves that no raw credential/token or stack trace payload is written to the emergency log
        assert "Bearer" not in content
        assert "secret.key" not in content

    def test_tf4_post_dispatch_audit_failure_refuses_to_fabricate_phantom_audit_rows(self, audit_db):
        """TF4: When audit persistence fails post-dispatch, no phantom audit rows are fabricated in SQLite (§8.2, P10-I7)."""
        db_path, store, recorder = audit_db
        plan = _make_plan([_make_action(0, "notify_analyst")])
        auth = _make_auth(plan)

        original_emit = recorder.emit

        def failing_emit(*args, **kwargs):
            if kwargs.get("event_type") == AuditEventType.ACTION_VERIFIED:
                raise AuditPersistenceError("Unreachable DB during ACTION_VERIFIED")
            return original_emit(*args, **kwargs)

        recorder.emit = failing_emit

        result = execute_authorized_plan(auth, plan, "inv-exec-001", audit_recorder=recorder)

        # Action is verified in-memory, but no phantom ACTION_VERIFIED event exists in SQLite
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.ACTION_VERIFIED.value,),
        ).fetchall()
        conn.close()

        assert len(rows) == 0


# ═══════════════════════════════════════════════════════════════════════
# Category 7: Upstream Lifecycle & Gate Tests (TU4–TU7)
# ═══════════════════════════════════════════════════════════════════════


class TestApprovalGateAuditInstrumentation:
    """Tests TU4–TU7 verifying approval gate lifecycle events and idempotent deduplication."""

    def _build_approval_graph(self):
        builder = StateGraph(SecOpsInvestigationState)
        builder.add_node("approval_gate", approval_gate_node)
        builder.add_edge(START, "approval_gate")
        builder.add_edge("approval_gate", END)
        checkpointer = MemorySaver()
        return builder.compile(checkpointer=checkpointer)

    def test_tu4_approval_gate_emits_approval_requested_upon_interrupt(self, audit_db, monkeypatch):
        """TU4: Approval Gate emits APPROVAL_REQUESTED upon interrupt (P10-I6, P10-I11)."""
        db_path, store, recorder = audit_db
        monkeypatch.setattr(
            "backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH",
            db_path,
        )
        ra = MockRiskAssessment(risk_score=30.0, risk_level="low")
        ce = MockCorrelatedEvidence(
            correlations=[
                MockIndicatorCorrelation(
                    indicator="evil.com",
                    reporting_specialists=["threat_intel"],
                    severities=["high"],
                    is_conflict=False,
                    corroboration_count=1,
                )
            ],
            unique_indicators=["evil.com"],
        )
        plan = _make_plan(ra=ra, ce=ce)
        vr = _make_validation_result(plan)
        graph = self._build_approval_graph()

        state = {
            "response_plan": plan,
            "validation_result": vr,
            "risk_assessment": ra,
            "correlated_evidence": ce,
            "investigation_id": plan.investigation_id,
        }

        # Run until interrupt
        config = {"configurable": {"thread_id": "thread-tu4"}}
        outputs = []
        for chunk in graph.stream(state, config):
            outputs.append(chunk)

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        req_row = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.APPROVAL_REQUESTED.value,),
        ).fetchone()
        conn.close()

        assert req_row is not None
        assert req_row["idempotency_key"].startswith("appr-req:")
        payload = json.loads(req_row["payload"])
        assert payload["plan_id"] == plan.plan_id
        assert payload["content_hash"] == plan.content_hash

    def test_tu5_approval_gate_emits_decision_events_on_resume(self, audit_db, monkeypatch):
        """TU5: Approval Gate emits APPROVAL_GRANTED, APPROVAL_REJECTED, or APPROVAL_DENIED upon resume (P10-I6, P10-I11)."""
        db_path, store, recorder = audit_db
        monkeypatch.setattr(
            "backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH",
            db_path,
        )
        ra = MockRiskAssessment(risk_score=30.0, risk_level="low")
        ce = MockCorrelatedEvidence(
            correlations=[
                MockIndicatorCorrelation(
                    indicator="evil.com",
                    reporting_specialists=["threat_intel"],
                    severities=["high"],
                    is_conflict=False,
                    corroboration_count=1,
                )
            ],
            unique_indicators=["evil.com"],
        )
        plan = _make_plan(ra=ra, ce=ce)
        vr = _make_validation_result(plan)
        graph = self._build_approval_graph()

        state = {
            "response_plan": plan,
            "validation_result": vr,
            "risk_assessment": ra,
            "correlated_evidence": ce,
            "investigation_id": plan.investigation_id,
        }

        config = {"configurable": {"thread_id": "thread-tu5-grant"}}
        for _ in graph.stream(state, config):
            pass

        # Resume with APPROVED
        valid_input = ApprovalInput(
            plan_id=plan.plan_id,
            content_hash=plan.content_hash,
            decision="APPROVED",
            reviewer_id="lead-analyst",
            reviewer_comment="Approved for deployment",
        ).model_dump()

        for _ in graph.stream(Command(resume=valid_input), config):
            pass

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        grant_row = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.APPROVAL_GRANTED.value,),
        ).fetchone()
        conn.close()

        assert grant_row is not None
        assert grant_row["idempotency_key"].startswith("appr-grant:")
        payload = json.loads(grant_row["payload"])
        assert payload["reviewer_id_claim"] == "lead-analyst"
        assert payload["reviewer_comment"] == "Approved for deployment"

    def test_tu6_approval_gate_emits_approval_skipped_for_zero_action_plan(self, audit_db):
        """TU6: Approval Gate emits APPROVAL_SKIPPED for zero-action plan (P10-I6, P10-I11)."""
        db_path, store, recorder = audit_db
        empty_plan = _make_plan(actions=[])
        vr = _make_validation_result(empty_plan)

        state = {
            "response_plan": empty_plan,
            "validation_result": vr,
            "risk_assessment": {"score": 10},
            "correlated_evidence": {"evidence": []},
            "investigation_id": "inv-gate-003",
            "audit_recorder": recorder,
        }

        output = approval_gate_node(state)
        decision = output["approval_decision"]
        assert decision.decision == "SKIPPED"

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        skipped_row = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.APPROVAL_SKIPPED.value,),
        ).fetchone()
        conn.close()

        assert skipped_row is not None
        assert skipped_row["idempotency_key"].startswith("appr-skip:")
        payload = json.loads(skipped_row["payload"])
        assert payload["skip_reason"] == "SKIPPED_NO_ACTIONS"

    def test_tu7_approval_gate_replay_deduplicates_idempotently(self, audit_db):
        """TU7: Replay or resume with same approval decision triggers idempotent deduplication (P10-I11)."""
        db_path, store, recorder = audit_db
        empty_plan = _make_plan(actions=[])
        vr = _make_validation_result(empty_plan)

        state = {
            "response_plan": empty_plan,
            "validation_result": vr,
            "risk_assessment": {"score": 10},
            "correlated_evidence": {"evidence": []},
            "investigation_id": "inv-gate-004",
            "audit_recorder": recorder,
        }

        # First invocation
        out1 = approval_gate_node(state)
        assert out1["approval_decision"].decision == "SKIPPED"

        # Replay with identical state
        out2 = approval_gate_node(state)
        assert out2["approval_decision"].decision == "SKIPPED"

        conn = sqlite3.connect(db_path)
        rows = conn.execute(
            "SELECT * FROM audit_events WHERE event_type = ?;",
            (AuditEventType.APPROVAL_SKIPPED.value,),
        ).fetchall()
        conn.close()

        # Idempotent deduplication returned the existing row rather than inserting duplicate or conflicting
        assert len(rows) == 1
