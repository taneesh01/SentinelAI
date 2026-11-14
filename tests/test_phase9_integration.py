"""
Phase 9 integration tests — Slice 5: Graph Node & Topology Integration.

Covers contract test matrix:
  EN1–EN3, EV1–EV5, EC1–EC2, EX1–EX5, EX6, EX7, EREG1 (via full regression).

Tests the execution_engine_node directly (unit) and via the graph topology.
No LLM (mocked by conftest). No external network.
"""
from __future__ import annotations

import copy
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import BaseModel, ConfigDict, Field

from backend.app.approval.schemas import ApprovalDecision
from backend.app.execution.consumption import (
    DEFAULT_CONSUMPTION_DB_PATH,
    ensure_consumption_table,
)
from backend.app.execution.mock_targets import (
    MockFirewall,
    MockNotification,
    MockWatchlist,
    VerificationUnavailableError,
)
from backend.app.execution.schemas import ExecutionResult
from backend.app.graph.builder import build_investigation_graph, create_investigation_graph
from backend.app.graph.checkpointer import get_in_memory_checkpointer
from backend.app.graph.nodes.execution_engine import execution_engine_node
from backend.app.policy.canonicalize import canonical_hash, canonical_hash_excluding
from backend.app.policy.schemas import PolicyConfig
from backend.app.policy.validator import VALIDATOR_CONFIG_VERSION
from backend.app.response.schemas import (
    RawPlannerOutputRef,
    ResponsePlan,
    ValidatedAction,
    ValidationResult,
    ActionValidationResult,
)


# ── Mock Phase 6 objects (same pattern as Phase 8 tests) ─────────────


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


# ── Fixture helpers ──────────────────────────────────────────────────


def _make_policy(**overrides) -> PolicyConfig:
    from backend.app.graph.nodes.response_planner import _get_default_policy
    if not overrides:
        return _get_default_policy()
    data = {
        "policy_version": "dev-1.0",
        "allow_endpoint_isolation": False,
        "allow_credential_reset": True,
        "allow_indicator_block": True,
        "max_actions_per_plan": 10,
        "max_targets_per_action": 25,
        "max_total_entities": 50,
        "protected_indicators": [],
        "risk_overrides": {},
    }
    data.update(overrides)
    data["content_hash"] = canonical_hash(data)
    return PolicyConfig(**data)


def _make_risk(score: float = 65.0, level: str = "high", **kw) -> MockRiskAssessment:
    return MockRiskAssessment(risk_score=score, risk_level=level, **kw)


def _make_evidence(indicators: list[str] | None = None) -> MockCorrelatedEvidence:
    indicators = indicators or ["evil.com", "1.2.3.4"]
    correlations = [
        MockIndicatorCorrelation(
            indicator=ind, reporting_specialists=["threat_intel"],
            severities=["high"], is_conflict=False, corroboration_count=1,
        )
        for ind in indicators
    ]
    return MockCorrelatedEvidence(
        correlations=correlations, unique_indicators=sorted(indicators),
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


def _make_raw_ref() -> RawPlannerOutputRef:
    return RawPlannerOutputRef(
        content_sha256="sha256:abc123", planner_model_id="llama3.1:8b",
        planner_model_version="test", invocation_timestamp="2026-01-01T00:00:00Z",
    )


def _make_plan(
    *,
    ra: MockRiskAssessment | None = None,
    ce: MockCorrelatedEvidence | None = None,
    pol: PolicyConfig | None = None,
    actions: list[ValidatedAction] | None = None,
    overall_decision: str = "VALIDATED",
    investigation_id: str = "inv-001",
    plan_id: str = "plan-test-001",
    valid_until: str | None = None,
) -> ResponsePlan:
    ra = ra or _make_risk()
    ce = ce or _make_evidence()
    pol = pol or _make_policy()
    acts = actions if actions is not None else [_make_action()]
    if valid_until is None:
        valid_until = (datetime.now(timezone.utc) + timedelta(hours=4)).isoformat()
    plan_data = {
        "plan_id": plan_id, "investigation_id": investigation_id,
        "schema_version": "7.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "valid_until": valid_until,
        "risk_score": ra.risk_score, "risk_level": ra.risk_level,
        "degraded": ra.degraded, "conflict_detected": ra.conflict_flag,
        "actions": acts,
        "risk_assessment_hash": canonical_hash(ra),
        "evidence_set_id": canonical_hash(ce),
        "inventory_snapshot_id": None,
        "policy_version": pol.policy_version,
        "policy_config_hash": pol.content_hash,
        "validator_config_version": VALIDATOR_CONFIG_VERSION,
        "overall_decision": overall_decision,
        "plan_blocking_rules": [],
        "raw_planner_output_ref": _make_raw_ref(),
    }
    hash_data = {k: v for k, v in plan_data.items()
                 if k not in {"content_hash", "raw_planner_output_ref"}}
    plan_data["content_hash"] = canonical_hash(hash_data)
    return ResponsePlan(**plan_data)


def _make_approval(plan: ResponsePlan, decision: str = "APPROVED") -> ApprovalDecision:
    """Build a correctly-stamped ApprovalDecision for a given plan."""
    import uuid as _uuid
    from backend.app.approval.schemas import ApprovalVerdict

    now = datetime.now(timezone.utc)

    # SKIPPED is system-assigned only — not valid in ApprovalVerdict.
    # Build ApprovalDecision directly (mirrors build_skip_decision).
    if decision == "SKIPPED":
        approval_id = str(_uuid.uuid4())
        decided_at = now.isoformat()
        record_data = {
            "approval_id": approval_id,
            "plan_id": plan.plan_id,
            "content_hash": plan.content_hash,
            "investigation_id": plan.investigation_id,
            "decision": "SKIPPED",
            "denial_reasons": ["SYSTEM_SKIPPED"],
            "reviewer_id": "",
            "reviewer_comment": "",
            "decided_at": decided_at,
            "plan_valid_until": plan.valid_until,
            "risk_level": plan.risk_level,
            "risk_score": plan.risk_score,
            "schema_version": "8.0",
        }
        approval_hash = canonical_hash(record_data)
        return ApprovalDecision(**record_data, approval_hash=approval_hash)

    # APPROVED / REJECTED / DENIED go through the normal stamp path
    from backend.app.approval.gate import stamp_approval

    verdict = ApprovalVerdict(
        plan_id=plan.plan_id,
        content_hash=plan.content_hash,
        investigation_id=plan.investigation_id,
        decision=decision,
        denial_reasons=[],
        reviewer_id="analyst-01",
        reviewer_comment="Approved." if decision == "APPROVED" else f"Decision: {decision}",
        risk_level=plan.risk_level,
        risk_score=plan.risk_score,
        plan_valid_until=plan.valid_until,
    )
    return stamp_approval(verdict, now=now)


def _make_state(
    plan: ResponsePlan | None = None,
    approval: ApprovalDecision | None = None,
    ra: MockRiskAssessment | None = None,
    ce: MockCorrelatedEvidence | None = None,
    investigation_id: str = "inv-001",
) -> dict[str, Any]:
    return {
        "investigation_id": investigation_id,
        "response_plan": plan,
        "approval_decision": approval,
        "risk_assessment": ra,
        "correlated_evidence": ce,
    }


@pytest.fixture(autouse=True)
def _isolated_consumption_db(tmp_path, monkeypatch):
    """Use an isolated temporary SQLite DB for each test."""
    db_path = str(tmp_path / "test_consumption.db")
    monkeypatch.setattr(
        "backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH",
        db_path,
    )
    monkeypatch.setattr(
        "backend.app.graph.nodes.execution_engine.ensure_consumption_table",
        lambda: ensure_consumption_table(db_path),
    )
    # Patch atomic_consume_and_authorize to use the isolated db_path
    original_consume = __import__(
        "backend.app.execution.consumption", fromlist=["atomic_consume_and_authorize"]
    ).atomic_consume_and_authorize

    def _patched_consume(
        approval, plan, investigation_id, now, audit_recorder=None, db_path=db_path
    ):
        if audit_recorder is None:
            from backend.app.audit.recorder import AuditRecorder
            from backend.app.audit.store import AuditStore

            audit_recorder = AuditRecorder(AuditStore(db_path))
        return original_consume(
            approval, plan, investigation_id, now, audit_recorder=audit_recorder, db_path=db_path
        )

    monkeypatch.setattr(
        "backend.app.graph.nodes.execution_engine.atomic_consume_and_authorize",
        _patched_consume,
    )
    ensure_consumption_table(db_path)
    yield db_path


def _get_result(output: dict[str, Any]) -> ExecutionResult:
    """Extract ExecutionResult from node output (may be dict or Pydantic)."""
    er = output.get("execution_result")
    if er is None:
        raise ValueError("No execution_result in output")
    if isinstance(er, dict):
        return ExecutionResult(**er)
    return er


# ═══════════════════════════════════════════════════════════════════════
#  GRAPH TOPOLOGY TESTS
# ═══════════════════════════════════════════════════════════════════════


class TestGraphTopology:
    def test_execution_engine_node_exists(self):
        builder = build_investigation_graph()
        assert "execution_engine" in builder.nodes

    def test_graph_compiles_with_execution_engine(self):
        graph = create_investigation_graph()
        assert graph is not None

    def test_topology_approval_to_execution_to_end(self):
        builder = build_investigation_graph()
        graph = builder.compile(checkpointer=get_in_memory_checkpointer())
        mermaid = graph.get_graph().draw_mermaid()
        assert "execution_engine" in mermaid
        assert "approval_gate" in mermaid


# ═══════════════════════════════════════════════════════════════════════
#  STAGE A: PRE-CONSUMPTION SKIP/DENY TESTS
# ═══════════════════════════════════════════════════════════════════════


class TestStageASkips:
    """EN2/EN3: Pre-consumption failures → EXECUTION_SKIPPED."""

    def test_missing_plan_skipped(self):
        """Gate E1: Missing plan → EXECUTION_SKIPPED."""
        ra, ce = _make_risk(), _make_evidence()
        state = _make_state(plan=None, approval=None, ra=ra, ce=ce)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_SKIPPED"
        assert result.denial_reason == "MISSING_PREREQUISITES"

    def test_missing_approval_skipped(self):
        """Gate E1: Missing approval → EXECUTION_SKIPPED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        state = _make_state(plan=plan, approval=None, ra=ra, ce=ce)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_SKIPPED"
        assert result.denial_reason == "MISSING_PREREQUISITES"

    def test_missing_risk_skipped(self):
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=None, ce=ce)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_SKIPPED"

    def test_missing_evidence_skipped(self):
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=None)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_SKIPPED"

    def test_not_approved_skipped(self):
        """EN2: REJECTED plan → EXECUTION_SKIPPED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan, decision="REJECTED")
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_SKIPPED"
        assert result.denial_reason == "NOT_APPROVED"

    def test_skipped_decision_skipped(self):
        """EN3: SKIPPED decision → EXECUTION_SKIPPED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan, decision="SKIPPED")
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_SKIPPED"
        assert result.denial_reason == "NOT_APPROVED"

    def test_en3_approved_zero_action_plan_skipped(self, _isolated_consumption_db):
        """EN3 defense-in-depth: APPROVED plan with zero actions → EXECUTION_SKIPPED, no consumption.

        Phase 8 normally prevents this (Gate 3: SKIPPED_NO_ACTIONS), but if an
        APPROVED zero-action plan reaches the execution engine, it must be skipped
        without consuming the approval.
        """
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce, actions=[])
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_SKIPPED"
        assert result.denial_reason == "EMPTY_PLAN_NO_ACTIONS"

        # Verify no consumption occurred
        conn = sqlite3.connect(_isolated_consumption_db)
        count = conn.execute("SELECT COUNT(*) FROM approval_consumption").fetchone()[0]
        conn.close()
        assert count == 0, "Zero-action plan must not consume the approval"


class TestStageADenials:
    """EV1–EV5: Binding/TTL mismatches → EXECUTION_DENIED."""

    def test_ev1_content_hash_mismatch(self):
        """EV1: Plan content modified after approval → EXECUTION_DENIED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        # Tamper: change plan's content_hash
        tampered_plan_data = plan.model_dump()
        tampered_plan_data["content_hash"] = "sha256:tampered"
        tampered_plan = ResponsePlan(**tampered_plan_data)
        state = _make_state(plan=tampered_plan, approval=approval, ra=ra, ce=ce)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_DENIED"
        assert result.denial_reason == "APPROVAL_PLAN_BINDING_MISMATCH"

    def test_ev2_plan_id_mismatch(self):
        """EV2: Plan ID mismatched → EXECUTION_DENIED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        # Build a different plan with different ID
        plan2 = _make_plan(ra=ra, ce=ce, plan_id="different-plan-id")
        state = _make_state(plan=plan2, approval=approval, ra=ra, ce=ce)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_DENIED"
        assert result.denial_reason == "APPROVAL_PLAN_BINDING_MISMATCH"

    def test_ev3_plan_expired(self):
        """EV3: Plan expired → EXECUTION_DENIED."""
        ra, ce = _make_risk(), _make_evidence()
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        plan = _make_plan(ra=ra, ce=ce, valid_until=past)
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_DENIED"
        assert result.denial_reason == "PLAN_EXPIRED_AT_EXECUTION"

    def test_ev4_stale_risk(self):
        """EV4: Risk assessment mutated → EXECUTION_DENIED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        # Mutate risk after plan was created
        ra_mutated = _make_risk(score=99.0, level="critical")
        state = _make_state(plan=plan, approval=approval, ra=ra_mutated, ce=ce)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_DENIED"
        assert result.denial_reason == "STALE_RISK_AT_EXECUTION"

    def test_ev5_stale_evidence(self):
        """EV5: Evidence mutated → EXECUTION_DENIED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        # Mutate evidence
        ce_mutated = _make_evidence(indicators=["different.com"])
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce_mutated)
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_DENIED"
        assert result.denial_reason == "STALE_EVIDENCE_AT_EXECUTION"

    def test_no_consumption_on_denial(self, _isolated_consumption_db):
        """Verify that no consumption row exists after a denied execution."""
        ra, ce = _make_risk(), _make_evidence()
        past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        plan = _make_plan(ra=ra, ce=ce, valid_until=past)
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)
        execution_engine_node(state)

        conn = sqlite3.connect(_isolated_consumption_db)
        count = conn.execute("SELECT COUNT(*) FROM approval_consumption").fetchone()[0]
        conn.close()
        assert count == 0


# ═══════════════════════════════════════════════════════════════════════
#  EC1–EC2: CONSUMPTION TESTS
# ═══════════════════════════════════════════════════════════════════════


class TestConsumption:
    def test_ec1_successful_consumption(self, _isolated_consumption_db):
        """EC1: Valid approval → consumed, authorization issued, actions dispatched."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)

        output = execution_engine_node(state)
        result = _get_result(output)

        # Must have consumed and executed
        assert result.decision in ("EXECUTED", "PARTIALLY_EXECUTED", "EXECUTION_FAILED")
        assert result.authorization_id != ""
        assert result.approval_id == approval.approval_id

        # Verify consumption row exists
        conn = sqlite3.connect(_isolated_consumption_db)
        row = conn.execute(
            "SELECT * FROM approval_consumption WHERE approval_id = ?",
            (approval.approval_id,),
        ).fetchone()
        conn.close()
        assert row is not None

    def test_ec2_duplicate_consumption_denied(self, _isolated_consumption_db):
        """EC2: Same approval_id consumed twice → EXECUTION_DENIED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)

        # First call — consumes
        output1 = execution_engine_node(state)
        result1 = _get_result(output1)
        assert result1.decision in ("EXECUTED", "PARTIALLY_EXECUTED", "EXECUTION_FAILED")

        # Second call — same approval → DENIED
        output2 = execution_engine_node(state)
        result2 = _get_result(output2)
        assert result2.decision == "EXECUTION_DENIED"
        assert result2.denial_reason == "APPROVAL_ALREADY_CONSUMED"


# ═══════════════════════════════════════════════════════════════════════
#  EN1: SUCCESSFUL EXECUTION
# ═══════════════════════════════════════════════════════════════════════


class TestSuccessfulExecution:
    def test_en1_all_actions_verified(self):
        """EN1: Valid APPROVED plan, all actions succeed and verify → EXECUTED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(
            ra=ra, ce=ce,
            actions=[
                _make_action(0, action_type="notify_analyst", rationale="alert1"),
                _make_action(1, action_type="no_action_recommended"),
            ],
        )
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)

        output = execution_engine_node(state)
        result = _get_result(output)

        assert result.decision == "EXECUTED"
        assert len(result.action_results) == 2
        for ar in result.action_results:
            assert ar.status == "EXECUTED_VERIFIED"

    def test_en1_result_fields_correct(self):
        """EN1: ExecutionResult has correct bindings."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)

        output = execution_engine_node(state)
        result = _get_result(output)

        assert result.plan_id == plan.plan_id
        assert result.content_hash == plan.content_hash
        assert result.investigation_id == "inv-001"
        assert result.approval_id == approval.approval_id
        assert result.schema_version == "9.0"
        assert result.execution_hash != ""


# ═══════════════════════════════════════════════════════════════════════
#  EX1–EX5: EXECUTION FAILURE MODES
# ═══════════════════════════════════════════════════════════════════════


class _ExplodingTarget:
    """Target that raises on dispatch."""
    def send_alert(self, msg: str) -> bool:
        raise RuntimeError("Target explosion")
    def alert_logged(self, msg: str) -> bool:
        return False


class TestExecutionFailures:
    def test_ex2_false_success_verification_mismatch(self):
        """EX2: False-success → VERIFICATION_MISMATCH, halt."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(
            ra=ra, ce=ce,
            actions=[
                _make_action(0, action_type="notify_analyst", rationale="ok"),
                _make_action(1, action_type="recommend_indicator_block", targets=["evil.com"]),
                _make_action(2, action_type="notify_analyst", rationale="after"),
            ],
        )
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)

        fw = MockFirewall()
        fw.set_false_success(True)
        targets = {
            "notify_analyst": MockNotification(),
            "recommend_indicator_block": fw,
        }

        with patch(
            "backend.app.execution.engine._default_targets",
            return_value=targets,
        ):
            output = execution_engine_node(state)
        result = _get_result(output)

        assert result.decision == "PARTIALLY_EXECUTED"
        assert result.action_results[0].status == "EXECUTED_VERIFIED"
        assert result.action_results[1].status == "VERIFICATION_MISMATCH"
        assert result.action_results[2].status == "NOT_ATTEMPTED"

    def test_ex3_verification_unavailable(self):
        """EX3: Verification unavailable → halt."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(
            ra=ra, ce=ce,
            actions=[
                _make_action(0, action_type="notify_analyst", rationale="ok"),
                _make_action(1, action_type="recommend_indicator_block", targets=["evil.com"]),
                _make_action(2, action_type="notify_analyst", rationale="after"),
            ],
        )
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)

        fw = MockFirewall()
        fw.set_verification_unavailable(True)
        targets = {
            "notify_analyst": MockNotification(),
            "recommend_indicator_block": fw,
        }

        with patch(
            "backend.app.execution.engine._default_targets",
            return_value=targets,
        ):
            output = execution_engine_node(state)
        result = _get_result(output)

        assert result.decision == "PARTIALLY_EXECUTED"
        assert result.action_results[0].status == "EXECUTED_VERIFIED"
        assert result.action_results[1].status == "VERIFICATION_UNAVAILABLE"
        assert result.action_results[2].status == "NOT_ATTEMPTED"

    def test_ex4_first_action_fails(self):
        """EX4: Action 0 fails → EXECUTION_FAILED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(
            ra=ra, ce=ce,
            actions=[
                _make_action(0, action_type="notify_analyst", rationale="boom"),
                _make_action(1, action_type="no_action_recommended"),
            ],
        )
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)

        targets = {
            "notify_analyst": _ExplodingTarget(),
            "no_action_recommended": __import__(
                "backend.app.execution.mock_targets", fromlist=["MockNoOp"]
            ).MockNoOp(),
        }

        with patch(
            "backend.app.execution.engine._default_targets",
            return_value=targets,
        ):
            output = execution_engine_node(state)
        result = _get_result(output)

        assert result.decision == "EXECUTION_FAILED"
        assert result.action_results[0].status == "FAILED"
        assert result.action_results[1].status == "NOT_ATTEMPTED"

    def test_ex5_exception_preserves_verified_actions(self):
        """EX5: Exception at Action 1 preserves Action 0's EXECUTED_VERIFIED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(
            ra=ra, ce=ce,
            actions=[
                _make_action(0, action_type="monitor_indicator", targets=["evil.com"]),
                _make_action(1, action_type="notify_analyst", rationale="crash"),
                _make_action(2, action_type="no_action_recommended"),
            ],
        )
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)

        targets = {
            "monitor_indicator": MockWatchlist(),
            "notify_analyst": _ExplodingTarget(),
            "no_action_recommended": __import__(
                "backend.app.execution.mock_targets", fromlist=["MockNoOp"]
            ).MockNoOp(),
        }

        with patch(
            "backend.app.execution.engine._default_targets",
            return_value=targets,
        ):
            output = execution_engine_node(state)
        result = _get_result(output)

        assert result.decision == "PARTIALLY_EXECUTED"
        assert result.action_results[0].status == "EXECUTED_VERIFIED"
        assert result.action_results[1].status == "FAILED"
        assert "ACTION_DISPATCH_EXCEPTION" in result.action_results[1].error
        assert result.action_results[2].status == "NOT_ATTEMPTED"
        # NEVER EXECUTION_DENIED after dispatch
        assert result.decision != "EXECUTION_DENIED"


# ═══════════════════════════════════════════════════════════════════════
#  EX6: PLAN HASH MISMATCH AFTER AUTHORIZATION
# ═══════════════════════════════════════════════════════════════════════


class TestPostAuthorizationHashMismatch:
    def test_ex6_plan_modified_after_authorization(self):
        """EX6: Plan content changed after auth → EXECUTION_FAILED (not DENIED)."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)

        # The consumption will succeed with the correct plan.
        # But then we tamper the plan before execute_authorized_plan sees it.
        original_execute = __import__(
            "backend.app.execution.engine", fromlist=["execute_authorized_plan"]
        ).execute_authorized_plan

        def _tampered_execute(auth, plan, investigation_id, **kwargs):
            # Create a plan with different actions (different hash)
            tampered_data = plan.model_dump()
            tampered_data["actions"][0]["rationale"] = "TAMPERED RATIONALE"
            # Recompute content_hash for the tampered plan
            hash_data = {k: v for k, v in tampered_data.items()
                         if k not in {"content_hash", "raw_planner_output_ref"}}
            tampered_data["content_hash"] = canonical_hash(hash_data)
            tampered_plan = ResponsePlan(**tampered_data)
            return original_execute(auth, tampered_plan, investigation_id, **kwargs)

        with patch(
            "backend.app.graph.nodes.execution_engine.execute_authorized_plan",
            side_effect=_tampered_execute,
        ):
            output = execution_engine_node(state)
        result = _get_result(output)

        assert result.decision == "EXECUTION_FAILED"
        assert "AUTHORIZATION_PLAN_HASH_MISMATCH" in result.denial_reason


# ═══════════════════════════════════════════════════════════════════════
#  EX7: DATABASE LOCK TIMEOUT
# ═══════════════════════════════════════════════════════════════════════


class TestDatabaseLockTimeout:
    def test_ex7_lock_timeout(self):
        """EX7: SQLite lock timeout → EXECUTION_DENIED."""
        from backend.app.execution.consumption import DatabaseLockTimeoutError

        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)

        with patch(
            "backend.app.graph.nodes.execution_engine.atomic_consume_and_authorize",
            side_effect=DatabaseLockTimeoutError("timeout"),
        ):
            output = execution_engine_node(state)
        result = _get_result(output)

        assert result.decision == "EXECUTION_DENIED"
        assert result.denial_reason == "DATABASE_LOCK_TIMEOUT"


# ═══════════════════════════════════════════════════════════════════════
#  CHECKPOINT SERIALIZATION (dict state reconstruction)
# ═══════════════════════════════════════════════════════════════════════


class TestCheckpointSerialization:
    def test_dict_state_deserialized(self):
        """Plan and approval as dicts (checkpoint resume) are correctly reconstructed."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)

        state = {
            "investigation_id": "inv-001",
            "response_plan": plan.model_dump(),  # dict, not Pydantic
            "approval_decision": approval.model_dump(),  # dict, not Pydantic
            "risk_assessment": ra,
            "correlated_evidence": ce,
        }

        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision in ("EXECUTED", "PARTIALLY_EXECUTED", "EXECUTION_FAILED")


# ═══════════════════════════════════════════════════════════════════════
#  INTERNAL ERROR HANDLING
# ═══════════════════════════════════════════════════════════════════════


class TestInternalErrors:
    def test_stage_a_unexpected_exception(self):
        """Unexpected exception in Stage A → EXECUTION_DENIED."""
        state = {
            "investigation_id": "inv-001",
            "response_plan": "not-a-plan",  # Will cause an exception
            "approval_decision": {"decision": "APPROVED", "plan_id": "x",
                                  "content_hash": "x"},
            "risk_assessment": _make_risk(),
            "correlated_evidence": _make_evidence(),
        }
        output = execution_engine_node(state)
        result = _get_result(output)
        assert result.decision == "EXECUTION_DENIED"
        assert result.denial_reason == "INTERNAL_EXECUTION_ERROR"

    def test_post_consumption_exception_not_denied(self):
        """Post-consumption unexpected exception → EXECUTION_FAILED, not DENIED."""
        ra, ce = _make_risk(), _make_evidence()
        plan = _make_plan(ra=ra, ce=ce)
        approval = _make_approval(plan)
        state = _make_state(plan=plan, approval=approval, ra=ra, ce=ce)

        with patch(
            "backend.app.graph.nodes.execution_engine.execute_authorized_plan",
            side_effect=RuntimeError("post-consumption crash"),
        ):
            output = execution_engine_node(state)
        result = _get_result(output)

        assert result.decision != "EXECUTION_DENIED"
        assert result.decision in ("EXECUTION_FAILED", "PARTIALLY_EXECUTED")
        assert "UNEXPECTED_POST_CONSUMPTION_EXCEPTION" in result.denial_reason
