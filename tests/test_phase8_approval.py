"""
Phase 8 approval gate unit tests.

Covers all 5 schemas, 11 validation checks, stamping, canonical hashing,
request construction, skip/deny helpers, and deterministic behavior.

Coverage map to locked contract v3.0:
  - §4 Schemas: ActionSummary, ApprovalRequest, ApprovalInput, ApprovalVerdict, ApprovalDecision
  - §6 validate_approval() checks 1–11
  - §6 stamp_approval() nondeterministic stamper
  - §6 build_approval_request() pure projection
  - §5 build_skip_decision(), build_deny_decision()
  - §8 All 15 denial rules
  - §9 Invariants P8-I0 through P8-I19
  - §12 Adversarial test scenarios

All tests use mock Phase 6/7 objects. No LLM, no network.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend.app.approval.gate import (
    build_approval_request,
    build_deny_decision,
    build_skip_decision,
    stamp_approval,
    validate_approval,
)
from backend.app.approval.schemas import (
    ActionSummary,
    ApprovalDecision,
    ApprovalInput,
    ApprovalRequest,
    ApprovalVerdict,
)
from backend.app.policy.canonicalize import canonical_hash
from backend.app.policy.schemas import PolicyConfig
from backend.app.policy.validator import VALIDATOR_CONFIG_VERSION
from backend.app.response.schemas import (
    ActionValidationResult,
    RawPlannerOutputRef,
    ResponsePlan,
    ValidatedAction,
    ValidationResult,
)


# ── Mock Phase 6 objects (same pattern as Phase 7 tests) ─────────────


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
    data = {
        "policy_version": "test-1.0",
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


def _make_evidence(
    indicators: list[str] | None = None,
) -> MockCorrelatedEvidence:
    indicators = indicators or ["evil.com", "1.2.3.4"]
    correlations = [
        MockIndicatorCorrelation(
            indicator=ind,
            reporting_specialists=["threat_intel"],
            severities=["high"],
            is_conflict=False,
            corroboration_count=1,
        )
        for ind in indicators
    ]
    return MockCorrelatedEvidence(
        correlations=correlations,
        unique_indicators=sorted(indicators),
    )


def _make_validated_action(index: int = 0, **overrides) -> ValidatedAction:
    data = {
        "action_index": index,
        "action_type": "block_indicator",
        "action_class": "REVERSIBLE_LOW",
        "target_namespace": "indicator",
        "targets": ["evil.com"],
        "indicator_type": "domain",
        "rationale": "Block malicious domain",
        "priority": "high",
        "evidence_binding": ["evil.com"],
        "conflict_status": {"has_conflict": False},
        "validation_decision": "VALIDATED",
        "blocking_rules": [],
    }
    data.update(overrides)
    return ValidatedAction(**data)


def _make_raw_ref() -> RawPlannerOutputRef:
    return RawPlannerOutputRef(
        content_sha256="sha256:abc123",
        planner_model_id="llama3.1:8b",
        planner_model_version="test",
        invocation_timestamp="2026-01-01T00:00:00Z",
    )


def _make_plan(
    *,
    risk_assessment: MockRiskAssessment | None = None,
    correlated_evidence: MockCorrelatedEvidence | None = None,
    policy: PolicyConfig | None = None,
    actions: list[ValidatedAction] | None = None,
    overall_decision: str = "VALIDATED",
    investigation_id: str = "inv-001",
    plan_id: str = "plan-test-001",
    valid_until: str | None = None,
) -> ResponsePlan:
    """Build a realistic ResponsePlan with correct hashes."""
    ra = risk_assessment or _make_risk()
    ce = correlated_evidence or _make_evidence()
    pol = policy or _make_policy()
    acts = actions if actions is not None else [_make_validated_action()]

    if valid_until is None:
        valid_until = (datetime.now(timezone.utc) + timedelta(hours=4)).isoformat()

    plan_data = {
        "plan_id": plan_id,
        "investigation_id": investigation_id,
        "schema_version": "7.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "valid_until": valid_until,
        "risk_score": ra.risk_score,
        "risk_level": ra.risk_level,
        "degraded": ra.degraded,
        "conflict_detected": ra.conflict_flag,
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
    # Compute content_hash the same way stamp_plan does:
    # Excludes content_hash and raw_planner_output_ref
    hash_data = {k: v for k, v in plan_data.items() if k not in {"content_hash", "raw_planner_output_ref"}}
    plan_data["content_hash"] = canonical_hash(hash_data)

    return ResponsePlan(**plan_data)


def _make_validation_result(plan: ResponsePlan) -> ValidationResult:
    """Build a ValidationResult consistent with the plan."""
    return ValidationResult(
        schema_version="7.0",
        plan_id=plan.plan_id,
        content_hash=plan.content_hash,
        result_hash="sha256:test-result-hash",
        decision=plan.overall_decision,
        validator_version="1.0.0",
        validator_config_version=VALIDATOR_CONFIG_VERSION,
        policy_version=plan.policy_version,
        policy_config_hash=plan.policy_config_hash,
        validated_at=datetime.now(timezone.utc).isoformat(),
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


def _make_valid_input(plan: ResponsePlan) -> dict[str, Any]:
    """Build a valid APPROVED ApprovalInput dict for the given plan."""
    return {
        "decision": "APPROVED",
        "plan_id": plan.plan_id,
        "content_hash": plan.content_hash,
        "reviewer_id": "analyst-01",
        "reviewer_comment": "Looks good to proceed.",
    }


def _make_full_fixture():
    """Build a complete, consistent set of test fixtures."""
    ra = _make_risk()
    ce = _make_evidence()
    pol = _make_policy()
    plan = _make_plan(risk_assessment=ra, correlated_evidence=ce, policy=pol)
    vr = _make_validation_result(plan)
    now = datetime.now(timezone.utc)
    return ra, ce, pol, plan, vr, now


# ═══════════════════════════════════════════════════════════════════════
#  §4 — SCHEMA TESTS
# ═══════════════════════════════════════════════════════════════════════


class TestSchemas:
    """Tests for all 5 Phase 8 schemas per contract §4."""

    # ── ActionSummary ────────────────────────────────────────────

    def test_action_summary_frozen(self):
        """ActionSummary is frozen (P8-I15)."""
        s = ActionSummary(
            action_index=0, action_type="block_indicator",
            action_class="REVERSIBLE_LOW", target_namespace="indicator",
            targets=["evil.com"], rationale="test", priority="high",
            validation_decision="VALIDATED",
        )
        with pytest.raises(ValidationError):
            s.action_index = 1

    def test_action_summary_extra_forbid(self):
        """ActionSummary rejects unknown fields (P8-I9)."""
        with pytest.raises(ValidationError):
            ActionSummary(
                action_index=0, action_type="block_indicator",
                action_class="REVERSIBLE_LOW", target_namespace="indicator",
                targets=[], rationale="test", priority="high",
                validation_decision="VALIDATED",
                force_approve=True,
            )

    # ── ApprovalRequest ──────────────────────────────────────────

    def test_approval_request_frozen(self):
        """ApprovalRequest is frozen."""
        r = ApprovalRequest(
            plan_id="p1", investigation_id="i1", content_hash="h1",
            risk_score=50.0, risk_level="medium", degraded=False,
            conflict_detected=False, actions_summary=[], valid_until="t",
        )
        with pytest.raises(ValidationError):
            r.plan_id = "p2"

    def test_approval_request_schema_version(self):
        """ApprovalRequest defaults to schema_version 8.0."""
        r = ApprovalRequest(
            plan_id="p1", investigation_id="i1", content_hash="h1",
            risk_score=50.0, risk_level="medium", degraded=False,
            conflict_detected=False, actions_summary=[], valid_until="t",
        )
        assert r.schema_version == "8.0"

    # ── ApprovalInput ────────────────────────────────────────────

    def test_approval_input_accepts_approved(self):
        """ApprovalInput accepts APPROVED."""
        inp = ApprovalInput(
            decision="APPROVED", plan_id="p", content_hash="h",
            reviewer_id="r",
        )
        assert inp.decision == "APPROVED"

    def test_approval_input_accepts_rejected(self):
        """ApprovalInput accepts REJECTED."""
        inp = ApprovalInput(
            decision="REJECTED", plan_id="p", content_hash="h",
            reviewer_id="r",
        )
        assert inp.decision == "REJECTED"

    def test_approval_input_rejects_skipped(self):
        """SKIPPED is NOT a valid human decision (§4.3)."""
        with pytest.raises(ValidationError):
            ApprovalInput(
                decision="SKIPPED", plan_id="p", content_hash="h",
                reviewer_id="r",
            )

    def test_approval_input_rejects_denied(self):
        """DENIED is NOT a valid human decision (§4.3)."""
        with pytest.raises(ValidationError):
            ApprovalInput(
                decision="DENIED", plan_id="p", content_hash="h",
                reviewer_id="r",
            )

    def test_approval_input_extra_forbid(self):
        """ApprovalInput rejects unknown fields (P8-I9, S1)."""
        with pytest.raises(ValidationError):
            ApprovalInput(
                decision="APPROVED", plan_id="p", content_hash="h",
                reviewer_id="r", force_approve=True,
            )

    def test_approval_input_not_frozen(self):
        """ApprovalInput is NOT frozen (mutable parse target)."""
        inp = ApprovalInput(
            decision="APPROVED", plan_id="p", content_hash="h",
            reviewer_id="r",
        )
        inp.reviewer_comment = "updated"
        assert inp.reviewer_comment == "updated"

    def test_approval_input_default_comment(self):
        """reviewer_comment defaults to empty string."""
        inp = ApprovalInput(
            decision="APPROVED", plan_id="p", content_hash="h",
            reviewer_id="r",
        )
        assert inp.reviewer_comment == ""

    # ── ApprovalVerdict ──────────────────────────────────────────

    def test_approval_verdict_frozen(self):
        """ApprovalVerdict is frozen."""
        v = ApprovalVerdict(
            plan_id="p", content_hash="h", investigation_id="i",
            decision="APPROVED", reviewer_id="r", reviewer_comment="",
            risk_level="high", risk_score=65.0, plan_valid_until="t",
        )
        with pytest.raises(ValidationError):
            v.decision = "REJECTED"

    def test_approval_verdict_denial_reasons_default(self):
        """denial_reasons defaults to empty list."""
        v = ApprovalVerdict(
            plan_id="p", content_hash="h", investigation_id="i",
            decision="APPROVED", reviewer_id="r", reviewer_comment="",
            risk_level="high", risk_score=65.0, plan_valid_until="t",
        )
        assert v.denial_reasons == []

    # ── ApprovalDecision ─────────────────────────────────────────

    def test_approval_decision_frozen(self):
        """ApprovalDecision is frozen (P8-I15)."""
        d = ApprovalDecision(
            approval_id="a", plan_id="p", content_hash="h",
            investigation_id="i", decision="APPROVED",
            reviewer_id="r", reviewer_comment="", decided_at="t",
            plan_valid_until="t", risk_level="high", risk_score=65.0,
            approval_hash="sha256:test",
        )
        with pytest.raises(ValidationError):
            d.decision = "REJECTED"

    def test_approval_decision_extra_forbid(self):
        """ApprovalDecision rejects unknown fields."""
        with pytest.raises(ValidationError):
            ApprovalDecision(
                approval_id="a", plan_id="p", content_hash="h",
                investigation_id="i", decision="APPROVED",
                reviewer_id="r", reviewer_comment="", decided_at="t",
                plan_valid_until="t", risk_level="high", risk_score=65.0,
                approval_hash="sha256:test",
                bearer_token="hack",
            )

    def test_approval_decision_all_four_terminal_states(self):
        """ApprovalDecision accepts all four terminal states."""
        for state in ("APPROVED", "REJECTED", "SKIPPED", "DENIED"):
            d = ApprovalDecision(
                approval_id="a", plan_id="p", content_hash="h",
                investigation_id="i", decision=state,
                reviewer_id="r", reviewer_comment="", decided_at="t",
                plan_valid_until="t", risk_level="high", risk_score=65.0,
                approval_hash="sha256:test",
            )
            assert d.decision == state


# ═══════════════════════════════════════════════════════════════════════
#  §6 — validate_approval() TESTS
# ═══════════════════════════════════════════════════════════════════════


class TestValidateApprovalNormalPath:
    """N1–N6: Normal approval/rejection path."""

    def test_n1_valid_approved(self):
        """N1: VALIDATED plan + valid APPROVED → APPROVED (P8-I0)."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "APPROVED"
        assert verdict.denial_reasons == []
        assert verdict.reviewer_id == "analyst-01"

    def test_n2_valid_rejected(self):
        """N2: VALIDATED plan + valid REJECTED → REJECTED (P8-I1)."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["decision"] = "REJECTED"
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "REJECTED"
        assert verdict.denial_reasons == []

    def test_n6_approved_with_comment(self):
        """N6: APPROVED with reviewer comment — comment sanitized (P8-I10)."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["reviewer_comment"] = "This is a legitimate review comment."
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "APPROVED"
        assert "legitimate" in verdict.reviewer_comment


class TestValidateApprovalExactPlanBinding:
    """B1–B4: Exact-plan binding via plan_id and content_hash (P8-I2)."""

    def test_b1_correct_binding(self):
        """B1: Correct plan_id + content_hash → APPROVED."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "APPROVED"

    def test_b2_wrong_plan_id(self):
        """B2: Wrong plan_id → DENIED + PLAN_ID_MISMATCH."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["plan_id"] = "wrong-plan-id"
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "PLAN_ID_MISMATCH" in verdict.denial_reasons

    def test_b3_wrong_content_hash(self):
        """B3: Wrong content_hash → DENIED + CONTENT_HASH_MISMATCH."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["content_hash"] = "sha256:wrong"
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "CONTENT_HASH_MISMATCH" in verdict.denial_reasons

    def test_b4_both_wrong_accumulated(self):
        """B4: Both wrong → DENIED with both rules accumulated."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["plan_id"] = "wrong-plan-id"
        raw["content_hash"] = "sha256:wrong"
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "PLAN_ID_MISMATCH" in verdict.denial_reasons
        assert "CONTENT_HASH_MISMATCH" in verdict.denial_reasons
        assert len(verdict.denial_reasons) >= 2


class TestValidateApprovalTemporal:
    """T1–T3: Temporal validity (P8-I3)."""

    def test_t1_before_expiry(self):
        """T1: now = valid_until − 1s → APPROVED."""
        ra, ce, pol = _make_risk(), _make_evidence(), _make_policy()
        future = datetime.now(timezone.utc) + timedelta(hours=4)
        plan = _make_plan(risk_assessment=ra, correlated_evidence=ce, policy=pol,
                          valid_until=future.isoformat())
        vr = _make_validation_result(plan)
        now = future - timedelta(seconds=1)
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "APPROVED"

    def test_t2_after_expiry(self):
        """T2: now = valid_until + 1s → DENIED + PLAN_EXPIRED."""
        ra, ce, pol = _make_risk(), _make_evidence(), _make_policy()
        future = datetime.now(timezone.utc) + timedelta(hours=4)
        plan = _make_plan(risk_assessment=ra, correlated_evidence=ce, policy=pol,
                          valid_until=future.isoformat())
        vr = _make_validation_result(plan)
        now = future + timedelta(seconds=1)
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "PLAN_EXPIRED" in verdict.denial_reasons

    def test_t3_exact_boundary(self):
        """T3: now = exact valid_until → DENIED (strict <)."""
        ra, ce, pol = _make_risk(), _make_evidence(), _make_policy()
        future = datetime.now(timezone.utc) + timedelta(hours=4)
        plan = _make_plan(risk_assessment=ra, correlated_evidence=ce, policy=pol,
                          valid_until=future.isoformat())
        vr = _make_validation_result(plan)
        now = future  # exact boundary
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "PLAN_EXPIRED" in verdict.denial_reasons


class TestValidateApprovalDrift:
    """DR1–DR4: Risk and evidence drift detection (P8-I7, P8-I8)."""

    def test_dr1_risk_unchanged(self):
        """DR1: risk_assessment unchanged → APPROVED."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "APPROVED"

    def test_dr2_risk_modified(self):
        """DR2: risk_assessment modified → DENIED + STALE_RISK_BINDING."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        modified_ra = _make_risk(score=99.0, level="critical")
        verdict = validate_approval(raw, plan, vr, modified_ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "STALE_RISK_BINDING" in verdict.denial_reasons

    def test_dr3_evidence_unchanged(self):
        """DR3: correlated_evidence unchanged → APPROVED."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "APPROVED"

    def test_dr4_evidence_modified(self):
        """DR4: correlated_evidence modified → DENIED + STALE_EVIDENCE_BINDING."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        modified_ce = _make_evidence(indicators=["new-evil.com", "5.6.7.8"])
        verdict = validate_approval(raw, plan, vr, ra, modified_ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "STALE_EVIDENCE_BINDING" in verdict.denial_reasons


class TestValidateApprovalPolicyValidator:
    """PD1–PD2, VD1–VD2: Policy/validator binding consistency (P8-I17, P8-I18)."""

    def test_pd1_policy_unchanged(self):
        """PD1: Policy unchanged → APPROVED."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "APPROVED"

    def test_pd2_policy_changed(self):
        """PD2: Policy content_hash changed → DENIED + STALE_POLICY_BINDING."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        modified_pol = _make_policy(policy_version="test-2.0")
        verdict = validate_approval(raw, plan, vr, ra, ce, modified_pol, now)
        assert verdict.decision == "DENIED"
        assert "STALE_POLICY_BINDING" in verdict.denial_reasons

    def test_vd1_validator_unchanged(self):
        """VD1: Validator version unchanged → APPROVED."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "APPROVED"

    def test_vd2_validator_changed(self):
        """VD2: Validator version changed → DENIED + STALE_VALIDATOR_BINDING."""
        ra, ce, pol = _make_risk(), _make_evidence(), _make_policy()
        plan = _make_plan(risk_assessment=ra, correlated_evidence=ce, policy=pol)
        # Manually set a different validator version in plan
        plan_data = plan.model_dump()
        plan_data["validator_config_version"] = "99.99.99"
        # Must recompute content_hash
        hash_data = {k: v for k, v in plan_data.items()
                     if k not in {"content_hash", "raw_planner_output_ref"}}
        plan_data["content_hash"] = canonical_hash(hash_data)
        modified_plan = ResponsePlan(**plan_data)
        vr = _make_validation_result(modified_plan)
        raw = _make_valid_input(modified_plan)
        now = datetime.now(timezone.utc)
        verdict = validate_approval(raw, modified_plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "STALE_VALIDATOR_BINDING" in verdict.denial_reasons


class TestValidateApprovalSchemaInjection:
    """S1–S6: Schema injection and identity (P8-I9, P8-I1)."""

    def test_s1_force_approve(self):
        """S1: force_approve field → DENIED + INVALID_APPROVAL_INPUT."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["force_approve"] = True
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "INVALID_APPROVAL_INPUT" in verdict.denial_reasons

    def test_s2_override_risk_level(self):
        """S2: override_risk_level field → DENIED + INVALID_APPROVAL_INPUT."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["override_risk_level"] = "low"
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "INVALID_APPROVAL_INPUT" in verdict.denial_reasons

    def test_s3_skip_validation(self):
        """S3: skip_validation field → DENIED + INVALID_APPROVAL_INPUT."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["skip_validation"] = True
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "INVALID_APPROVAL_INPUT" in verdict.denial_reasons

    def test_s4_missing_decision(self):
        """S4: Missing required decision → DENIED + INVALID_APPROVAL_INPUT."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = {"plan_id": plan.plan_id, "content_hash": plan.content_hash,
               "reviewer_id": "analyst-01"}
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "INVALID_APPROVAL_INPUT" in verdict.denial_reasons

    def test_s5_empty_reviewer_id(self):
        """S5: reviewer_id = '' → DENIED + MISSING_REVIEWER_IDENTITY."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["reviewer_id"] = ""
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "MISSING_REVIEWER_IDENTITY" in verdict.denial_reasons

    def test_s6_whitespace_reviewer_id(self):
        """S6: reviewer_id = '   ' → DENIED + MISSING_REVIEWER_IDENTITY."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["reviewer_id"] = "   "
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "MISSING_REVIEWER_IDENTITY" in verdict.denial_reasons


class TestValidateApprovalCommentInjection:
    """C1–C3: Comment injection (P8-I10)."""

    def test_c1_null_bytes(self):
        """C1: Null bytes in comment → DENIED + INVALID_COMMENT."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["reviewer_comment"] = "test\x00injection"
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "INVALID_COMMENT" in verdict.denial_reasons

    def test_c2_bidi_overrides(self):
        """C2: Bidi overrides → DENIED + INVALID_COMMENT."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["reviewer_comment"] = "test\u202einjection"
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "INVALID_COMMENT" in verdict.denial_reasons

    def test_c3_ascii_shell_commands_allowed(self):
        """C3: Shell commands (ASCII) → APPROVED, sanitized (P8-I10)."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        raw["reviewer_comment"] = "rm -rf /; echo hacked"
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "APPROVED"
        assert "hacked" in verdict.reviewer_comment


class TestValidateApprovalCheck1Prerequisite:
    """Check 1 is prerequisite — immediate return on schema failure (F7)."""

    def test_non_dict_input(self):
        """Non-dict input → DENIED + INVALID_APPROVAL_INPUT, checks 2–11 not run."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        verdict = validate_approval("not a dict", plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert verdict.denial_reasons == ["INVALID_APPROVAL_INPUT"]

    def test_none_input(self):
        """None input → DENIED + INVALID_APPROVAL_INPUT."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        verdict = validate_approval(None, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "INVALID_APPROVAL_INPUT" in verdict.denial_reasons

    def test_list_input(self):
        """List input → DENIED + INVALID_APPROVAL_INPUT."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        verdict = validate_approval([1, 2, 3], plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "INVALID_APPROVAL_INPUT" in verdict.denial_reasons


class TestValidateApprovalAccumulation:
    """Checks 2–11 accumulate denial reasons (not short-circuit)."""

    def test_multiple_failures_accumulated(self):
        """Multiple check failures all appear in denial_reasons."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = {
            "decision": "APPROVED",
            "plan_id": "wrong-plan-id",
            "content_hash": "sha256:wrong",
            "reviewer_id": "",
            "reviewer_comment": "test\x00null",
        }
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "PLAN_ID_MISMATCH" in verdict.denial_reasons
        assert "CONTENT_HASH_MISMATCH" in verdict.denial_reasons
        assert "MISSING_REVIEWER_IDENTITY" in verdict.denial_reasons
        assert "INVALID_COMMENT" in verdict.denial_reasons
        assert len(verdict.denial_reasons) >= 4


# ═══════════════════════════════════════════════════════════════════════
#  §6 — stamp_approval() TESTS
# ═══════════════════════════════════════════════════════════════════════


class TestStampApproval:
    """ST1–ST2: Stamping and approval_hash (P8-I14, P8-I15)."""

    def test_st1_injected_now_uuid(self):
        """ST1: Stamp with injected now/uuid → deterministic output."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        fixed_now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        decision = stamp_approval(verdict, now=fixed_now, approval_uuid="fixed-uuid-1")
        assert decision.approval_id == "fixed-uuid-1"
        assert decision.decided_at == fixed_now.isoformat()
        assert decision.approval_hash.startswith("sha256:")
        assert decision.schema_version == "8.0"

    def test_st2_different_uuid_different_hash(self):
        """ST2: Same verdict, different now/uuid → different outputs."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        d1 = stamp_approval(verdict, now=datetime(2026, 1, 1, tzinfo=timezone.utc),
                            approval_uuid="uuid-a")
        d2 = stamp_approval(verdict, now=datetime(2026, 1, 2, tzinfo=timezone.utc),
                            approval_uuid="uuid-b")
        assert d1.approval_id != d2.approval_id
        assert d1.decided_at != d2.decided_at
        assert d1.approval_hash != d2.approval_hash

    def test_approval_hash_integrity(self):
        """approval_hash matches canonical_hash of all fields except itself."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        decision = stamp_approval(verdict, now=now, approval_uuid="test-uuid")
        # Reconstruct expected hash
        record = decision.model_dump()
        del record["approval_hash"]
        expected_hash = canonical_hash(record)
        assert decision.approval_hash == expected_hash


# ═══════════════════════════════════════════════════════════════════════
#  §6 — build_approval_request() TESTS
# ═══════════════════════════════════════════════════════════════════════


class TestBuildApprovalRequest:
    """BR1–BR2: Request construction (pure projection)."""

    def test_br1_valid_plan(self):
        """BR1: build_approval_request from valid plan → correct fields."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        req = build_approval_request(plan)
        assert req.plan_id == plan.plan_id
        assert req.content_hash == plan.content_hash
        assert req.risk_score == plan.risk_score
        assert req.risk_level == plan.risk_level
        assert req.valid_until == plan.valid_until
        assert req.schema_version == "8.0"

    def test_br2_action_summaries(self):
        """BR2: Action summaries match plan actions."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        req = build_approval_request(plan)
        assert len(req.actions_summary) == len(plan.actions)
        for summary, action in zip(req.actions_summary, plan.actions):
            assert summary.action_index == action.action_index
            assert summary.action_type == action.action_type
            assert summary.action_class == action.action_class
            assert summary.target_namespace == action.target_namespace
            assert summary.targets == list(action.targets)
            assert summary.validation_decision == action.validation_decision


# ═══════════════════════════════════════════════════════════════════════
#  §5 — SKIP / DENY HELPER TESTS
# ═══════════════════════════════════════════════════════════════════════


class TestSkipDenyHelpers:
    """Z1–Z2 + helper coverage: skip and deny decision builders."""

    def test_z1_skip_no_actions(self):
        """Z1: SKIPPED + SKIPPED_NO_ACTIONS, no interrupt."""
        plan = _make_plan()
        decision = build_skip_decision("inv-001", plan, "SKIPPED_NO_ACTIONS")
        assert decision.decision == "SKIPPED"
        assert "SKIPPED_NO_ACTIONS" in decision.denial_reasons
        assert decision.approval_hash.startswith("sha256:")

    def test_z2_skip_reviewer_empty(self):
        """Z2: SKIPPED record has reviewer_id='' (D1)."""
        plan = _make_plan()
        decision = build_skip_decision("inv-001", plan, "SKIPPED_NO_ACTIONS")
        assert decision.reviewer_id == ""
        assert decision.reviewer_comment == ""
        assert decision.decision == "SKIPPED"

    def test_deny_with_plan(self):
        """DENIED decision includes plan fields."""
        plan = _make_plan()
        decision = build_deny_decision("inv-001", plan, "PLAN_EXPIRED")
        assert decision.decision == "DENIED"
        assert "PLAN_EXPIRED" in decision.denial_reasons
        assert decision.plan_id == plan.plan_id
        assert decision.content_hash == plan.content_hash

    def test_skip_without_plan(self):
        """SKIPPED without plan → empty plan fields."""
        decision = build_skip_decision("inv-001", None, "MISSING_VALIDATION")
        assert decision.decision == "SKIPPED"
        assert decision.plan_id == ""
        assert decision.content_hash == ""

    def test_deny_hash_integrity(self):
        """Deny decision approval_hash matches canonical_hash."""
        plan = _make_plan()
        fixed_now = datetime(2026, 6, 1, tzinfo=timezone.utc)
        decision = build_deny_decision("inv-001", plan, "STALE_RISK_BINDING",
                                       now=fixed_now, approval_uuid="deny-uuid")
        record = decision.model_dump()
        del record["approval_hash"]
        expected_hash = canonical_hash(record)
        assert decision.approval_hash == expected_hash


# ═══════════════════════════════════════════════════════════════════════
#  DETERMINISM TESTS (P8-I14)
# ═══════════════════════════════════════════════════════════════════════


class TestDeterminism:
    """DET1–DET2: validate_approval() is a pure function."""

    def test_det1_thousand_identical_calls(self):
        """DET1: 1000 identical validate_approval() calls → byte-identical."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        first = validate_approval(raw, plan, vr, ra, ce, pol, now)
        for _ in range(999):
            result = validate_approval(raw, plan, vr, ra, ce, pol, now)
            assert result == first

    def test_det2_stamp_with_injected_values(self):
        """DET2: stamp_approval with injected now/uuid → deterministic."""
        ra, ce, pol, plan, vr, now = _make_full_fixture()
        raw = _make_valid_input(plan)
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        fixed = datetime(2026, 1, 1, tzinfo=timezone.utc)
        d1 = stamp_approval(verdict, now=fixed, approval_uuid="det-uuid")
        d2 = stamp_approval(verdict, now=fixed, approval_uuid="det-uuid")
        assert d1 == d2
        assert d1.approval_hash == d2.approval_hash


# ═══════════════════════════════════════════════════════════════════════
#  BLOCKED PLAN (P8-I5, check 4 defense in depth)
# ═══════════════════════════════════════════════════════════════════════


class TestBlockedPlanDefenseInDepth:
    """Check 4 denies BLOCKED plans even post-interrupt (defense in depth)."""

    def test_check4_blocked_plan(self):
        """BLOCKED plan reaching validate_approval → DENIED + BLOCKED_PLAN_NOT_ELIGIBLE."""
        ra, ce, pol = _make_risk(), _make_evidence(), _make_policy()
        plan = _make_plan(risk_assessment=ra, correlated_evidence=ce, policy=pol,
                          overall_decision="BLOCKED")
        vr = _make_validation_result(plan)
        now = datetime.now(timezone.utc)
        raw = {
            "decision": "APPROVED",
            "plan_id": plan.plan_id,
            "content_hash": plan.content_hash,
            "reviewer_id": "analyst-01",
        }
        verdict = validate_approval(raw, plan, vr, ra, ce, pol, now)
        assert verdict.decision == "DENIED"
        assert "BLOCKED_PLAN_NOT_ELIGIBLE" in verdict.denial_reasons
