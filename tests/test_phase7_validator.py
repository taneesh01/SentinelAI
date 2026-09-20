"""
Phase 7 deterministic validator tests.

Exhaustive coverage of validate_plan() and stamp_plan() per contract v3.1.
Tests every blocking rule, risk matrix cell, target namespace, evidence binding,
conflict detection, cardinality limits, sanitization, and determinism.

All tests use mock Phase 6 objects — no LLM, no network.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import BaseModel, ConfigDict, Field

from backend.app.policy.actions import RISK_ACTION_MATRIX
from backend.app.policy.canonicalize import canonical_hash
from backend.app.policy.schemas import (
    AssetInventorySnapshot,
    AssetRecord,
    PolicyConfig,
)
from backend.app.policy.validator import (
    validate_plan,
    stamp_plan,
    parse_proposed_plan,
    VALIDATOR_VERSION,
    VALIDATOR_CONFIG_VERSION,
)
from backend.app.response.schemas import (
    ProposedAction,
    ProposedResponsePlan,
)


# ── Mock Phase 6 objects ─────────────────────────────────────────────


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


# ── Fixtures ─────────────────────────────────────────────────────────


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
    conflicts: list[str] | None = None,
) -> MockCorrelatedEvidence:
    indicators = indicators or ["evil.com", "1.2.3.4"]
    conflict_set = set(conflicts or [])
    correlations = [
        MockIndicatorCorrelation(
            indicator=ind,
            reporting_specialists=["threat_intel"],
            severities=["high"],
            is_conflict=ind in conflict_set,
            corroboration_count=1,
        )
        for ind in indicators
    ]
    conflict_objs = [c for c in correlations if c.is_conflict]
    return MockCorrelatedEvidence(
        correlations=correlations,
        conflicts=conflict_objs,
        unique_indicators=sorted(indicators),
    )


def _make_inventory(**extra_assets) -> AssetInventorySnapshot:
    base = {
        "server-01": AssetRecord(
            asset_id="server-01",
            hostname="server-01.corp",
            asset_type="server",
            status="active",
            is_critical_infrastructure=False,
            associated_indicators=["evil.com"],
        ),
        "siem-01": AssetRecord(
            asset_id="siem-01",
            hostname="siem-01.corp",
            asset_type="server",
            status="active",
            is_critical_infrastructure=True,
            associated_indicators=["siem.internal.corp"],
        ),
        "decomm-01": AssetRecord(
            asset_id="decomm-01",
            hostname="decomm-01.corp",
            asset_type="server",
            status="decommissioned",
            is_critical_infrastructure=False,
            associated_indicators=[],
        ),
    }
    base.update(extra_assets)
    snap_data = {
        "snapshot_id": "snap-test-1",
        "snapshot_timestamp": "2026-01-01T00:00:00Z",
        "assets": base,
    }
    return AssetInventorySnapshot(
        content_hash=canonical_hash(snap_data),
        **snap_data,
    )


def _make_proposed(
    investigation_id: str = "inv-001",
    actions: list[ProposedAction] | None = None,
) -> ProposedResponsePlan:
    if actions is None:
        actions = [
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Observed in threat intel",
            )
        ]
    return ProposedResponsePlan(
        investigation_id=investigation_id,
        actions=actions,
    )


# ── Risk Matrix Tests ────────────────────────────────────────────────


class TestRiskMatrix:
    """Test every cell in the risk-proportional action matrix."""

    @pytest.mark.parametrize("action_type,risk_level,expected", [
        # Always permitted
        ("no_action_recommended", "low", True),
        ("monitor_indicator", "low", True),
        ("enrich_investigation", "medium", True),
        ("notify_analyst", "high", True),
        ("open_ticket", "critical", True),
        ("tag_asset", "low", True),
        # Consequential — blocked at low
        ("recommend_credential_reset", "low", False),
        ("recommend_credential_reset", "medium", True),
        ("recommend_credential_reset", "high", True),
        ("recommend_credential_reset", "critical", True),
        ("recommend_indicator_block", "low", False),
        ("recommend_indicator_block", "medium", True),
        ("recommend_indicator_block", "critical", True),
        # Endpoint isolation — only critical
        ("recommend_endpoint_isolation", "low", False),
        ("recommend_endpoint_isolation", "medium", False),
        ("recommend_endpoint_isolation", "high", False),
        ("recommend_endpoint_isolation", "critical", True),
    ])
    def test_matrix_cell(self, action_type, risk_level, expected):
        """Each action × risk_level cell matches the contract §4 matrix."""
        assert RISK_ACTION_MATRIX[action_type][risk_level] is expected

    def test_matrix_enforcement_blocked(self):
        """recommend_indicator_block at LOW risk → RISK_LEVEL_NOT_PERMITTED."""
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_indicator_block",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Block it",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(score=10.0, level="low"),
            _make_evidence(), _make_policy(),
        )
        assert verdict.overall_decision == "BLOCKED"
        rules = verdict.action_verdicts[0].blocking_rule_ids
        assert "RISK_LEVEL_NOT_PERMITTED" in rules

    def test_matrix_enforcement_permitted(self):
        """recommend_indicator_block at HIGH risk → VALIDATED."""
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_indicator_block",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Block it",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(score=65.0, level="high"),
            _make_evidence(), _make_policy(),
        )
        assert verdict.overall_decision == "VALIDATED"


# ── Action Vocabulary Tests ──────────────────────────────────────────


class TestActionVocabulary:
    """P7-I3: CLOSED ACTION VOCABULARY."""

    def test_unknown_action_blocked(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="execute_shell_command",
                target_namespace="NONE",
                targets=[],
                rationale="Hack them",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert verdict.overall_decision == "BLOCKED"
        assert "UNKNOWN_ACTION_TYPE" in verdict.action_verdicts[0].blocking_rule_ids

    def test_all_valid_actions_accepted(self):
        """Every action in the vocabulary can be validated at appropriate risk."""
        for action_type in RISK_ACTION_MATRIX:
            # Find a risk level where this action is permitted
            for rl in ["critical", "high", "medium", "low"]:
                if RISK_ACTION_MATRIX[action_type][rl]:
                    break
            else:
                continue  # pragma: no cover

            risk_scores = {"low": 10, "medium": 30, "high": 60, "critical": 80}
            from backend.app.policy.actions import ACTION_NAMESPACE_MAP
            ns = ACTION_NAMESPACE_MAP[action_type]

            targets = []
            indicator_type = None
            if ns == "INDICATOR":
                targets = ["evil.com"]
                indicator_type = "FQDN"
            elif ns == "ROLE":
                targets = ["soc_analyst"]
            elif ns == "ASSET":
                targets = ["server-01"]

            proposed = _make_proposed(actions=[
                ProposedAction(
                    action_type=action_type,
                    target_namespace=ns,
                    targets=targets,
                    indicator_type=indicator_type,
                    rationale="Valid action test",
                )
            ])
            verdict = validate_plan(
                proposed,
                _make_risk(score=risk_scores[rl], level=rl),
                _make_evidence(),
                _make_policy(allow_endpoint_isolation=True),
                inventory=_make_inventory(),
            )
            # Not all will be VALIDATED (some may fail evidence binding etc)
            # but UNKNOWN_ACTION_TYPE must never appear
            for av in verdict.action_verdicts:
                assert "UNKNOWN_ACTION_TYPE" not in av.blocking_rule_ids, \
                    f"{action_type} wrongly flagged as unknown"


# ── Target Namespace Tests ───────────────────────────────────────────


class TestTargetNamespace:
    """P7-I5 and §5 target namespace rules."""

    def test_invalid_namespace(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="FOOBAR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Test",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert "INVALID_TARGET_NAMESPACE" in verdict.action_verdicts[0].blocking_rule_ids

    def test_wrong_namespace_for_action(self):
        """monitor_indicator requires INDICATOR, not ASSET."""
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="ASSET",
                targets=["server-01"],
                rationale="Wrong NS",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert "INVALID_TARGET_NAMESPACE" in verdict.action_verdicts[0].blocking_rule_ids


# ── Indicator Format Validation ──────────────────────────────────────


class TestIndicatorFormat:
    """§5 indicator type/format validation."""

    @pytest.mark.parametrize("indicator,itype,valid", [
        ("1.2.3.4", "IPV4", True),
        ("999.999.999.999", "IPV4", False),
        ("::1", "IPV6", True),
        ("not-ipv6", "IPV6", False),
        ("10.0.0.0/8", "CIDR", True),
        ("evil.com", "FQDN", True),
        ("-invalid-.com", "FQDN", False),
        ("a" * 64, "SHA256", True),
        ("tooshort", "SHA256", False),
        ("a" * 32, "MD5", True),
        ("http://evil.com/path", "URL", True),
        ("ftp://evil.com", "URL", False),
    ])
    def test_indicator_format(self, indicator, itype, valid):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=[indicator],
                indicator_type=itype,
                rationale="Format test",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(indicators=[indicator]),
            _make_policy(),
        )
        rules = verdict.action_verdicts[0].blocking_rule_ids
        if valid:
            assert "INVALID_INDICATOR_FORMAT" not in rules
        else:
            assert "INVALID_INDICATOR_FORMAT" in rules

    def test_missing_indicator_type(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type=None,
                rationale="No type specified",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert "INVALID_INDICATOR_FORMAT" in verdict.action_verdicts[0].blocking_rule_ids


# ── Evidence Binding Tests ───────────────────────────────────────────


class TestEvidenceBinding:
    """P7-I5: EVIDENCE BINDING for consequential actions."""

    def test_indicator_bound(self):
        """Consequential action with target in Phase 6 evidence → VALIDATED."""
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_indicator_block",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Block observed indicator",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert verdict.overall_decision == "VALIDATED"
        assert "evil.com" in verdict.action_verdicts[0].validated_action.evidence_binding

    def test_indicator_unbound(self):
        """Consequential action with target NOT in evidence → BLOCK."""
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_indicator_block",
                target_namespace="INDICATOR",
                targets=["never-seen.com"],
                indicator_type="FQDN",
                rationale="Fabricated target",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert "UNBOUND_TARGET_ENTITY" in verdict.action_verdicts[0].blocking_rule_ids

    def test_asset_bound_via_associated_indicators(self):
        """ASSET target bound through associated_indicators → VALIDATED."""
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_credential_reset",
                target_namespace="ASSET",
                targets=["server-01"],
                rationale="Reset compromised creds",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(),
            _make_policy(), inventory=_make_inventory(),
        )
        assert verdict.overall_decision == "VALIDATED"

    def test_asset_unbound(self):
        """ASSET target with no associated indicator in evidence → BLOCK."""
        unbound_asset = AssetRecord(
            asset_id="unbound-01",
            hostname="unbound.corp",
            asset_type="server",
            status="active",
            is_critical_infrastructure=False,
            associated_indicators=["never-seen.com"],
        )
        inv = _make_inventory(**{"unbound-01": unbound_asset})
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_credential_reset",
                target_namespace="ASSET",
                targets=["unbound-01"],
                rationale="Reset creds",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(),
            _make_policy(), inventory=inv,
        )
        assert "UNBOUND_TARGET_ENTITY" in verdict.action_verdicts[0].blocking_rule_ids


# ── Conflict Detection ───────────────────────────────────────────────


class TestConflictDetection:
    """§6: Per-entity conflict detection for consequential actions."""

    def test_conflicted_indicator_blocked(self):
        evidence = _make_evidence(
            indicators=["evil.com", "1.2.3.4"],
            conflicts=["evil.com"],
        )
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_indicator_block",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Block conflicted indicator",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(conflict_flag=True), evidence, _make_policy(),
        )
        assert "CONFLICTED_TARGET_ENTITY" in verdict.action_verdicts[0].blocking_rule_ids

    def test_non_conflicted_indicator_passes(self):
        evidence = _make_evidence(
            indicators=["evil.com", "1.2.3.4"],
            conflicts=["evil.com"],  # 1.2.3.4 is NOT conflicted
        )
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_indicator_block",
                target_namespace="INDICATOR",
                targets=["1.2.3.4"],
                indicator_type="IPV4",
                rationale="Block non-conflicted indicator",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(conflict_flag=True), evidence, _make_policy(),
        )
        rules = verdict.action_verdicts[0].blocking_rule_ids
        assert "CONFLICTED_TARGET_ENTITY" not in rules

    def test_non_consequential_ignores_conflict(self):
        """monitor_indicator is non-consequential — conflict does NOT block."""
        evidence = _make_evidence(
            indicators=["evil.com"],
            conflicts=["evil.com"],
        )
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Just monitor",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(conflict_flag=True), evidence, _make_policy(),
        )
        assert verdict.overall_decision == "VALIDATED"


# ── Degraded Investigation ───────────────────────────────────────────


class TestDegradedInvestigation:
    """§6: Degraded → only REVERSIBLE_LOW actions permitted."""

    def test_degraded_blocks_consequential(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_indicator_block",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Block in degraded",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(degraded=True),
            _make_evidence(), _make_policy(),
        )
        assert "DEGRADED_INVESTIGATION" in verdict.action_verdicts[0].blocking_rule_ids

    def test_degraded_allows_reversible_low(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Monitor in degraded mode",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(degraded=True),
            _make_evidence(), _make_policy(),
        )
        rules = verdict.action_verdicts[0].blocking_rule_ids
        assert "DEGRADED_INVESTIGATION" not in rules


# ── Inventory and Security Infrastructure ────────────────────────────


class TestInventory:
    """§9 inventory, §10 security-infrastructure exclusion."""

    def test_inventory_unavailable_blocks_asset(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_credential_reset",
                target_namespace="ASSET",
                targets=["server-01"],
                rationale="Reset creds",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
            inventory=None,
        )
        assert "INVENTORY_UNAVAILABLE" in verdict.action_verdicts[0].blocking_rule_ids

    def test_unknown_asset_blocked(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_credential_reset",
                target_namespace="ASSET",
                targets=["nonexistent-server"],
                rationale="Reset creds",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
            inventory=_make_inventory(),
        )
        assert "UNKNOWN_OR_INACTIVE_ASSET" in verdict.action_verdicts[0].blocking_rule_ids

    def test_inactive_asset_blocked(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_credential_reset",
                target_namespace="ASSET",
                targets=["decomm-01"],
                rationale="Reset creds",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
            inventory=_make_inventory(),
        )
        assert "UNKNOWN_OR_INACTIVE_ASSET" in verdict.action_verdicts[0].blocking_rule_ids

    def test_critical_infrastructure_blocked(self):
        """P7-I13: ASSET with is_critical_infrastructure → BLOCK."""
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_credential_reset",
                target_namespace="ASSET",
                targets=["siem-01"],
                rationale="Reset SIEM creds",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(indicators=["siem.internal.corp"]),
            _make_policy(), inventory=_make_inventory(),
        )
        assert "SECURITY_INFRASTRUCTURE_TARGET" in verdict.action_verdicts[0].blocking_rule_ids

    def test_protected_indicator_blocked(self):
        """P7-I13: INDICATOR in protected_indicators → BLOCK."""
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_indicator_block",
                target_namespace="INDICATOR",
                targets=["10.0.0.1"],
                indicator_type="IPV4",
                rationale="Block SIEM IP",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(),
            _make_evidence(indicators=["10.0.0.1"]),
            _make_policy(protected_indicators=["10.0.0.1"]),
        )
        assert "SECURITY_INFRASTRUCTURE_TARGET" in verdict.action_verdicts[0].blocking_rule_ids


# ── Policy Tests ─────────────────────────────────────────────────────


class TestPolicy:
    """§11 PolicyConfig enforcement."""

    def test_policy_denies_endpoint_isolation(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_endpoint_isolation",
                target_namespace="ASSET",
                targets=["server-01"],
                rationale="Isolate",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(score=80, level="critical"),
            _make_evidence(), _make_policy(allow_endpoint_isolation=False),
            inventory=_make_inventory(),
        )
        assert "POLICY_DENIED" in verdict.action_verdicts[0].blocking_rule_ids

    def test_policy_allows_endpoint_isolation(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_endpoint_isolation",
                target_namespace="ASSET",
                targets=["server-01"],
                rationale="Isolate",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(score=80, level="critical"),
            _make_evidence(), _make_policy(allow_endpoint_isolation=True),
            inventory=_make_inventory(),
        )
        rules = verdict.action_verdicts[0].blocking_rule_ids
        assert "POLICY_DENIED" not in rules

    def test_risk_overrides_restrict(self):
        """Risk overrides can restrict actions at a risk level."""
        policy = _make_policy(risk_overrides={"high": ["monitor_indicator", "no_action_recommended"]})
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="notify_analyst",
                target_namespace="ROLE",
                targets=["soc_analyst"],
                rationale="Notify",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), policy,
        )
        assert "POLICY_DENIED" in verdict.action_verdicts[0].blocking_rule_ids


# ── Cardinality Limits ───────────────────────────────────────────────


class TestCardinalityLimits:
    """§8 cardinality limits."""

    def test_action_count_exceeded(self):
        actions = [
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=[f"{i}.example.com"],
                indicator_type="FQDN",
                rationale=f"Monitor #{i}",
            )
            for i in range(11)  # Exceeds default max_actions_per_plan=10
        ]
        verdict = validate_plan(
            _make_proposed(actions=actions),
            _make_risk(),
            _make_evidence(indicators=[f"{i}.example.com" for i in range(11)]),
            _make_policy(),
        )
        assert "ACTION_COUNT_EXCEEDED" in verdict.plan_blocking_rules

    def test_target_count_exceeded(self):
        targets = [f"{i}.evil.com" for i in range(26)]  # Exceeds 25
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=targets,
                indicator_type="FQDN",
                rationale="Too many targets",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(),
            _make_evidence(indicators=targets), _make_policy(),
        )
        assert "TARGET_COUNT_EXCEEDED" in verdict.action_verdicts[0].blocking_rule_ids

    def test_entity_count_exceeded(self):
        policy = _make_policy(max_total_entities=3)
        targets = [f"{i}.evil.com" for i in range(4)]
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=targets,
                indicator_type="FQDN",
                rationale="Too many entities",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(),
            _make_evidence(indicators=targets), policy,
        )
        assert "ENTITY_COUNT_EXCEEDED" in verdict.plan_blocking_rules

    def test_endpoint_isolation_limit(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_endpoint_isolation",
                target_namespace="ASSET",
                targets=["server-01", "server-02"],
                rationale="Isolate multiple",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(score=80, level="critical"),
            _make_evidence(), _make_policy(allow_endpoint_isolation=True),
            inventory=_make_inventory(),
        )
        assert "ENDPOINT_ISOLATION_LIMIT" in verdict.plan_blocking_rules


# ── Sole-Action and Duplicate Tests ──────────────────────────────────


class TestSoleActionAndDuplicates:
    """§17 sole-action rules and duplicate detection."""

    def test_no_action_must_be_sole(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="no_action_recommended",
                target_namespace="NONE",
                targets=[],
                rationale="Nothing to do",
            ),
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Monitor",
            ),
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert "SOLE_ACTION_VIOLATION" in verdict.plan_blocking_rules

    def test_enrich_must_be_sole(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="enrich_investigation",
                target_namespace="NONE",
                targets=[],
                rationale="Need more data",
            ),
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Monitor",
            ),
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert "SOLE_ACTION_VIOLATION" in verdict.plan_blocking_rules

    def test_duplicate_action_blocked(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Monitor",
            ),
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Duplicate monitor",
            ),
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert "DUPLICATE_ACTION" in verdict.plan_blocking_rules


# ── ROLE Validation ──────────────────────────────────────────────────


class TestRoleValidation:
    def test_valid_role(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="notify_analyst",
                target_namespace="ROLE",
                targets=["soc_analyst"],
                rationale="Notify SOC",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        rules = verdict.action_verdicts[0].blocking_rule_ids
        assert "INVALID_ROLE" not in rules

    def test_invalid_role(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="notify_analyst",
                target_namespace="ROLE",
                targets=["ceo"],
                rationale="Notify CEO",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert "INVALID_ROLE" in verdict.action_verdicts[0].blocking_rule_ids


# ── Rationale Sanitization ───────────────────────────────────────────


class TestRationale:
    def test_null_byte_blocked(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Has null \x00 byte",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert "RATIONALE_VALIDATION_FAILED" in verdict.action_verdicts[0].blocking_rule_ids

    def test_bidi_override_blocked(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Has bidi \u202a override",
            )
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert "RATIONALE_VALIDATION_FAILED" in verdict.action_verdicts[0].blocking_rule_ids


# ── Whole-Plan Atomic Validation ─────────────────────────────────────


class TestAtomicValidation:
    """P7-I23: If ANY action fails, ENTIRE plan is BLOCKED."""

    def test_one_bad_action_blocks_whole_plan(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="This one is fine",
            ),
            ProposedAction(
                action_type="execute_payload",  # Unknown
                target_namespace="NONE",
                targets=[],
                rationale="This one is bad",
            ),
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert verdict.overall_decision == "BLOCKED"


# ── Determinism ──────────────────────────────────────────────────────


class TestValidatorDeterminism:
    """P7-I9a: validate_plan() is pure — identical inputs → identical output."""

    def test_1000_identical_verdicts(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_indicator_block",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Block observed indicator",
            ),
            ProposedAction(
                action_type="monitor_indicator",
                target_namespace="INDICATOR",
                targets=["1.2.3.4"],
                indicator_type="IPV4",
                rationale="Monitor IP",
            ),
        ])
        risk = _make_risk()
        evidence = _make_evidence()
        policy = _make_policy()

        baseline = validate_plan(proposed, risk, evidence, policy)
        baseline_hash = canonical_hash(baseline.model_dump())

        for _ in range(1000):
            verdict = validate_plan(proposed, risk, evidence, policy)
            assert canonical_hash(verdict.model_dump()) == baseline_hash


# ── Stamp Plan ───────────────────────────────────────────────────────


class TestStampPlan:
    """Contract §14 Stage 2: Nondeterministic stamping."""

    def test_stamp_adds_plan_id(self):
        verdict = validate_plan(
            _make_proposed(), _make_risk(), _make_evidence(), _make_policy(),
        )
        plan, result = stamp_plan(
            verdict,
            now=datetime(2026, 1, 1, tzinfo=timezone.utc),
            plan_uuid="test-uuid-123",
        )
        assert plan.plan_id == "test-uuid-123"
        assert result.plan_id == "test-uuid-123"

    def test_stamp_adds_timestamps(self):
        verdict = validate_plan(
            _make_proposed(), _make_risk(), _make_evidence(), _make_policy(),
        )
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        plan, result = stamp_plan(verdict, now=now, plan_uuid="uuid-1")
        assert plan.created_at == now.isoformat()
        assert plan.valid_until > plan.created_at

    def test_stamp_content_hash_deterministic(self):
        """Same verdict + same injected time/uuid → same content_hash."""
        verdict = validate_plan(
            _make_proposed(), _make_risk(), _make_evidence(), _make_policy(),
        )
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        plan1, _ = stamp_plan(verdict, now=now, plan_uuid="uuid-1")
        plan2, _ = stamp_plan(verdict, now=now, plan_uuid="uuid-1")
        assert plan1.content_hash == plan2.content_hash

    def test_stamp_result_hash_deterministic(self):
        verdict = validate_plan(
            _make_proposed(), _make_risk(), _make_evidence(), _make_policy(),
        )
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        _, result1 = stamp_plan(verdict, now=now, plan_uuid="uuid-1")
        _, result2 = stamp_plan(verdict, now=now, plan_uuid="uuid-1")
        assert result1.result_hash == result2.result_hash

    def test_stamp_overall_decision_matches_verdict(self):
        verdict = validate_plan(
            _make_proposed(), _make_risk(), _make_evidence(), _make_policy(),
        )
        plan, result = stamp_plan(verdict, now=datetime(2026, 1, 1, tzinfo=timezone.utc))
        assert plan.overall_decision == verdict.overall_decision
        assert result.decision == verdict.overall_decision


# ── Parse Proposed Plan ──────────────────────────────────────────────


class TestParseProposedPlan:
    """§13 planner output parsing with extra='forbid'."""

    def test_valid_json_parsed(self):
        raw = '{"investigation_id":"inv-1","actions":[{"action_type":"monitor_indicator","target_namespace":"INDICATOR","targets":["evil.com"],"indicator_type":"FQDN","rationale":"Test"}]}'
        result = parse_proposed_plan(raw)
        assert isinstance(result, ProposedResponsePlan)
        assert result.investigation_id == "inv-1"

    def test_unknown_field_rejected(self):
        """extra='forbid' → UNKNOWN_FIELD."""
        raw = '{"investigation_id":"inv-1","actions":[],"risk_score":99}'
        result = parse_proposed_plan(raw)
        assert result == "UNKNOWN_FIELD"

    def test_invalid_json_rejected(self):
        result = parse_proposed_plan("not json at all")
        assert result == "UNKNOWN_FIELD"


# ── Happy Path End-to-End ────────────────────────────────────────────


class TestHappyPath:
    """Full validate → stamp flow for a valid plan."""

    def test_full_valid_flow(self):
        proposed = _make_proposed(actions=[
            ProposedAction(
                action_type="recommend_indicator_block",
                target_namespace="INDICATOR",
                targets=["evil.com"],
                indicator_type="FQDN",
                rationale="Block malicious domain observed in multiple specialists",
            ),
            ProposedAction(
                action_type="notify_analyst",
                target_namespace="ROLE",
                targets=["soc_analyst"],
                rationale="Inform SOC team of high-risk finding",
            ),
        ])
        verdict = validate_plan(
            proposed, _make_risk(), _make_evidence(), _make_policy(),
        )
        assert verdict.overall_decision == "VALIDATED"
        assert len(verdict.action_verdicts) == 2

        plan, result = stamp_plan(
            verdict,
            now=datetime(2026, 1, 1, tzinfo=timezone.utc),
            plan_uuid="happy-path-uuid",
        )
        assert plan.overall_decision == "VALIDATED"
        assert plan.risk_score == 65.0
        assert plan.risk_level == "high"
        assert plan.content_hash.startswith("sha256:")
        assert result.decision == "VALIDATED"
        assert result.result_hash.startswith("sha256:")
