"""
Response planning schemas for Phase 7.

Contract v3.1 §13: Planner output schemas (ProposedAction, ProposedResponsePlan)
and validator output schemas (ValidatedAction, ResponsePlan, ValidationResult).

No LLM, no network, no subprocess, no side effects.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


# ── Planner Output Schemas ───────────────────────────────────────────
# What the LLM produces. extra="forbid" ensures authoritative field
# injection causes BLOCK with UNKNOWN_FIELD (contract §13).


class ProposedAction(BaseModel):
    """A single action proposed by the LLM planner."""

    model_config = ConfigDict(extra="forbid")

    action_type: str
    target_namespace: str
    targets: list[str] = Field(default_factory=list)
    indicator_type: str | None = None
    rationale: str = Field(max_length=2000)
    priority: Literal["low", "medium", "high", "critical"] = "medium"


class ProposedResponsePlan(BaseModel):
    """Complete response plan proposed by the LLM planner."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: str
    actions: list[ProposedAction]
    schema_version: str = "7.0"


# ── Validator Output Schemas ─────────────────────────────────────────


class ValidatedAction(BaseModel):
    """A single action after deterministic validation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action_index: int
    action_type: str
    action_class: str
    target_namespace: str
    targets: list[str]
    indicator_type: str | None
    rationale: str
    priority: Literal["low", "medium", "high", "critical"]
    evidence_binding: list[str]
    conflict_status: dict[str, bool]
    validation_decision: Literal["VALIDATED", "BLOCKED"]
    blocking_rules: list[str]


class RawPlannerOutputRef(BaseModel):
    """Reference to the raw LLM planner output for forensic audit."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    storage_uri: str | None = None
    content_sha256: str
    planner_model_id: str
    planner_model_version: str
    invocation_timestamp: str


class ResponsePlan(BaseModel):
    """Validated and stamped response plan."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    plan_id: str
    investigation_id: str
    schema_version: str = "7.0"
    created_at: str
    valid_until: str
    risk_score: float
    risk_level: str
    degraded: bool
    conflict_detected: bool
    actions: list[ValidatedAction]
    risk_assessment_hash: str
    evidence_set_id: str
    inventory_snapshot_id: str | None
    policy_version: str
    policy_config_hash: str
    validator_config_version: str
    content_hash: str
    overall_decision: Literal["VALIDATED", "BLOCKED"]
    plan_blocking_rules: list[str]
    raw_planner_output_ref: RawPlannerOutputRef


class ActionValidationResult(BaseModel):
    """Per-action validation result."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action_index: int
    decision: Literal["VALIDATED", "BLOCKED"]
    blocking_rule_ids: list[str]


class ValidationResult(BaseModel):
    """Complete validation result for audit trail."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = "7.0"
    plan_id: str
    content_hash: str
    result_hash: str
    decision: Literal["VALIDATED", "BLOCKED"]
    validator_version: str
    validator_config_version: str
    policy_version: str
    policy_config_hash: str
    validated_at: str
    per_action_results: list[ActionValidationResult]
    plan_level_blocking_rule_ids: list[str]


# ── Intermediate: Pure Validation Verdict ────────────────────────────
# Output of validate_plan() — the pure deterministic stage (contract §14).
# Does NOT contain plan_id, created_at, valid_until, content_hash.


class ActionVerdict(BaseModel):
    """Per-action validation verdict from the pure validation stage."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action_index: int
    validated_action: ValidatedAction
    decision: Literal["VALIDATED", "BLOCKED"]
    blocking_rule_ids: list[str]


class ValidationVerdict(BaseModel):
    """Output of validate_plan() — pure deterministic, no clock/UUID.

    Contract §14: This is the output of the pure validation stage.
    It is then fed to stamp_plan() which adds nondeterministic fields.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: str
    risk_score: float
    risk_level: str
    degraded: bool
    conflict_detected: bool
    action_verdicts: list[ActionVerdict]
    overall_decision: Literal["VALIDATED", "BLOCKED"]
    plan_blocking_rules: list[str]
    risk_assessment_hash: str
    evidence_set_id: str
    inventory_snapshot_id: str | None
    policy_version: str
    policy_config_hash: str
    validator_config_version: str
    raw_planner_json: str  # raw JSON string of planner output for forensic ref
