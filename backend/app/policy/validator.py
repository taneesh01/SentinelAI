"""
Deterministic response validator for Phase 7.

Contract v3.1 §14: Two-stage architecture:
  Stage 1: validate_plan() — Pure deterministic. No clock, no UUID, no I/O.
  Stage 2: stamp_plan()    — Thin nondeterministic issuer. Clock + UUID only.

Security invariants enforced:
  P7-I1  LLM NON-AUTHORITY
  P7-I2  VALIDATOR AUTHORITY
  P7-I3  CLOSED ACTION VOCABULARY
  P7-I5  EVIDENCE BINDING
  P7-I7  POLICY BINDING
  P7-I8  FAIL CLOSED
  P7-I9a VALIDATOR DETERMINISM (validate_plan only)
  P7-I10 NO SIDE EFFECTS
  P7-I13 SECURITY-INFRASTRUCTURE EXCLUSION
  P7-I16 RISK PROPORTIONALITY
  P7-I20 PLANNER-COMPROMISE RESISTANCE
  P7-I23 WHOLE-PLAN ATOMIC VALIDATION

No LLM, no network, no subprocess, no filesystem write.
"""
from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import ValidationError as PydanticValidationError

from backend.app.policy.actions import (
    ACTION_CLASS_MAP,
    ACTION_NAMESPACE_MAP,
    ACTION_TYPES,
    CONSEQUENTIAL_ACTIONS,
    NOTIFICATION_ROLES,
    RISK_ACTION_MATRIX,
    SOLE_ACTION_TYPES,
    TTL_SECONDS,
)
from backend.app.policy.canonicalize import canonical_hash, canonical_hash_excluding
from backend.app.policy.sanitize import SanitizationError, sanitize_rationale
from backend.app.policy.schemas import AssetInventorySnapshot, PolicyConfig
from backend.app.response.schemas import (
    ActionValidationResult,
    ActionVerdict,
    ProposedResponsePlan,
    RawPlannerOutputRef,
    ResponsePlan,
    ValidatedAction,
    ValidationResult,
    ValidationVerdict,
)

VALIDATOR_VERSION = "7.0.0"
VALIDATOR_CONFIG_VERSION = "7.0.0"

# ── Indicator format validation ──────────────────────────────────────

_FQDN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MD5_RE = re.compile(r"^[0-9a-f]{32}$")
_URL_RE = re.compile(r"^https?://\S+$", re.IGNORECASE)


def _validate_indicator_format(value: str, indicator_type: str | None) -> str | None:
    """Validate indicator format. Returns blocking rule ID or None if valid."""
    if indicator_type is None:
        return "INVALID_INDICATOR_FORMAT"

    indicator_type_upper = indicator_type.upper()
    normalized = value.strip().lower()

    if indicator_type_upper == "IPV4":
        try:
            addr = ipaddress.IPv4Address(normalized)
            return None
        except (ipaddress.AddressValueError, ValueError):
            return "INVALID_INDICATOR_FORMAT"

    if indicator_type_upper == "IPV6":
        try:
            addr = ipaddress.IPv6Address(normalized)
            return None
        except (ipaddress.AddressValueError, ValueError):
            return "INVALID_INDICATOR_FORMAT"

    if indicator_type_upper == "CIDR":
        try:
            net = ipaddress.ip_network(normalized, strict=False)
            return None
        except (ipaddress.AddressValueError, ValueError):
            return "INVALID_INDICATOR_FORMAT"

    if indicator_type_upper == "FQDN":
        if _FQDN_RE.match(normalized):
            return None
        return "INVALID_INDICATOR_FORMAT"

    if indicator_type_upper == "SHA256":
        if _SHA256_RE.match(normalized):
            return None
        return "INVALID_INDICATOR_FORMAT"

    if indicator_type_upper == "MD5":
        if _MD5_RE.match(normalized):
            return None
        return "INVALID_INDICATOR_FORMAT"

    if indicator_type_upper == "URL":
        if _URL_RE.match(value.strip()):
            return None
        return "INVALID_INDICATOR_FORMAT"

    return "INVALID_INDICATOR_FORMAT"


# ── Stage 1: Pure Deterministic Validation ───────────────────────────


def validate_plan(
    proposed: ProposedResponsePlan,
    risk_assessment: Any,
    correlated_evidence: Any,
    policy: PolicyConfig,
    inventory: AssetInventorySnapshot | None = None,
    parse_blocking_rules: list[str] | None = None,
    raw_planner_override: str | None = None,
) -> ValidationVerdict:
    """Pure deterministic validation of a proposed response plan.

    Contract §14 Stage 1: This function is a PURE FUNCTION.
    - No clock reads
    - No UUID generation
    - No I/O
    - Identical inputs → byte-identical output

    Args:
        proposed: Parsed planner output.
        risk_assessment: Phase 6 RiskAssessment instance.
        correlated_evidence: Phase 6 CorrelatedEvidence instance.
        policy: Static PolicyConfig.
        inventory: Optional AssetInventorySnapshot.
        parse_blocking_rules: Optional list of blocking rule IDs from
            pre-validation parsing (e.g. UNKNOWN_FIELD). These are added
            to plan-level blocking rules and force BLOCKED verdict.
        raw_planner_override: If provided, used as the raw_planner_json
            for forensic capture instead of proposed.model_dump_json().
            Use when the original planner output failed strict parsing
            and the proposed plan is a sanitized fallback.

    Returns:
        ValidationVerdict with per-action and plan-level decisions.
    """
    risk_level: str = risk_assessment.risk_level
    degraded: bool = risk_assessment.degraded
    conflict_flag: bool = risk_assessment.conflict_flag

    # Build normalized indicator → conflict lookup from Phase 6
    indicator_conflict_map: dict[str, bool] = {}
    for corr in correlated_evidence.correlations:
        normalized = corr.indicator.strip().lower()
        indicator_conflict_map[normalized] = corr.is_conflict

    unique_indicators_set: set[str] = {
        ind.strip().lower() for ind in correlated_evidence.unique_indicators
    }

    # Compute hashes deterministically
    ra_hash = canonical_hash(risk_assessment)
    evidence_id = canonical_hash(correlated_evidence)
    policy_hash = policy.content_hash

    # ── Plan-level checks ────────────────────────────────────────────
    plan_blocking_rules: list[str] = list(parse_blocking_rules) if parse_blocking_rules else []

    actions = proposed.actions
    num_actions = len(actions)

    # Cardinality: max actions
    if num_actions > policy.max_actions_per_plan:
        plan_blocking_rules.append("ACTION_COUNT_EXCEEDED")

    # Sole-action checks
    sole_action_types_in_plan = [
        a.action_type for a in actions if a.action_type in SOLE_ACTION_TYPES
    ]
    if sole_action_types_in_plan and num_actions > 1:
        plan_blocking_rules.append("SOLE_ACTION_VIOLATION")

    # Enrichment count
    enrich_count = sum(1 for a in actions if a.action_type == "enrich_investigation")
    if enrich_count > 1:
        plan_blocking_rules.append("SOLE_ACTION_VIOLATION")

    # Endpoint isolation count
    isolation_targets = []
    for a in actions:
        if a.action_type == "recommend_endpoint_isolation":
            isolation_targets.extend(a.targets)
    if len(isolation_targets) > 1:
        plan_blocking_rules.append("ENDPOINT_ISOLATION_LIMIT")

    # Total entity count
    all_targets: list[str] = []
    for a in actions:
        all_targets.extend(a.targets)
    distinct_entities = set(t.strip().lower() for t in all_targets)
    if len(distinct_entities) > policy.max_total_entities:
        plan_blocking_rules.append("ENTITY_COUNT_EXCEEDED")

    # Duplicate action detection
    seen_action_targets: set[tuple[str, str]] = set()
    has_duplicates = False
    for a in actions:
        if a.targets:
            for t in a.targets:
                key = (a.action_type, t.strip().lower())
                if key in seen_action_targets:
                    has_duplicates = True
                seen_action_targets.add(key)
        else:
            # Actions with no targets: duplicate if same action_type appears twice
            key = (a.action_type, "")
            if key in seen_action_targets:
                has_duplicates = True
            seen_action_targets.add(key)
    if has_duplicates:
        plan_blocking_rules.append("DUPLICATE_ACTION")

    # ── Per-action validation ────────────────────────────────────────
    action_verdicts: list[ActionVerdict] = []

    for idx, action in enumerate(actions):
        blocking_rules: list[str] = []
        evidence_binding: list[str] = []
        conflict_status: dict[str, bool] = {}

        action_type = action.action_type
        target_ns = action.target_namespace.upper() if action.target_namespace else ""
        targets = action.targets

        # 1. Unknown action type
        if action_type not in ACTION_TYPES:
            blocking_rules.append("UNKNOWN_ACTION_TYPE")
            # Still validate remaining rules for audit completeness
            action_verdicts.append(_make_action_verdict(
                idx, action, blocking_rules, evidence_binding, conflict_status,
            ))
            continue

        # 2. Target namespace validation
        expected_ns = ACTION_NAMESPACE_MAP.get(action_type, "")
        if target_ns not in ("ASSET", "INDICATOR", "ROLE", "NONE"):
            blocking_rules.append("INVALID_TARGET_NAMESPACE")
        elif target_ns != expected_ns:
            blocking_rules.append("INVALID_TARGET_NAMESPACE")

        # 3. Target count per action
        if len(targets) > policy.max_targets_per_action:
            blocking_rules.append("TARGET_COUNT_EXCEEDED")

        # 4. Risk-level matrix check
        matrix_row = RISK_ACTION_MATRIX.get(action_type)
        if matrix_row and not matrix_row.get(risk_level, False):
            blocking_rules.append("RISK_LEVEL_NOT_PERMITTED")

        # 5. Degraded investigation check
        if degraded:
            action_class = ACTION_CLASS_MAP.get(action_type, "")
            if action_class != "REVERSIBLE_LOW":
                blocking_rules.append("DEGRADED_INVESTIGATION")

        # 6. Rationale sanitization
        try:
            sanitize_rationale(action.rationale)
        except SanitizationError:
            blocking_rules.append("RATIONALE_VALIDATION_FAILED")

        # 7. Policy gating for consequential actions
        if action_type in CONSEQUENTIAL_ACTIONS:
            if action_type == "recommend_endpoint_isolation" and not policy.allow_endpoint_isolation:
                blocking_rules.append("POLICY_DENIED")
            elif action_type == "recommend_credential_reset" and not policy.allow_credential_reset:
                blocking_rules.append("POLICY_DENIED")
            elif action_type == "recommend_indicator_block" and not policy.allow_indicator_block:
                blocking_rules.append("POLICY_DENIED")

        # 8. Risk overrides
        if policy.risk_overrides:
            allowed = policy.risk_overrides.get(risk_level)
            if allowed is not None and action_type not in allowed:
                blocking_rules.append("POLICY_DENIED")

        # 9. ROLE validation
        if target_ns == "ROLE":
            for t in targets:
                if t not in NOTIFICATION_ROLES:
                    blocking_rules.append("INVALID_ROLE")
                    break

        # 10. INDICATOR validation
        if target_ns == "INDICATOR":
            for t in targets:
                fmt_error = _validate_indicator_format(t, action.indicator_type)
                if fmt_error:
                    blocking_rules.append(fmt_error)
                    break

            # Protected indicator check (P7-I13 for INDICATOR namespace)
            if action_type == "recommend_indicator_block":
                for t in targets:
                    normalized_t = t.strip().lower()
                    if normalized_t in {
                        pi.strip().lower() for pi in policy.protected_indicators
                    }:
                        blocking_rules.append("SECURITY_INFRASTRUCTURE_TARGET")
                        break

        # 11. ASSET validation
        if target_ns == "ASSET":
            if inventory is None:
                blocking_rules.append("INVENTORY_UNAVAILABLE")
            else:
                for t in targets:
                    asset = inventory.assets.get(t)
                    if asset is None or asset.status != "active":
                        blocking_rules.append("UNKNOWN_OR_INACTIVE_ASSET")
                        break
                    # P7-I13 for ASSET namespace
                    if asset.is_critical_infrastructure and action_type in CONSEQUENTIAL_ACTIONS:
                        blocking_rules.append("SECURITY_INFRASTRUCTURE_TARGET")
                        break

        # 12. Evidence binding for consequential actions
        if action_type in CONSEQUENTIAL_ACTIONS:
            if target_ns == "INDICATOR":
                for t in targets:
                    normalized_t = t.strip().lower()
                    if normalized_t in unique_indicators_set:
                        evidence_binding.append(normalized_t)
                    else:
                        blocking_rules.append("UNBOUND_TARGET_ENTITY")
                        break
            elif target_ns == "ASSET" and inventory is not None:
                for t in targets:
                    asset = inventory.assets.get(t)
                    if asset is not None:
                        bound = False
                        for assoc_ind in asset.associated_indicators:
                            norm_assoc = assoc_ind.strip().lower()
                            if norm_assoc in unique_indicators_set:
                                evidence_binding.append(norm_assoc)
                                bound = True
                                break
                        if not bound:
                            blocking_rules.append("UNBOUND_TARGET_ENTITY")
                            break

        # 13. Conflict check for consequential actions
        if action_type in CONSEQUENTIAL_ACTIONS:
            if target_ns == "INDICATOR":
                for t in targets:
                    normalized_t = t.strip().lower()
                    is_conflicted = indicator_conflict_map.get(normalized_t, False)
                    conflict_status[normalized_t] = is_conflicted
                    if is_conflicted:
                        blocking_rules.append("CONFLICTED_TARGET_ENTITY")
            elif target_ns == "ASSET" and inventory is not None:
                for t in targets:
                    asset = inventory.assets.get(t)
                    if asset is not None:
                        any_conflict = False
                        for assoc_ind in asset.associated_indicators:
                            norm_assoc = assoc_ind.strip().lower()
                            is_conflicted = indicator_conflict_map.get(norm_assoc, False)
                            if is_conflicted:
                                any_conflict = True
                                break
                        conflict_status[t] = any_conflict
                        if any_conflict:
                            blocking_rules.append("CONFLICTED_TARGET_ENTITY")

        # Deduplicate blocking rules (order-preserving)
        seen_rules: set[str] = set()
        deduped_rules: list[str] = []
        for r in blocking_rules:
            if r not in seen_rules:
                seen_rules.add(r)
                deduped_rules.append(r)

        action_verdicts.append(_make_action_verdict(
            idx, action, deduped_rules, evidence_binding, conflict_status,
        ))

    # ── Overall decision ─────────────────────────────────────────────
    # P7-I23: If ANY action fails, ENTIRE plan is BLOCKED.
    any_action_blocked = any(
        av.decision == "BLOCKED" for av in action_verdicts
    )
    overall_decision: str = "BLOCKED" if (plan_blocking_rules or any_action_blocked) else "VALIDATED"

    # Deduplicate plan blocking rules
    seen_plan: set[str] = set()
    deduped_plan: list[str] = []
    for r in plan_blocking_rules:
        if r not in seen_plan:
            seen_plan.add(r)
            deduped_plan.append(r)

    return ValidationVerdict(
        investigation_id=proposed.investigation_id,
        risk_score=risk_assessment.risk_score,
        risk_level=risk_level,
        degraded=degraded,
        conflict_detected=conflict_flag,
        action_verdicts=action_verdicts,
        overall_decision=overall_decision,
        plan_blocking_rules=deduped_plan,
        risk_assessment_hash=ra_hash,
        evidence_set_id=evidence_id,
        inventory_snapshot_id=inventory.snapshot_id if inventory else None,
        policy_version=policy.policy_version,
        policy_config_hash=policy_hash,
        validator_config_version=VALIDATOR_CONFIG_VERSION,
        raw_planner_json=raw_planner_override if raw_planner_override is not None else proposed.model_dump_json(),
    )


def _make_action_verdict(
    idx: int,
    action: Any,
    blocking_rules: list[str],
    evidence_binding: list[str],
    conflict_status: dict[str, bool],
) -> ActionVerdict:
    """Construct an ActionVerdict from validation results."""
    action_type = action.action_type
    decision: str = "BLOCKED" if blocking_rules else "VALIDATED"

    validated = ValidatedAction(
        action_index=idx,
        action_type=action_type,
        action_class=ACTION_CLASS_MAP.get(action_type, "REVERSIBLE_LOW"),
        target_namespace=ACTION_NAMESPACE_MAP.get(action_type, action.target_namespace),
        targets=list(action.targets),
        indicator_type=action.indicator_type,
        rationale=action.rationale,
        priority=action.priority,
        evidence_binding=evidence_binding,
        conflict_status=conflict_status,
        validation_decision=decision,
        blocking_rules=blocking_rules,
    )

    return ActionVerdict(
        action_index=idx,
        validated_action=validated,
        decision=decision,
        blocking_rule_ids=blocking_rules,
    )


# ── Stage 2: Nondeterministic Stamping ───────────────────────────────


def stamp_plan(
    verdict: ValidationVerdict,
    *,
    now: datetime | None = None,
    plan_uuid: str | None = None,
    planner_model_id: str = "llama3.2:3b",
    planner_model_version: str = "unknown",
) -> tuple[ResponsePlan, ValidationResult]:
    """Stamp a validated verdict into a complete ResponsePlan + ValidationResult.

    Contract §14 Stage 2: This is the ONLY place nondeterministic values enter.
    - plan_id from UUID4 (or injected for testing)
    - created_at from server UTC clock (or injected for testing)

    Args:
        verdict: Output from validate_plan().
        now: Optional injected UTC datetime (for deterministic tests).
        plan_uuid: Optional injected UUID string (for deterministic tests).
        planner_model_id: LLM model identifier for forensic ref.
        planner_model_version: LLM model version for forensic ref.

    Returns:
        Tuple of (ResponsePlan, ValidationResult).
    """
    if now is None:
        now = datetime.now(timezone.utc)
    if plan_uuid is None:
        plan_uuid = str(uuid.uuid4())

    created_at = now.isoformat()
    ttl = TTL_SECONDS.get(verdict.risk_level, 14400)
    valid_until = (now + timedelta(seconds=ttl)).isoformat()

    # Build validated actions list
    validated_actions = [av.validated_action for av in verdict.action_verdicts]

    # Forensic reference
    raw_ref = RawPlannerOutputRef(
        storage_uri=None,
        content_sha256=canonical_hash(verdict.raw_planner_json),
        planner_model_id=planner_model_id,
        planner_model_version=planner_model_version,
        invocation_timestamp=created_at,
    )

    # Build the plan dict for content hashing (exclude content_hash and raw_planner_output_ref)
    plan_data = {
        "plan_id": plan_uuid,
        "investigation_id": verdict.investigation_id,
        "schema_version": "7.0",
        "created_at": created_at,
        "valid_until": valid_until,
        "risk_score": verdict.risk_score,
        "risk_level": verdict.risk_level,
        "degraded": verdict.degraded,
        "conflict_detected": verdict.conflict_detected,
        "actions": [a.model_dump() for a in validated_actions],
        "risk_assessment_hash": verdict.risk_assessment_hash,
        "evidence_set_id": verdict.evidence_set_id,
        "inventory_snapshot_id": verdict.inventory_snapshot_id,
        "policy_version": verdict.policy_version,
        "policy_config_hash": verdict.policy_config_hash,
        "validator_config_version": verdict.validator_config_version,
        "overall_decision": verdict.overall_decision,
        "plan_blocking_rules": verdict.plan_blocking_rules,
    }
    content_hash = canonical_hash(plan_data)

    plan = ResponsePlan(
        plan_id=plan_uuid,
        investigation_id=verdict.investigation_id,
        schema_version="7.0",
        created_at=created_at,
        valid_until=valid_until,
        risk_score=verdict.risk_score,
        risk_level=verdict.risk_level,
        degraded=verdict.degraded,
        conflict_detected=verdict.conflict_detected,
        actions=validated_actions,
        risk_assessment_hash=verdict.risk_assessment_hash,
        evidence_set_id=verdict.evidence_set_id,
        inventory_snapshot_id=verdict.inventory_snapshot_id,
        policy_version=verdict.policy_version,
        policy_config_hash=verdict.policy_config_hash,
        validator_config_version=verdict.validator_config_version,
        content_hash=content_hash,
        overall_decision=verdict.overall_decision,
        plan_blocking_rules=verdict.plan_blocking_rules,
        raw_planner_output_ref=raw_ref,
    )

    # Build per-action results
    per_action_results = [
        ActionValidationResult(
            action_index=av.action_index,
            decision=av.decision,
            blocking_rule_ids=av.blocking_rule_ids,
        )
        for av in verdict.action_verdicts
    ]

    # Compute result hash (excludes result_hash itself)
    result_data = {
        "schema_version": "7.0",
        "plan_id": plan_uuid,
        "content_hash": content_hash,
        "decision": verdict.overall_decision,
        "validator_version": VALIDATOR_VERSION,
        "validator_config_version": verdict.validator_config_version,
        "policy_version": verdict.policy_version,
        "policy_config_hash": verdict.policy_config_hash,
        "validated_at": created_at,
        "per_action_results": [r.model_dump() for r in per_action_results],
        "plan_level_blocking_rule_ids": verdict.plan_blocking_rules,
    }
    result_hash = canonical_hash(result_data)

    validation_result = ValidationResult(
        schema_version="7.0",
        plan_id=plan_uuid,
        content_hash=content_hash,
        result_hash=result_hash,
        decision=verdict.overall_decision,
        validator_version=VALIDATOR_VERSION,
        validator_config_version=verdict.validator_config_version,
        policy_version=verdict.policy_version,
        policy_config_hash=verdict.policy_config_hash,
        validated_at=created_at,
        per_action_results=per_action_results,
        plan_level_blocking_rule_ids=verdict.plan_blocking_rules,
    )

    return plan, validation_result


def parse_proposed_plan(raw_json: str) -> ProposedResponsePlan | str:
    """Parse raw LLM JSON output into ProposedResponsePlan.

    Returns the parsed plan or a blocking rule ID string on failure.
    Contract §13: extra="forbid" on ProposedResponsePlan causes
    Pydantic ValidationError if unknown fields are present → UNKNOWN_FIELD.
    """
    try:
        return ProposedResponsePlan.model_validate_json(raw_json)
    except PydanticValidationError:
        return "UNKNOWN_FIELD"
    except (ValueError, TypeError):
        return "UNKNOWN_FIELD"
