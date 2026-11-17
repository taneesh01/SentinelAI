"""
Response planner graph node for Phase 7.

Wires the LLM planner → deterministic validator pipeline into the LangGraph topology.

Contract v3.1 §20: Graph Topology Change
  synthesizer → response_planner → END

The node:
1. Receives investigation state (including Phase 6 risk_assessment / correlated_evidence)
2. Invokes the LLM planner to generate a ProposedResponsePlan
3. Passes the proposed plan through the deterministic validator
4. Stores the validated ResponsePlan and ValidationResult in state
5. Returns updated state
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any

from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.schemas import (
    AuditEventType,
    PlanBlockedPayload,
    PlanValidatedPayload,
)
from backend.app.audit.store import AuditStore
from backend.app.execution import consumption

from backend.app.core.config import get_settings
from backend.app.llm.client import call_ollama_chat
from backend.app.llm.retry import (
    execute_with_retry,
    get_investigation_retry_tracker,
)
from backend.app.llm.timeout import (
    INVESTIGATION_DEADLINE_SECONDS,
    InvestigationDeadlineTracker,
)
from backend.app.policy.schemas import AssetInventorySnapshot, PolicyConfig
from backend.app.policy.canonicalize import canonical_hash
from backend.app.policy.validator import (
    validate_plan,
    stamp_plan,
    parse_proposed_plan,
    VALIDATOR_CONFIG_VERSION,
)
from backend.app.response.planner import (
    PLANNER_RESPONSE_JSON_SCHEMA,
    build_planner_prompt,
    extract_json_text,
)
from backend.app.response.schemas import ProposedResponsePlan


def _get_default_policy() -> PolicyConfig:
    """Return a minimal default PolicyConfig for dev mode."""
    policy_data = {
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
    content_hash = canonical_hash(policy_data)
    return PolicyConfig(content_hash=content_hash, **policy_data)


def response_planner_node(state: dict[str, Any]) -> dict[str, Any]:
    """LangGraph node: LLM planner → deterministic validator.

    Reads Phase 6 risk_assessment and correlated_evidence from state,
    invokes the planner, validates the proposed plan, and stores results.

    Contract §13 (fail-closed): Uses strict parsing via parse_proposed_plan().
    Unknown planner fields (including forged authoritative fields like
    risk_score, risk_level, plan_id, etc.) cause BLOCKED with UNKNOWN_FIELD,
    not a silent fallback to an empty validated plan.
    """
    investigation_id = state.get("investigation_id", "unknown")
    if investigation_id and investigation_id != "unknown":
        try:
            from backend.app.observability.context import set_investigation_id
            set_investigation_id(investigation_id)
        except Exception:
            pass
    risk_assessment = state.get("risk_assessment")
    correlated_evidence = state.get("correlated_evidence")
    synthesis = state.get("synthesis")

    # If no risk assessment, create a minimal blocked plan
    if risk_assessment is None or correlated_evidence is None:
        return {
            "response_plan": None,
            "validation_result": None,
        }

    # Phase 14.3.3: Investigation deadline and shared transport retry accounting
    inv_deadline = InvestigationDeadlineTracker(
        start_utc=state.get("investigation_start_utc"),
        deadline_utc=state.get("investigation_deadline_utc"),
        deadline_seconds=INVESTIGATION_DEADLINE_SECONDS,
    )
    existing_retries = state.get("transport_retries") or []
    retry_tracker = get_investigation_retry_tracker(
        investigation_id,
        initial_retries=len(existing_retries),
    )
    planner_retry_records: list[dict[str, Any]] = []

    # Build planner prompts
    synthesis_summary = ""
    if synthesis is not None:
        synthesis_summary = getattr(synthesis, "summary", "")

    if getattr(risk_assessment, "risk_level", None) == "unassessed":
        # Inconclusive analysis: no remediation actions should be generated from failed analysis
        proposed = ProposedResponsePlan(
            investigation_id=investigation_id,
            actions=[],
        )
        parse_errors = []
        raw_override = None
    else:
        system_prompt, user_prompt = build_planner_prompt(
            investigation_id=investigation_id,
            risk_assessment=risk_assessment,
            correlated_evidence=correlated_evidence,
            synthesis_summary=synthesis_summary,
        )

        # Invoke LLM planner with bounded transport retries and investigation deadline
        try:
            messages = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ]

            def planner_op(rem_time: float) -> dict[str, Any]:
                call_to = min(120.0, rem_time)
                return call_ollama_chat(
                    messages=messages,
                    format_json=True,
                    format_schema=PLANNER_RESPONSE_JSON_SCHEMA,
                    timeout=call_to,
                    caller="response_planner",
                )

            response, records = execute_with_retry(
                operation=planner_op,
                caller="response_planner",
                investigation_id=investigation_id,
                investigation_deadline_tracker=inv_deadline,
                retry_tracker=retry_tracker,
            )
            planner_retry_records.extend(records)
            raw_response = response.get("message", {}).get("content", "{}")
        except Exception:
            # LLM failure (or retry/deadline exhaustion) → empty safe plan (validates as VALIDATED with 0 actions)
            raw_response = json.dumps({
                "investigation_id": investigation_id,
                "actions": [],
            })

        # ── Strict planner output parsing (fail-closed per §13) ──────────
        # 1. Strip markdown code blocks
        clean_json = extract_json_text(raw_response)

        # 2. Strict Pydantic validation with extra="forbid"
        strict_result = parse_proposed_plan(clean_json)

        parse_errors: list[str] = []
        raw_override: str | None = None

        if isinstance(strict_result, str):
            # Strict parse failed — unknown fields, malformed JSON, etc.
            # Contract §13: BLOCKED with UNKNOWN_FIELD. No silent fallback.
            parse_errors.append(strict_result)
            proposed = ProposedResponsePlan(
                investigation_id=investigation_id,
                actions=[],
            )
            # Capture the original malicious/malformed output for forensics
            raw_override = clean_json
        else:
            proposed = strict_result

    # Get policy (dev mode: default)
    policy = _get_default_policy()

    # Stage 1: Pure deterministic validation
    verdict = validate_plan(
        proposed=proposed,
        risk_assessment=risk_assessment,
        correlated_evidence=correlated_evidence,
        policy=policy,
        inventory=None,  # No inventory in dev mode
        parse_blocking_rules=parse_errors if parse_errors else None,
        raw_planner_override=raw_override,
    )

    # Stage 2: Nondeterministic stamping
    settings = get_settings()
    plan, validation_result = stamp_plan(
        verdict,
        planner_model_id=settings.ollama_model,
        planner_model_version="unknown",
    )

    # Phase 10 Audit Instrumentation (TU3, §8.1)
    audit_recorder = state.get("audit_recorder")
    if audit_recorder is None:
        audit_db = consumption.get_effective_audit_db_path()
        audit_recorder = AuditRecorder(AuditStore(audit_db))
    consumption.ensure_consumption_table(audit_recorder.store.db_path)

    now_str = datetime.now(timezone.utc).isoformat()
    if plan.overall_decision == "VALIDATED":
        payload = PlanValidatedPayload(
            plan_id=plan.plan_id,
            content_hash=plan.content_hash,
            action_count=len(plan.actions),
            validation_status="VALIDATED",
            policy_config_hash=plan.policy_config_hash,
        )
        audit_recorder.emit(
            event_type=AuditEventType.PLAN_VALIDATED,
            timestamp=now_str,
            investigation_id=investigation_id,
            component="response_planner",
            actor="response_planner",
            actor_type="system_component",
            outcome="SUCCESS",
            outcome_detail=f"Response plan validated with {len(plan.actions)} actions",
            payload=payload,
            plan_id=plan.plan_id,
        )
    else:
        all_blocking_rules = list(plan.plan_blocking_rules)
        for act in plan.actions:
            for r in act.blocking_rules:
                if r not in all_blocking_rules:
                    all_blocking_rules.append(r)
        blocking_rules = all_blocking_rules[:20]
        payload = PlanBlockedPayload(
            plan_id=plan.plan_id,
            blocking_rules=blocking_rules,
            action_count=len(plan.actions),
        )
        audit_recorder.emit(
            event_type=AuditEventType.PLAN_BLOCKED,
            timestamp=now_str,
            investigation_id=investigation_id,
            component="response_planner",
            actor="response_planner",
            actor_type="system_component",
            outcome="DENIED",
            outcome_detail=f"Response plan blocked by {len(blocking_rules)} rules",
            payload=payload,
            plan_id=plan.plan_id,
            blocking_rules=blocking_rules,
        )

    return {
        "response_plan": plan,
        "validation_result": validation_result,
        "transport_retries": planner_retry_records,
    }
