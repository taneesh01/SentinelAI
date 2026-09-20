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

import json
from typing import Any

from backend.app.llm.client import call_ollama_chat
from backend.app.policy.schemas import AssetInventorySnapshot, PolicyConfig
from backend.app.policy.canonicalize import canonical_hash
from backend.app.policy.validator import (
    validate_plan,
    stamp_plan,
    parse_proposed_plan,
    VALIDATOR_CONFIG_VERSION,
)
from backend.app.response.planner import (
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
    risk_assessment = state.get("risk_assessment")
    correlated_evidence = state.get("correlated_evidence")
    synthesis = state.get("synthesis")

    # If no risk assessment, create a minimal blocked plan
    if risk_assessment is None or correlated_evidence is None:
        return {
            "response_plan": None,
            "validation_result": None,
        }

    synthesis_summary = ""
    if synthesis is not None:
        synthesis_summary = getattr(synthesis, "summary", "")

    # Build planner prompts
    system_prompt, user_prompt = build_planner_prompt(
        investigation_id=investigation_id,
        risk_assessment=risk_assessment,
        correlated_evidence=correlated_evidence,
        synthesis_summary=synthesis_summary,
    )

    # Invoke LLM planner
    try:
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]
        response = call_ollama_chat(
            messages=messages,
            format_json=True,
        )
        raw_response = response.get("message", {}).get("content", "{}")
    except Exception:
        # LLM failure → empty safe plan (will validate as VALIDATED with 0 actions)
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
    plan, validation_result = stamp_plan(
        verdict,
        planner_model_id="llama3.1:8b",
        planner_model_version="unknown",
    )

    return {
        "response_plan": plan,
        "validation_result": validation_result,
    }
