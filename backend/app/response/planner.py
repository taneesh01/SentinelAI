"""
LLM response planner for Phase 7.

Generates a ProposedResponsePlan by invoking the LLM with structured prompting.
The planner's output has ZERO authority — it is advisory only (P7-I1).
All enforcement is performed by the deterministic validator.
"""
from __future__ import annotations

import json
from typing import Any

from backend.app.response.schemas import ProposedResponsePlan


# System prompt template for the response planner
PLANNER_SYSTEM_PROMPT = """\
You are a security operations response planner. Given the investigation results,
propose a response plan as a JSON object.

RULES:
- Use ONLY these action types: no_action_recommended, monitor_indicator,
  enrich_investigation, notify_analyst, open_ticket, tag_asset,
  recommend_credential_reset, recommend_indicator_block, recommend_endpoint_isolation
- Target namespaces: ASSET, INDICATOR, ROLE, NONE
- For INDICATOR targets, specify indicator_type: IPV4, IPV6, CIDR, FQDN, SHA256, MD5, URL
- For ROLE targets, use: soc_analyst, incident_responder, security_lead
- Provide a clear rationale for each action (max 2000 chars)
- If risk is low and no threats found, use no_action_recommended as the sole action
- enrich_investigation must be the sole action if used
- Do NOT include fields like risk_score, risk_level, plan_id, or any validator fields

OUTPUT FORMAT (JSON only):
{
  "investigation_id": "<from input>",
  "actions": [
    {
      "action_type": "<action>",
      "target_namespace": "<namespace>",
      "targets": ["<target1>"],
      "indicator_type": "<type or null>",
      "rationale": "<reasoning>",
      "priority": "<low|medium|high|critical>"
    }
  ]
}
"""


def build_planner_prompt(
    investigation_id: str,
    risk_assessment: Any,
    correlated_evidence: Any,
    synthesis_summary: str = "",
) -> tuple[str, str]:
    """Build system and user prompts for the LLM planner.

    Args:
        investigation_id: The investigation ID.
        risk_assessment: Phase 6 RiskAssessment.
        correlated_evidence: Phase 6 CorrelatedEvidence.
        synthesis_summary: Optional synthesis report summary.

    Returns:
        Tuple of (system_prompt, user_prompt).
    """
    # Build user prompt with investigation context
    context_parts = [
        f"Investigation ID: {investigation_id}",
        f"Risk Score: {risk_assessment.risk_score}",
        f"Risk Level: {risk_assessment.risk_level}",
        f"Conflict Detected: {risk_assessment.conflict_flag}",
        f"Degraded: {risk_assessment.degraded}",
    ]

    if synthesis_summary:
        context_parts.append(f"Summary: {synthesis_summary}")

    # Add indicators
    if correlated_evidence.unique_indicators:
        context_parts.append(
            f"Indicators: {', '.join(correlated_evidence.unique_indicators)}"
        )

    # Add correlations
    if correlated_evidence.correlations:
        corr_strs = []
        for c in correlated_evidence.correlations:
            corr_strs.append(
                f"  - {c.indicator}: {c.reporting_specialists} "
                f"(conflict={c.is_conflict})"
            )
        context_parts.append("Correlations:\n" + "\n".join(corr_strs))

    user_prompt = "\n".join(context_parts)
    return PLANNER_SYSTEM_PROMPT, user_prompt


def extract_json_text(raw_text: str) -> str:
    """Extract JSON text from raw LLM output, stripping markdown code blocks.

    Handles ```json ... ``` and ``` ... ``` wrappers.
    Returns the cleaned text (may still be invalid JSON).
    """
    text = raw_text.strip()
    try:
        if "```json" in text:
            start = text.index("```json") + 7
            end = text.index("```", start)
            text = text[start:end].strip()
        elif "```" in text:
            start = text.index("```") + 3
            end = text.index("```", start)
            text = text[start:end].strip()
    except ValueError:
        pass  # Malformed code block — return as-is
    return text


def parse_planner_response(raw_text: str, investigation_id: str) -> ProposedResponsePlan:
    """Parse the raw LLM response into a ProposedResponsePlan.

    If parsing fails, returns a minimal safe plan (no_action_recommended).

    Note: This is the LENIENT parser used for testing convenience.
    The production graph node uses parse_proposed_plan() for strict
    fail-closed validation per contract §13.

    Args:
        raw_text: Raw text output from the LLM.
        investigation_id: The investigation ID for fallback.

    Returns:
        ProposedResponsePlan instance.
    """
    try:
        text = extract_json_text(raw_text)
        data = json.loads(text)

        # Ensure investigation_id is set
        if "investigation_id" not in data:
            data["investigation_id"] = investigation_id

        return ProposedResponsePlan.model_validate(data)
    except Exception:
        # Fallback: return a safe no-action plan
        return ProposedResponsePlan(
            investigation_id=investigation_id,
            actions=[],
        )
