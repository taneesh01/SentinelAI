"""
Supervisor node and routing functions for the SentinelAI investigation graph.

IMPORTANT ARCHITECTURAL NOTE:
The routing table and event-to-specialist mapping below is an internal development
placeholder heuristic used solely for testing graph topology, conditional branching,
and concurrent fan-out execution. It is NOT spec-derived production behavior and will
be replaced by formal triage policy rules and classifier nodes in later phases.
"""
from __future__ import annotations

from typing import Any
from backend.app.state.schemas import (
    SecOpsInvestigationState,
    SpecialistType,
    TriageDecision,
)

# ---------------------------------------------------------------------------
# PLACEHOLDER HEURISTIC ROUTING TABLE:
# Used strictly for graph topology and fan-out verification in Phase 2.
# NOT a spec-derived decision rule.
# ---------------------------------------------------------------------------
PLACEHOLDER_ROUTING_HEURISTICS: dict[str, list[SpecialistType]] = {
    "url": ["threat_intel", "attack_surface"],
    "email": ["phishing_analyst", "threat_intel"],
    "domain": ["threat_intel", "attack_surface"],
    "mixed": ["phishing_analyst", "threat_intel", "attack_surface"],
}


def supervisor_node(state: SecOpsInvestigationState) -> dict[str, Any]:
    """
    Supervisor triage node: inspects incoming event and determines specialist routing.

    In Phase 2, this uses the placeholder heuristic map to deterministically assign
    specialists based on the event_type in the payload.
    """
    event_type = state.get("event_type", "unknown").lower()
    raw_payload = state.get("raw_payload", {})

    # If event_type is not directly provided in state, try detecting from payload
    if event_type == "unknown" and raw_payload:
        if "email_body" in raw_payload or "email" in raw_payload:
            event_type = "email"
        elif "url" in raw_payload:
            event_type = "url"
        elif "domain" in raw_payload:
            event_type = "domain"

    # Resolve specialists using placeholder heuristics (defaulting to empty if unclassified)
    selected_specialists = PLACEHOLDER_ROUTING_HEURISTICS.get(event_type, [])

    triage_decision = TriageDecision(
        event_type=event_type,
        selected_specialists=selected_specialists,
        rationale=(
            f"Placeholder heuristic assigned {len(selected_specialists)} specialists "
            f"for event_type '{event_type}'."
        ),
        priority="normal",
    )

    return {
        "triage": triage_decision,
        "status": "triaged",
    }


def route_after_supervisor(state: SecOpsInvestigationState) -> list[str] | str:
    """
    Conditional edge router: returns the list of target specialist node names
    to invoke in parallel, or routes directly to the synthesizer if no specialists apply.
    """
    triage = state.get("triage")
    if not triage or not triage.selected_specialists:
        return "synthesizer"

    # Return list of specialist node names for parallel fan-out
    return list(triage.selected_specialists)
