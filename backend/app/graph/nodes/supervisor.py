"""
Supervisor node and routing functions for the SentinelAI investigation graph.

IMPORTANT ARCHITECTURAL NOTE:
The routing table and event-to-specialist mapping below is an internal development
placeholder heuristic used solely for testing graph topology, conditional branching,
and concurrent fan-out execution. It is NOT spec-derived production behavior and will
be replaced by formal triage policy rules and classifier nodes in later phases.

Phase 10 §4, §8.1:
- Emits INVESTIGATION_STARTED with trigger_type and selected specialists (TU1).
- Fail-closed on AuditPersistenceError (TF1).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.schemas import (
    AuditEventType,
    InvestigationStartedPayload,
)
from backend.app.audit.store import AuditStore
from backend.app.execution import consumption
from backend.app.llm.timeout import INVESTIGATION_DEADLINE_SECONDS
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
    "phishing": ["phishing_analyst", "threat_intel"],
    "ransomware": ["threat_intel", "attack_surface"],
    "brute_force": ["attack_surface", "threat_intel"],
    "port_scan": ["attack_surface", "threat_intel"],
}


def supervisor_node(state: SecOpsInvestigationState) -> dict[str, Any]:
    """
    Supervisor triage node: inspects incoming event, determines specialist routing,
    and records INVESTIGATION_STARTED audit event.
    """
    investigation_id = state.get("investigation_id", "unknown")
    if investigation_id and investigation_id != "unknown":
        try:
            from backend.app.observability.context import set_investigation_id
            set_investigation_id(investigation_id)
        except Exception:
            pass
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

    # Phase 10 Audit Instrumentation (TU1, §8.1)
    audit_recorder = state.get("audit_recorder")
    if audit_recorder is None:
        audit_db = consumption.get_effective_audit_db_path()
        audit_recorder = AuditRecorder(AuditStore(audit_db))
    consumption.ensure_consumption_table(audit_recorder.store.db_path)

    now_str = datetime.now(timezone.utc).isoformat()
    outcome_detail = f"Investigation initiated for event_type '{event_type}'"
    evidence_hash = (raw_payload.get("evidence_hash") or state.get("evidence_hash")) if isinstance(raw_payload, dict) else state.get("evidence_hash")
    sub_id = (raw_payload.get("evidence_submission_id") or state.get("evidence_submission_id")) if isinstance(raw_payload, dict) else state.get("evidence_submission_id")
    if evidence_hash:
        sub_part = f" [sub_id:{sub_id}]" if sub_id else ""
        outcome_detail += f"{sub_part} [evidence_hash:{evidence_hash}]"
    if len(outcome_detail) > 256:
        outcome_detail = outcome_detail[:256]

    audit_recorder.emit(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp=now_str,
        investigation_id=investigation_id,
        component="supervisor",
        actor="supervisor",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail=outcome_detail,
        payload=InvestigationStartedPayload(
            trigger_type=event_type,
            selected_specialists=list(selected_specialists)[:10],
            priority=triage_decision.priority or "normal",
        ),
    )

    # Phase 14.3.3: Initialize end-to-end investigation deadline upon admission
    start_utc = state.get("investigation_start_utc")
    deadline_utc = state.get("investigation_deadline_utc")
    if not start_utc or not deadline_utc:
        now_dt = datetime.now(timezone.utc)
        start_utc = start_utc or now_dt.isoformat()
        deadline_utc = deadline_utc or (now_dt + timedelta(seconds=INVESTIGATION_DEADLINE_SECONDS)).isoformat()

    return {
        "triage": triage_decision,
        "status": "triaged",
        "investigation_start_utc": start_utc,
        "investigation_deadline_utc": deadline_utc,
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
