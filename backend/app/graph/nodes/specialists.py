"""
Specialist agent nodes (deterministic stubs for Phase 2).

Phase 2 Scope Restriction:
These nodes are deterministic stubs used solely to verify graph topology,
state reduction, and fan-out execution.
NO LLM calls, Ollama, external APIs, live network queries, or RAG in Phase 2.
"""
from __future__ import annotations

from typing import Any
from backend.app.state.schemas import SecOpsInvestigationState, SpecialistFinding


def phishing_analyst_node(state: SecOpsInvestigationState) -> dict[str, Any]:
    """
    Deterministic stub node for the Phishing Analyst specialist.

    Inspects payload for mock email/content markers and emits a structured finding.
    """
    investigation_id = state.get("investigation_id", "inv-default")
    raw_payload = state.get("raw_payload", {})
    indicators: list[str] = []

    if "sender" in raw_payload:
        indicators.append(str(raw_payload["sender"]))
    if "subject" in raw_payload:
        indicators.append(str(raw_payload["subject"]))

    finding = SpecialistFinding(
        specialist="phishing_analyst",
        finding_id=f"{investigation_id}-phishing-001",
        severity="medium",
        summary="Deterministic stub finding: suspicious email/content pattern detected.",
        indicators=indicators or ["mock-phishing-indicator@example.com"],
        details={"stub_analysis": "heuristic pattern matched", "mock_score": 0.65},
        confidence=0.85,
    )

    return {"findings": [finding]}


def threat_intel_node(state: SecOpsInvestigationState) -> dict[str, Any]:
    """
    Deterministic stub node for the Threat Intelligence / URL specialist.

    Inspects payload for mock URL/domain/IP markers and emits a structured finding.
    """
    investigation_id = state.get("investigation_id", "inv-default")
    raw_payload = state.get("raw_payload", {})
    indicators: list[str] = []

    if "url" in raw_payload:
        indicators.append(str(raw_payload["url"]))
    if "domain" in raw_payload:
        indicators.append(str(raw_payload["domain"]))
    if "ip" in raw_payload:
        indicators.append(str(raw_payload["ip"]))

    finding = SpecialistFinding(
        specialist="threat_intel",
        finding_id=f"{investigation_id}-threat-intel-001",
        severity="high",
        summary="Deterministic stub finding: indicator resolved in mock threat database.",
        indicators=indicators or ["http://mock-threat-url.invalid"],
        details={"stub_reputation": "suspicious", "mock_asn": "AS13335"},
        confidence=0.90,
    )

    return {"findings": [finding]}


def attack_surface_node(state: SecOpsInvestigationState) -> dict[str, Any]:
    """
    Deterministic stub node for the Attack Surface / Web Security specialist.

    Inspects payload for target assets and emits a structured finding.
    """
    investigation_id = state.get("investigation_id", "inv-default")
    raw_payload = state.get("raw_payload", {})
    target = raw_payload.get("target") or raw_payload.get("domain") or "mock-target.internal"

    finding = SpecialistFinding(
        specialist="attack_surface",
        finding_id=f"{investigation_id}-attack-surface-001",
        severity="low",
        summary="Deterministic stub finding: target asset surface evaluated.",
        indicators=[str(target)],
        details={"stub_open_ports": [80, 443], "stub_headers_missing": ["Strict-Transport-Security"]},
        confidence=0.80,
    )

    return {"findings": [finding]}
