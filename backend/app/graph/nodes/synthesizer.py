"""
Synthesizer node (deterministic stub for Phase 2).

Phase 2 Scope Restriction:
Aggregates accumulated specialist findings from the state reducer into a consolidated
SynthesisReport without calling an LLM or policy engine.
"""
from __future__ import annotations

from typing import Any
from backend.app.state.schemas import (
    FindingSeverity,
    SecOpsInvestigationState,
    SynthesisReport,
)

SEVERITY_RANKS: dict[FindingSeverity, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def synthesizer_node(state: SecOpsInvestigationState) -> dict[str, Any]:
    """
    Deterministic synthesis node: aggregates findings across all specialists.

    Computes total finding count and highest severity level, producing a
    SynthesisReport and transitioning status to 'synthesized'.
    """
    findings = state.get("findings", [])
    highest_severity: FindingSeverity = "info"
    max_rank = 0

    for finding in findings:
        rank = SEVERITY_RANKS.get(finding.severity, 0)
        if rank > max_rank:
            max_rank = rank
            highest_severity = finding.severity

    specialist_counts: dict[str, int] = {}
    for finding in findings:
        specialist_counts[finding.specialist] = specialist_counts.get(finding.specialist, 0) + 1

    report = SynthesisReport(
        summary=f"Synthesized {len(findings)} findings from {len(specialist_counts)} specialists.",
        overall_status="synthesis_complete",
        findings_count=len(findings),
        highest_severity=highest_severity,
        details={
            "specialist_breakdown": specialist_counts,
            "finding_ids": [f.finding_id for f in findings],
        },
    )

    return {
        "synthesis": report,
        "status": "synthesized",
    }
