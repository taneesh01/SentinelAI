"""
Synthesizer node — upgraded in Phase 6 with deterministic correlation and risk scoring.

Aggregates specialist findings, correlates indicators across specialists,
computes a deterministic risk score, and produces a consolidated SynthesisReport.

Phase 6 Contract:
- Graph topology unchanged: specialists → synthesizer → END
- Zero LLM involvement in this node
- Risk score computed by deterministic Python functions only
- Backward compatible: findings_count, highest_severity, summary, details preserved
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.schemas import (
    AuditEventType,
    RiskAssessedPayload,
)
from backend.app.audit.store import AuditStore
from backend.app.execution import consumption
from backend.app.state.schemas import (
    FindingSeverity,
    SecOpsInvestigationState,
    SynthesisReport,
)
from backend.app.risk.engine import (
    SEVERITY_RANKS,
    correlate_findings,
    compute_risk_score,
    _partition_findings,
)


def synthesizer_node(state: SecOpsInvestigationState) -> dict[str, Any]:
    """
    Deterministic synthesis node: correlates findings, computes risk score.

    Implements the Phase 6 upgrade to the synthesizer by calling:
    1. correlate_findings() — Steps 0-2, 5 of the scoring pipeline
    2. compute_risk_score() — Steps 3-4, 6-10 of the scoring pipeline

    Returns synthesis report, risk assessment, and correlated evidence in state.
    """
    findings = state.get("findings", [])

    # Correlate findings (Steps 0-2, 5)
    correlated_evidence = correlate_findings(findings)

    # Partition to get active findings for scoring (reuses the same logic)
    active, _fallback = _partition_findings(findings)

    # Compute risk score (Steps 3-4, 6-10)
    risk_assessment = compute_risk_score(correlated_evidence, active)

    # Compute highest severity across ALL findings (active + fallback)
    # for backward compatibility with Phase 2 tests
    highest_severity: FindingSeverity = "info"
    max_rank = 0
    for finding in findings:
        rank = SEVERITY_RANKS.get(finding.severity, 0)
        if rank > max_rank:
            max_rank = rank
            highest_severity = finding.severity

    # Specialist breakdown for details (backward compatible)
    specialist_counts: dict[str, int] = {}
    for finding in findings:
        specialist_counts[finding.specialist] = (
            specialist_counts.get(finding.specialist, 0) + 1
        )

    # Phase 10 Audit Instrumentation (TU2, §8.1)
    audit_recorder = state.get("audit_recorder")
    if audit_recorder is None:
        audit_db = consumption.get_effective_audit_db_path()
        audit_recorder = AuditRecorder(AuditStore(audit_db))
    consumption.ensure_consumption_table(audit_recorder.store.db_path)

    investigation_id = state.get("investigation_id", "unknown")
    now_str = datetime.now(timezone.utc).isoformat()
    scoring_version = getattr(risk_assessment, "scoring_version", "v1.0") or "v1.0"
    payload = RiskAssessedPayload(
        scoring_version=scoring_version,
        risk_score=float(risk_assessment.risk_score),
        risk_level=risk_assessment.risk_level,
        base_score=float(getattr(risk_assessment, "base_score", 0.0)),
        corroboration_boost=float(getattr(risk_assessment, "corroboration_boost", 0.0)),
        degraded=bool(risk_assessment.degraded),
        conflict_flag=bool(risk_assessment.conflict_flag),
        findings_count=len(findings),
    )
    audit_recorder.emit(
        event_type=AuditEventType.RISK_ASSESSED,
        timestamp=now_str,
        investigation_id=investigation_id,
        component="synthesizer",
        actor="synthesizer",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail=f"Deterministic risk assessed: score={risk_assessment.risk_score}, level={risk_assessment.risk_level}",
        payload=payload,
        scoring_version=scoring_version,
    )

    # Build enriched SynthesisReport (backward compatible + Phase 6 fields)
    report = SynthesisReport(
        summary=f"Synthesized {len(findings)} findings from {len(specialist_counts)} specialists.",
        overall_status="synthesis_complete",
        findings_count=len(findings),
        highest_severity=highest_severity,
        risk_score=risk_assessment.risk_score,
        risk_level=risk_assessment.risk_level,
        conflict_detected=risk_assessment.conflict_flag,
        degraded=risk_assessment.degraded,
        details={
            "specialist_breakdown": specialist_counts,
            "finding_ids": [f.finding_id for f in findings],
        },
    )

    return {
        "synthesis": report,
        "risk_assessment": risk_assessment,
        "correlated_evidence": correlated_evidence,
        "status": "synthesized",
    }
