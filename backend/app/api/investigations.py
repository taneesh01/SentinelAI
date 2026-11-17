"""
Phase 11 & Phase 12 Investigation API Endpoints.

Locked Contract v1.5 §8.2 & Phase 12 Slice 2:
- POST /investigations & POST /investigate: Trigger SecOps investigation workflow.
- GET /investigations: Paginated investigation listing with status, risk, and date range filters.
- GET /investigations/{id}: Query paused or completed investigation state snapshot.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import time
from typing import Any
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status as http_status
from pydantic import BaseModel, ConfigDict, Field

from backend.app.audit.store import DEFAULT_AUDIT_DB_PATH, create_audit_connection
from backend.app.auth.dependencies import require_permission
from backend.app.auth.rate_limiter import enforce_investigation_rate_limit
from backend.app.auth.schemas import Permission, UserRecord
from backend.app.core.config import get_settings
from backend.app.execution.admission import get_admission_controller
from backend.app.execution.ownership import (
    get_investigation_lock,
    is_shutting_down,
    is_worker_active,
    register_worker_done,
    register_worker_start,
    wait_for_worker_disengage,
)
from backend.app.graph.service import get_shared_graph
from backend.app.registry.schemas import (
    InvestigationStatus,
    PaginatedInvestigationsResponse,
)
from backend.app.registry.store import (
    ensure_registry_table,
    query_investigations,
    record_investigation_start,
)

router = APIRouter(tags=["Investigations"])


class InvestigationTriggerRequest(BaseModel):
    """Payload to initiate a new SecOps investigation."""

    model_config = ConfigDict(extra="forbid")

    event_type: str = Field(min_length=1, max_length=64)
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    investigation_id: str | None = Field(default=None, max_length=64)
    is_test: bool = Field(default=False, description="Flag indicating test or demonstration investigation")


def _validate_raw_payload_size(raw_payload: dict[str, Any]) -> None:
    """Validate that raw_payload does not exceed 64 KB (65,536 bytes) limit (T11-BOUND2)."""
    serialized = json.dumps(raw_payload)
    if len(serialized.encode("utf-8")) > 65536:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Payload size exceeds 64 KB limit.",
        )


def _run_initial_investigation_sync(initial_state: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    """Synchronous execution of investigation graph until first interrupt."""
    graph = get_shared_graph()
    for _ in graph.stream(initial_state, config):
        pass
    snapshot = graph.get_state(config)
    return {
        "next": snapshot.next,
        "values": snapshot.values,
    }


def _record_failed_investigation_in_registry(
    inv_id: str,
    event_type: str,
    error: Exception,
) -> None:
    """Record initial synchronous execution failure in the investigation registry (§F12-S2-05)."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        ensure_registry_table(conn)
        now_str = datetime.now(timezone.utc).isoformat()
        err_summary = f"EXECUTION_ERROR: {type(error).__name__}: {str(error)}"
        conn.execute(
            """
            INSERT INTO investigation_registry (
                investigation_id, event_type, status, created_at, updated_at, completed_at, outcome_summary
            ) VALUES (?, ?, 'failed', ?, ?, ?, ?)
            ON CONFLICT(investigation_id) DO UPDATE SET
                status = 'failed',
                updated_at = excluded.updated_at,
                completed_at = excluded.completed_at,
                outcome_summary = excluded.outcome_summary;
            """,
            (inv_id, event_type, now_str, now_str, now_str, err_summary),
        )
    finally:
        conn.close()


def _record_investigation_in_registry(
    inv_id: str,
    event_type: str,
    is_pending: bool,
    values: dict[str, Any],
    is_test: bool | None = None,
) -> None:
    """Persist investigation projection in the durable investigation_registry table."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        ensure_registry_table(conn)
        plan = values.get("response_plan")
        risk_assessment = values.get("risk_assessment")

        plan_id = None
        content_hash = None
        risk_level = None
        risk_score = None
        actions_summary: list[dict[str, Any]] = []
        valid_until = None

        if plan:
            if isinstance(plan, dict):
                plan_id = plan.get("plan_id")
                content_hash = plan.get("content_hash")
                risk_level = plan.get("risk_level")
                risk_score = plan.get("risk_score")
                valid_until = plan.get("valid_until")
                raw_actions = plan.get("actions", [])
                actions_summary = [
                    {
                        "action_index": a.get("action_index") if isinstance(a, dict) else getattr(a, "action_index", 0),
                        "action_type": a.get("action_type") if isinstance(a, dict) else getattr(a, "action_type", ""),
                        "action_class": a.get("action_class") if isinstance(a, dict) else getattr(a, "action_class", ""),
                        "target_namespace": a.get("target_namespace") if isinstance(a, dict) else getattr(a, "target_namespace", ""),
                        "targets": a.get("targets") if isinstance(a, dict) else getattr(a, "targets", []),
                        "rationale": a.get("rationale") if isinstance(a, dict) else getattr(a, "rationale", ""),
                        "priority": a.get("priority") if isinstance(a, dict) else getattr(a, "priority", 1),
                        "validation_decision": a.get("validation_decision") if isinstance(a, dict) else getattr(a, "validation_decision", "APPROVED"),
                    }
                    for a in raw_actions
                ]
            else:
                plan_id = getattr(plan, "plan_id", None)
                content_hash = getattr(plan, "content_hash", None)
                risk_level = getattr(plan, "risk_level", None)
                risk_score = getattr(plan, "risk_score", None)
                valid_until = getattr(plan, "valid_until", None)
                raw_actions = getattr(plan, "actions", [])
                actions_summary = [
                    {
                        "action_index": getattr(a, "action_index", 0),
                        "action_type": getattr(a, "action_type", ""),
                        "action_class": getattr(a, "action_class", ""),
                        "target_namespace": getattr(a, "target_namespace", ""),
                        "targets": list(getattr(a, "targets", [])),
                        "rationale": getattr(a, "rationale", ""),
                        "priority": getattr(a, "priority", 1),
                        "validation_decision": getattr(a, "validation_decision", "APPROVED"),
                    }
                    for a in raw_actions
                ]
        elif risk_assessment:
            if isinstance(risk_assessment, dict):
                risk_level = risk_assessment.get("risk_level")
                risk_score = risk_assessment.get("risk_score")
            else:
                risk_level = getattr(risk_assessment, "risk_level", None)
                risk_score = getattr(risk_assessment, "risk_score", None)

        findings = values.get("findings", [])
        fallback_reasons: list[str] = []
        if findings:
            for f in findings:
                details = getattr(f, "details", {}) if hasattr(f, "details") else f.get("details", {})
                if "fallback_type" in details:
                    reason = details.get("fallback_reason") or details.get("fallback_type")
                    spec = getattr(f, "specialist", None) or f.get("specialist", "specialist")
                    fallback_reasons.append(f"{spec}: {reason}")

        is_inconclusive = False
        if risk_level == "unassessed":
            is_inconclusive = True
        elif risk_assessment and getattr(risk_assessment, "risk_level", None) == "unassessed":
            is_inconclusive = True
        elif values.get("status") == "inconclusive":
            is_inconclusive = True
        elif findings and len(fallback_reasons) == len(findings):
            is_inconclusive = True

        outcome_summary = None
        completed_at = None
        now_iso = datetime.now(timezone.utc).isoformat()

        if is_pending:
            inv_status = "pending_approval"
        elif is_inconclusive:
            inv_status = "inconclusive"
            completed_at = now_iso
            if fallback_reasons:
                outcome_summary = f"INCONCLUSIVE: {'; '.join(fallback_reasons)}"
            else:
                outcome_summary = "INCONCLUSIVE: Specialist analysis timed out or failed; risk unassessed"
        else:
            inv_status = "completed"
            completed_at = now_iso
            outcome_summary = "COMPLETED: Autonomous analysis validated"

        record_investigation_start(
            conn=conn,
            investigation_id=inv_id,
            event_type=event_type,
            status=inv_status,
            risk_level=risk_level,
            risk_score=float(risk_score) if risk_score is not None else None,
            plan_id=plan_id,
            content_hash=content_hash,
            actions_summary=actions_summary,
            valid_until=valid_until,
            is_test=is_test,
            outcome_summary=outcome_summary,
            completed_at=completed_at,
        )
        conn.commit()
    finally:
        conn.close()


async def _handle_investigation_trigger(
    payload: InvestigationTriggerRequest,
    current_user: UserRecord,
) -> dict[str, Any]:
    # 0. Check shutdown state
    if is_shutting_down():
        raise HTTPException(
            status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SERVER_SHUTTING_DOWN: Server is shutting down and cannot accept new investigations.",
        )

    # 1. Enforce per-user investigation rate limit (§7.3)
    enforce_investigation_rate_limit(current_user.username)

    # 2. Enforce 64 KB payload bound (§8.1, T11-BOUND2)
    _validate_raw_payload_size(payload.raw_payload)

    inv_id = payload.investigation_id or str(uuid.uuid4())
    admission_controller = get_admission_controller()
    inv_lock = get_investigation_lock(inv_id)

    if inv_lock.locked() or is_worker_active(inv_id):
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail="INVESTIGATION_EXECUTION_IN_PROGRESS: An execution is already running for this investigation.",
        )

    async with admission_controller.admit(inv_id):
        if inv_lock.locked() or is_worker_active(inv_id):
            raise HTTPException(
                status_code=http_status.HTTP_409_CONFLICT,
                detail="INVESTIGATION_EXECUTION_IN_PROGRESS: An execution is already running for this investigation.",
            )

        await inv_lock.acquire()
        register_worker_start(inv_id)
        start_mono = time.monotonic()
        try:
            from backend.app.observability.metrics import INVESTIGATIONS_STARTED_TOTAL
            INVESTIGATIONS_STARTED_TOTAL.inc()
        except Exception:
            pass
        try:
            initial_state = {
                "investigation_id": inv_id,
                "event_type": payload.event_type,
                "raw_payload": payload.raw_payload,
            }
            config = {"configurable": {"thread_id": inv_id}}

            def _sync_worker():
                try:
                    return _run_initial_investigation_sync(initial_state, config)
                finally:
                    register_worker_done(inv_id)

            # Execute synchronously in worker thread to avoid blocking event loop
            try:
                result = await asyncio.to_thread(_sync_worker)
            except Exception as e:
                # Execution failure: record failed investigation in registry (§F12-S2-05)
                try:
                    from backend.app.observability.metrics import (
                        INVESTIGATION_DURATION_SECONDS,
                        INVESTIGATIONS_COMPLETED_TOTAL,
                    )
                    INVESTIGATIONS_COMPLETED_TOTAL.inc(labels={"outcome": "failed"})
                    INVESTIGATION_DURATION_SECONDS.observe(time.monotonic() - start_mono)
                except Exception:
                    pass
                _record_failed_investigation_in_registry(
                    inv_id=inv_id,
                    event_type=payload.event_type,
                    error=e,
                )
                raise

            is_pending = result["next"] == ("approval_gate",)
            findings = result["values"].get("findings", [])
            risk_assessment = result["values"].get("risk_assessment")
            risk_level = getattr(risk_assessment, "risk_level", None)
            if isinstance(risk_assessment, dict):
                risk_level = risk_assessment.get("risk_level")

            is_inconclusive = False
            if risk_level == "unassessed":
                is_inconclusive = True
            elif result["values"].get("status") == "inconclusive":
                is_inconclusive = True
            elif findings and all("fallback_type" in (getattr(f, "details", {}) if hasattr(f, "details") else f.get("details", {})) for f in findings):
                is_inconclusive = True

            has_fallbacks = any(
                "fallback_type" in (getattr(f, "details", {}) if hasattr(f, "details") else f.get("details", {}))
                for f in findings
            )

            if is_pending:
                inv_status = "pending_approval"
            elif is_inconclusive:
                inv_status = "inconclusive"
            else:
                inv_status = "completed"

            try:
                from backend.app.observability.metrics import (
                    INVESTIGATION_DURATION_SECONDS,
                    INVESTIGATIONS_COMPLETED_TOTAL,
                )
                out_lbl = "inconclusive" if is_inconclusive else ("degraded" if has_fallbacks else "completed")
                INVESTIGATIONS_COMPLETED_TOTAL.inc(labels={"outcome": out_lbl})
                INVESTIGATION_DURATION_SECONDS.observe(time.monotonic() - start_mono)
            except Exception:
                pass

            response_data = {
                "investigation_id": inv_id,
                "status": inv_status,
                "next": list(result["next"]),
                "next_nodes": list(result["next"]),
                "values": {
                    k: v for k, v in result["values"].items() if k not in ("audit_recorder",)
                },
            }

            # Authoritative registry recording
            _record_investigation_in_registry(
                inv_id,
                payload.event_type,
                is_pending,
                result["values"],
                is_test=payload.is_test,
            )

            return response_data
        finally:
            await wait_for_worker_disengage(inv_id)
            inv_lock.release()


@router.post("/investigations", status_code=http_status.HTTP_200_OK)
async def create_investigation(
    payload: InvestigationTriggerRequest,
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_CREATE)),
) -> dict[str, Any]:
    """Trigger a new SecOps investigation, executing until approval gate interrupt."""
    return await _handle_investigation_trigger(payload, current_user)


@router.post("/investigate", status_code=http_status.HTTP_200_OK)
async def investigate_alias(
    payload: InvestigationTriggerRequest,
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_CREATE)),
) -> dict[str, Any]:
    """Route alias for /investigations."""
    return await _handle_investigation_trigger(payload, current_user)


@router.get("/investigations", response_model=PaginatedInvestigationsResponse)
async def list_investigations(
    limit: int = Query(default=20, ge=1, le=100, description="Page limit (1-100)"),
    offset: int = Query(default=0, ge=0, description="Page offset (>= 0)"),
    status: str | None = Query(default=None, description="Filter by investigation status"),
    risk_level: str | None = Query(default=None, description="Filter by risk level"),
    severity: str | None = Query(default=None, description="Alias for risk_level"),
    created_after: str | None = Query(default=None, description="Filter investigations created on or after ISO datetime"),
    created_before: str | None = Query(default=None, description="Filter investigations created on or before ISO datetime"),
    is_test: bool | None = Query(default=None, description="Filter specifically by test data status (true=test/demo, false=operational)"),
    include_test: bool = Query(default=True, description="Whether to include test investigations when is_test is not explicitly set"),
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_READ)),
) -> PaginatedInvestigationsResponse:
    """Query paginated list of investigations with optional filters and deterministic ordering."""
    valid_statuses = {"pending_approval", "completed", "rejected", "failed", "indeterminate", "inconclusive"}
    if status is not None and status.lower() not in valid_statuses:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid status filter '{status}'. Supported: {', '.join(sorted(valid_statuses))}.",
        )

    target_risk = risk_level or severity
    valid_risks = {"low", "medium", "high", "critical", "unassessed"}
    if target_risk is not None and target_risk.lower() not in valid_risks:
        raise HTTPException(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid risk/severity filter '{target_risk}'. Supported: {', '.join(sorted(valid_risks))}.",
        )

    after_iso = None
    if created_after is not None:
        try:
            dt = datetime.fromisoformat(created_after.replace("Z", "+00:00"))
            after_iso = dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            raise HTTPException(
                status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Invalid ISO 8601 datetime format for 'created_after': '{created_after}'.",
            )

    before_iso = None
    if created_before is not None:
        try:
            dt = datetime.fromisoformat(created_before.replace("Z", "+00:00"))
            before_iso = dt.astimezone(timezone.utc).isoformat()
        except ValueError:
            raise HTTPException(
                status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Invalid ISO 8601 datetime format for 'created_before': '{created_before}'.",
            )

    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        total, items = query_investigations(
            conn=conn,
            limit=limit,
            offset=offset,
            status=status.lower() if status else None,
            risk_level=target_risk.lower() if target_risk else None,
            created_after=after_iso,
            created_before=before_iso,
            is_test=is_test,
            include_test=include_test,
        )
        return PaginatedInvestigationsResponse(
            total=total,
            limit=limit,
            offset=offset,
            items=items,
        )
    finally:
        conn.close()


@router.get("/investigations/{investigation_id}")
async def get_investigation(
    investigation_id: str,
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_READ)),
) -> dict[str, Any]:
    """Retrieve the current state snapshot of an investigation."""
    graph = get_shared_graph()
    config = {"configurable": {"thread_id": investigation_id}}
    snapshot = graph.get_state(config)

    if not snapshot or not snapshot.values:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    is_pending = snapshot.next == ("approval_gate",)

    # Use authoritative status from investigation_registry if available
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    reg_status = None
    reg_outcome = None
    try:
        cur = conn.execute("SELECT status, outcome_summary FROM investigation_registry WHERE investigation_id = ?;", (investigation_id,))
        row = cur.fetchone()
        if row:
            reg_status = row[0]
            reg_outcome = row[1]
    finally:
        conn.close()

    return {
        "investigation_id": investigation_id,
        "status": reg_status or ("pending_approval" if is_pending else "completed"),
        "outcome_summary": reg_outcome,
        "next": list(snapshot.next),
        "next_nodes": list(snapshot.next),
        "values": {
            k: v for k, v in snapshot.values.items() if k not in ("audit_recorder",)
        },
    }
