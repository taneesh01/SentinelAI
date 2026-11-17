"""
Phase 11 Human Approval Decision API Endpoints.

Locked Contract v1.5 §6, §8.2, §8.4:
- POST /investigations/{id}/approve & POST /approve: Submit human approval decision.
- Server-side identity binding: reviewer_id strictly overridden by current_user.username.
- Mutex-serialized execution ownership with task shielding.
- Authoritative approval_id propagation and terminal-state lifecycle recording.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from langgraph.types import Command
from pydantic import BaseModel, ConfigDict, Field

from backend.app.approval.schemas import ApprovalDecision, ApprovalInput
from backend.app.audit.store import DEFAULT_AUDIT_DB_PATH, create_audit_connection
from backend.app.auth.dependencies import require_permission
from backend.app.auth.rate_limiter import enforce_approval_rate_limit
from backend.app.auth.schemas import Permission, UserRecord
from backend.app.core.config import get_settings
from backend.app.execution.ownership import (
    _active_execution_tasks,
    _active_investigation_tasks,
    get_investigation_lock,
    is_shutting_down,
    is_worker_active,
    register_worker_done,
    register_worker_start,
    wait_for_worker_disengage,
)
from backend.app.execution.schemas import ExecutionResult
from backend.app.graph.service import get_shared_graph
from backend.app.registry.schemas import PaginatedPendingApprovalsResponse
from backend.app.registry.store import (
    query_pending_approvals,
    update_investigation_status,
)

router = APIRouter(tags=["Approvals"])


class ApprovalRequestPayload(BaseModel):
    """Payload to submit an approval decision for an investigation."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["APPROVED", "REJECTED"]
    plan_id: str = Field(max_length=64)
    content_hash: str = Field(max_length=128)
    reviewer_comment: str = Field(default="", max_length=500)
    reviewer_id: str | None = Field(
        default=None,
        max_length=64,
        description="Untrusted client field; strictly overridden by server",
    )
    investigation_id: str | None = Field(default=None, max_length=64)


def _sync_resume_graph(investigation_id: str, approval_input: ApprovalInput) -> dict[str, Any]:
    """Synchronous execution of graph resume in worker thread."""
    graph = get_shared_graph()
    config = {"configurable": {"thread_id": investigation_id}}

    for _ in graph.stream(Command(resume=approval_input), config):
        pass

    snapshot = graph.get_state(config)
    return {
        "values": snapshot.values if snapshot else {},
    }


def _sync_resume_graph_worker(
    investigation_id: str,
    approval_input: ApprovalInput,
    db_path: str,
) -> dict[str, Any]:
    """Synchronous worker thread function executing graph and updating terminal status in SQLite."""
    try:
        out = _sync_resume_graph(investigation_id, approval_input)
        vals = out.get("values", {})

        approval_decision = vals.get("approval_decision")
        if isinstance(approval_decision, dict):
            approval_decision = ApprovalDecision(**approval_decision)

        execution_result = vals.get("execution_result")
        if isinstance(execution_result, dict):
            execution_result = ExecutionResult(**execution_result)

        stamped_approval_id = approval_decision.approval_id if approval_decision else None
        completed_at = datetime.now(timezone.utc).isoformat()

        if approval_input.decision == "APPROVED":
            final_status = "COMPLETED"
            summary = (
                f"decision={execution_result.decision if execution_result else 'UNKNOWN'}"
            )
        else:
            final_status = "REJECTED"
            summary = "REJECTED_BY_APPROVER"

        # Record terminal state in SQLite atomically from the worker thread (§F12-S2-03)
        conn = create_audit_connection(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                UPDATE investigation_approvals
                SET status = ?, approval_id = ?, completed_at = ?, outcome_summary = ?
                WHERE investigation_id = ?;
                """,
                (final_status, stamped_approval_id, completed_at, summary, investigation_id),
            )
            reg_status = "completed" if final_status == "COMPLETED" else ("rejected" if final_status == "REJECTED" else "failed")
            update_investigation_status(
                conn=conn,
                investigation_id=investigation_id,
                status=reg_status,
                outcome_summary=summary,
                completed_at=completed_at,
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        try:
            from backend.app.observability.metrics import (
                APPROVAL_REQUESTS_TOTAL,
                EXECUTIONS_TOTAL,
            )
            dec_lbl = "approved" if approval_input.decision.upper() == "APPROVED" else "rejected"
            APPROVAL_REQUESTS_TOTAL.inc(labels={"decision": dec_lbl})
            out_lbl = "completed" if final_status == "COMPLETED" else "rejected"
            EXECUTIONS_TOTAL.inc(labels={"outcome": out_lbl})
        except Exception:
            pass

        return {
            "investigation_id": investigation_id,
            "status": final_status,
            "decision": approval_input.decision,
            "approval_id": stamped_approval_id,
            "execution_result": execution_result.model_dump() if execution_result else None,
        }
    except Exception as e:
        conn = create_audit_connection(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            err_summary = f"EXECUTION_ERROR: {type(e).__name__}: {str(e)}"
            completed_at = datetime.now(timezone.utc).isoformat()
            conn.execute(
                """
                UPDATE investigation_approvals
                SET status = 'FAILED', completed_at = ?, outcome_summary = ?
                WHERE investigation_id = ? AND status IN ('CLAIMED', 'RESUMED');
                """,
                (completed_at, err_summary, investigation_id),
            )
            update_investigation_status(
                conn=conn,
                investigation_id=investigation_id,
                status="failed",
                outcome_summary=err_summary,
                completed_at=completed_at,
            )
            conn.commit()
            try:
                from backend.app.observability.metrics import EXECUTIONS_TOTAL
                EXECUTIONS_TOTAL.inc(labels={"outcome": "failed"})
            except Exception:
                pass
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
        raise
    finally:
        register_worker_done(investigation_id)


async def _run_approval_execution_task(
    investigation_id: str,
    approval_input: ApprovalInput,
    inv_lock: asyncio.Lock,
    db_path: str,
) -> dict[str, Any]:
    """Background execution task maintaining strong lock ownership until synchronous worker terminates."""
    now_str = datetime.now(timezone.utc).isoformat()
    # Mark as RESUMED in SQLite
    conn = create_audit_connection(db_path)
    try:
        conn.execute(
            """
            UPDATE investigation_approvals
            SET status = 'RESUMED', resumed_at = ?
            WHERE investigation_id = ?;
            """,
            (now_str, investigation_id),
        )
    finally:
        conn.close()

    register_worker_start(investigation_id)
    try:
        # Execute graph resume synchronously on worker thread
        return await asyncio.to_thread(
            _sync_resume_graph_worker, investigation_id, approval_input, db_path
        )
    finally:
        # Crucial: never release lock until synchronous worker thread actually disengages
        await wait_for_worker_disengage(investigation_id)
        inv_lock.release()
        _active_investigation_tasks.pop(investigation_id, None)


async def _handle_approval_decision(
    investigation_id: str,
    payload: ApprovalRequestPayload,
    current_user: UserRecord,
) -> dict[str, Any]:
    # 0. Check shutdown state
    if is_shutting_down():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SERVER_SHUTTING_DOWN: Server is shutting down and cannot accept new approvals.",
        )

    # 1. Enforce approver rate limit (§7.3)
    enforce_approval_rate_limit(current_user.username)

    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH

    # 2. Acquire per-investigation mutex non-blockingly (§6.1, §6.2)
    inv_lock = get_investigation_lock(investigation_id)
    if inv_lock.locked() or is_worker_active(investigation_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="INVESTIGATION_EXECUTION_IN_PROGRESS: Approval execution is already in progress for this investigation.",
        )

    await inv_lock.acquire()
    lock_held = True

    try:
        # 3. Check / Insert claim in SQLite under BEGIN IMMEDIATE
        conn = create_audit_connection(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            cursor = conn.execute(
                "SELECT * FROM investigation_approvals WHERE investigation_id = ?;",
                (investigation_id,),
            )
            existing = cursor.fetchone()

            if existing:
                row = dict(existing)
                # Check for immutable parameter mismatch (§6.5)
                if (
                    row["plan_id"] != payload.plan_id
                    or row["content_hash"] != payload.content_hash
                    or row["decision"] != payload.decision
                    or row["reviewer_comment"] != payload.reviewer_comment
                ):
                    conn.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="APPROVAL_DECISION_IMMUTABLE_CONFLICT: Approval decision parameters cannot be altered on retry.",
                    )

                if row["status"] in ("COMPLETED", "REJECTED", "FAILED", "INDETERMINATE", "INTERRUPTED_CHECKPOINT_LOST"):
                    conn.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=f"Investigation approval already decided with terminal status '{row['status']}'.",
                    )

                if row["status"] in ("CLAIMED", "RESUMED"):
                    conn.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="INVESTIGATION_EXECUTION_IN_PROGRESS: Approval execution is already in progress.",
                    )

            # Insert new CLAIMED record
            now_str = datetime.now(timezone.utc).isoformat()
            conn.execute(
                """
                INSERT INTO investigation_approvals
                (investigation_id, approval_id, plan_id, content_hash, decision, approver_username, reviewer_comment, status, claimed_at)
                VALUES (?, NULL, ?, ?, ?, ?, ?, 'CLAIMED', ?);
                """,
                (
                    investigation_id,
                    payload.plan_id,
                    payload.content_hash,
                    payload.decision,
                    current_user.username,  # Server-side identity binding (§8.4, P11-I1)
                    payload.reviewer_comment,
                    now_str,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        # 4. Construct server-bound ApprovalInput
        approval_input = ApprovalInput(
            decision=payload.decision,
            plan_id=payload.plan_id,
            content_hash=payload.content_hash,
            reviewer_id=current_user.username,  # Server-bound identity
            reviewer_comment=payload.reviewer_comment,
        )

        # 5. Launch task-shielded background execution task (§6.1)
        task = asyncio.create_task(
            _run_approval_execution_task(
                investigation_id=investigation_id,
                approval_input=approval_input,
                inv_lock=inv_lock,
                db_path=db_path,
            )
        )
        lock_held = False  # _run_approval_execution_task owns releasing inv_lock in finally:

        _active_execution_tasks.add(task)
        _active_investigation_tasks[investigation_id] = task
        task.add_done_callback(_active_execution_tasks.discard)

        # Await shielded task; if client disconnects, task continues in background
        return await asyncio.shield(task)

    except Exception:
        if lock_held:
            inv_lock.release()
        raise


@router.get("/approvals/pending", response_model=PaginatedPendingApprovalsResponse)
async def list_pending_approvals(
    limit: int = Query(default=20, ge=1, le=100, description="Page limit (1-100)"),
    offset: int = Query(default=0, ge=0, description="Page offset (>= 0)"),
    current_user: UserRecord = Depends(require_permission(Permission.APPROVALS_DECIDE)),
) -> PaginatedPendingApprovalsResponse:
    """List all investigations currently awaiting human approval decision.

    Strictly read-only: does not claim, mutate, or consume approvals.
    Requires APPROVALS_DECIDE permission (Security Approver or Administrator).
    """
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        total, items = query_pending_approvals(conn, limit=limit, offset=offset)
        return PaginatedPendingApprovalsResponse(
            total=total,
            limit=limit,
            offset=offset,
            items=items,
        )
    finally:
        conn.close()


@router.post("/investigations/{investigation_id}/approve", status_code=status.HTTP_200_OK)
async def approve_investigation(
    investigation_id: str,
    payload: ApprovalRequestPayload,
    current_user: UserRecord = Depends(require_permission(Permission.APPROVALS_DECIDE)),
) -> dict[str, Any]:
    """Submit human approval decision for an investigation."""
    return await _handle_approval_decision(investigation_id, payload, current_user)


@router.post("/approve", status_code=status.HTTP_200_OK)
async def approve_alias(
    payload: ApprovalRequestPayload,
    current_user: UserRecord = Depends(require_permission(Permission.APPROVALS_DECIDE)),
) -> dict[str, Any]:
    """Route alias for /investigations/{id}/approve."""
    if not payload.investigation_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing required 'investigation_id' in payload.",
        )
    return await _handle_approval_decision(payload.investigation_id, payload, current_user)
