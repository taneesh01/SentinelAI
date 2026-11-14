"""
Phase 11 Investigation API Endpoints.

Locked Contract v1.5 §8.2:
- POST /investigations & POST /investigate: Trigger SecOps investigation workflow.
- GET /investigations/{id}: Query paused or completed investigation state.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from backend.app.auth.dependencies import require_permission
from backend.app.auth.rate_limiter import enforce_investigation_rate_limit
from backend.app.auth.schemas import Permission, UserRecord
from backend.app.execution.ownership import (
    get_investigation_lock,
    is_shutting_down,
    is_worker_active,
    register_worker_done,
    register_worker_start,
    wait_for_worker_disengage,
)
from backend.app.graph.service import get_shared_graph

router = APIRouter(tags=["Investigations"])


class InvestigationTriggerRequest(BaseModel):
    """Payload to initiate a new SecOps investigation."""

    model_config = ConfigDict(extra="forbid")

    event_type: str = Field(min_length=1, max_length=64)
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    investigation_id: str | None = Field(default=None, max_length=64)


def _validate_raw_payload_size(raw_payload: dict[str, Any]) -> None:
    """Validate that raw_payload does not exceed 64 KB (65,536 bytes) limit (T11-BOUND2)."""
    serialized = json.dumps(raw_payload)
    if len(serialized.encode("utf-8")) > 65536:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Payload size exceeds 64 KB limit.",
        )


def _run_initial_investigation_sync(initial_state: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    """Synchronous execution of investigation graph until first interrupt."""
    graph = get_shared_graph()
    # Run graph until interrupt at approval_gate
    for _ in graph.stream(initial_state, config):
        pass
    snapshot = graph.get_state(config)
    return {
        "next": snapshot.next,
        "values": snapshot.values,
    }


async def _handle_investigation_trigger(
    payload: InvestigationTriggerRequest,
    current_user: UserRecord,
) -> dict[str, Any]:
    # 0. Check shutdown state
    if is_shutting_down():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="SERVER_SHUTTING_DOWN: Server is shutting down and cannot accept new investigations.",
        )

    # 1. Enforce per-user investigation rate limit (§7.3)
    enforce_investigation_rate_limit(current_user.username)

    # 2. Enforce 64 KB payload bound (§8.1, T11-BOUND2)
    _validate_raw_payload_size(payload.raw_payload)

    inv_id = payload.investigation_id or str(uuid.uuid4())
    inv_lock = get_investigation_lock(inv_id)

    if inv_lock.locked() or is_worker_active(inv_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="INVESTIGATION_EXECUTION_IN_PROGRESS: An execution is already running for this investigation.",
        )

    await inv_lock.acquire()
    register_worker_start(inv_id)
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
        result = await asyncio.to_thread(_sync_worker)

        is_pending = result["next"] == ("approval_gate",)
        return {
            "investigation_id": inv_id,
            "status": "pending_approval" if is_pending else "completed",
            "next": list(result["next"]),
            "next_nodes": list(result["next"]),
            "values": {
                k: v for k, v in result["values"].items() if k not in ("audit_recorder",)
            },
        }
    finally:
        await wait_for_worker_disengage(inv_id)
        inv_lock.release()


@router.post("/investigations", status_code=status.HTTP_200_OK)
async def create_investigation(
    payload: InvestigationTriggerRequest,
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_CREATE)),
) -> dict[str, Any]:
    """Trigger a new SecOps investigation, executing until approval gate interrupt."""
    return await _handle_investigation_trigger(payload, current_user)


@router.post("/investigate", status_code=status.HTTP_200_OK)
async def investigate_alias(
    payload: InvestigationTriggerRequest,
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_CREATE)),
) -> dict[str, Any]:
    """Route alias for /investigations."""
    return await _handle_investigation_trigger(payload, current_user)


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
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Investigation '{investigation_id}' not found.",
        )

    is_pending = snapshot.next == ("approval_gate",)
    return {
        "investigation_id": investigation_id,
        "status": "pending_approval" if is_pending else "completed",
        "next": list(snapshot.next),
        "next_nodes": list(snapshot.next),
        "values": {
            k: v for k, v in snapshot.values.items() if k not in ("audit_recorder",)
        },
    }
