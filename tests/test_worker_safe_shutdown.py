"""
Phase 12 Task 1.3: Worker-Safe Shutdown & Execution Ownership Tests.

Validates:
1. Cancelling an asyncio task while its worker thread is running keeps investigation ownership held.
2. Ownership is released only after the actual worker exits.
3. Second approval attempt while worker is active is rejected with 409 Conflict.
4. Application shutdown during active worker keeps SQLite connection usable until worker completes.
5. .server.lock remains held until all workers disengage.
6. Normal shutdown still completes cleanly.
7. Timeout and unknown-outcome scenarios never cause blind redispatch.
"""
from __future__ import annotations

import asyncio
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.testclient import TestClient

from backend.app.approval.schemas import ApprovalInput
from backend.app.audit.store import create_audit_connection
from backend.app.auth.schemas import UserRecord, UserRole
from backend.app.auth.store import init_auth_db, reconcile_startup_claims
from backend.app.core.config import Settings
from backend.app.execution.consumption import (
    ensure_consumption_table,
)
from backend.app.execution.ownership import (
    _active_execution_tasks,
    _active_investigation_tasks,
    _active_worker_events,
    acquire_process_exclusivity,
    clear_execution_ownership_state,
    get_investigation_lock,
    has_active_workers,
    is_worker_active,
    register_worker_done,
    register_worker_start,
    release_process_exclusivity,
    set_shutting_down,
    wait_for_all_workers_drain,
    wait_for_worker_disengage,
)
from backend.app.graph.checkpointer import get_sqlite_checkpointer
from backend.app.graph.service import (
    close_shared_checkpointer,
    get_shared_checkpointer,
    reset_shared_graph,
)
from backend.app.main import app, lifespan


@pytest.fixture(autouse=True)
def cleanup_ownership():
    """Ensure ownership state and lockfiles are clean before and after each test."""
    clear_execution_ownership_state()
    release_process_exclusivity()
    yield
    clear_execution_ownership_state()
    release_process_exclusivity()


@pytest.mark.asyncio
async def test_1_cancel_asyncio_task_worker_running_ownership_remains_held(tmp_path):
    """1. Cancel an asyncio task while worker thread is still running. Verify ownership remains held."""
    inv_id = "inv-cancel-ownership-01"
    inv_lock = get_investigation_lock(inv_id)
    await inv_lock.acquire()

    worker_started = threading.Event()
    worker_has_finished = False

    def _slow_sync_worker():
        nonlocal worker_has_finished
        try:
            # Signal worker has started
            worker_started.set()
            # Sleep in thread to simulate long-running graph node / tool call
            time.sleep(0.4)
            worker_has_finished = True
        finally:
            register_worker_done(inv_id)

    async def _runner_coro():
        register_worker_start(inv_id)
        try:
            return await asyncio.to_thread(_slow_sync_worker)
        finally:
            await wait_for_worker_disengage(inv_id)
            inv_lock.release()
            _active_investigation_tasks.pop(inv_id, None)

    task = asyncio.create_task(_runner_coro())
    _active_investigation_tasks[inv_id] = task

    # Wait until worker thread has actually started running
    while not worker_started.is_set():
        await asyncio.sleep(0.01)
    assert is_worker_active(inv_id) is True
    assert inv_lock.locked() is True

    # Cancel the asyncio task while the worker thread is in the middle of time.sleep(0.4)
    task.cancel()

    # Yield control to let task receive CancelledError and enter its finally: block
    await asyncio.sleep(0.05)

    # Invariant: Despite task.cancel(), worker thread is STILL RUNNING, so lock MUST REMAIN HELD
    assert is_worker_active(inv_id) is True, "Worker must still be reported active"
    assert inv_lock.locked() is True, "inv_lock must NOT be released while worker thread is active!"
    assert inv_id in _active_investigation_tasks, "Task tracking must remain active"

    # Wait for the task to complete its guarded finally: block
    try:
        await task
    except asyncio.CancelledError:
        pass

    assert worker_has_finished is True, "Worker thread must have run to completion"


@pytest.mark.asyncio
async def test_2_ownership_released_only_after_actual_worker_exits(tmp_path):
    """2. Verify ownership is released only after the actual worker exits."""
    inv_id = "inv-release-after-worker-02"
    inv_lock = get_investigation_lock(inv_id)
    await inv_lock.acquire()

    worker_duration = 0.25

    def _sync_worker():
        try:
            time.sleep(worker_duration)
        finally:
            register_worker_done(inv_id)

    async def _runner_coro():
        register_worker_start(inv_id)
        try:
            return await asyncio.to_thread(_sync_worker)
        finally:
            await wait_for_worker_disengage(inv_id)
            inv_lock.release()
            _active_investigation_tasks.pop(inv_id, None)

    task = asyncio.create_task(_runner_coro())
    _active_investigation_tasks[inv_id] = task

    await asyncio.sleep(0.05)
    assert is_worker_active(inv_id) is True
    assert inv_lock.locked() is True

    # Wait for task completion
    await task

    # Now that worker has genuinely exited, ownership MUST be fully released
    assert is_worker_active(inv_id) is False
    assert inv_lock.locked() is False
    assert inv_id not in _active_investigation_tasks


@pytest.mark.asyncio
async def test_3_attempt_second_approval_while_worker_active_rejected(tmp_path):
    """3. Attempt a second approval while the original worker remains active. Verify it is rejected."""
    from backend.app.api.approvals import _handle_approval_decision, ApprovalRequestPayload

    db_file = str(tmp_path / "test_second_approval.db")
    ensure_consumption_table(db_file)
    init_auth_db(db_file)

    inv_id = "inv-concurrent-approval-03"
    inv_lock = get_investigation_lock(inv_id)
    await inv_lock.acquire()
    register_worker_start(inv_id)

    mock_user = UserRecord(
        user_id="user-approver-1",
        username="approver1",
        username_normalized="approver1",
        role=UserRole.SECURITY_APPROVER,
        password_hash="dummy",
        is_active=True,
        created_at=datetime.now(timezone.utc).isoformat(),
    )

    payload = ApprovalRequestPayload(
        decision="APPROVED",
        plan_id="plan-001",
        content_hash="hash-001",
        reviewer_comment="Test approval",
    )

    # Attempt second approval while worker is active -> Must raise 409 Conflict
    with patch("backend.app.api.approvals.get_settings") as mock_settings:
        mock_settings.return_value.audit_db_path = db_file
        with pytest.raises(HTTPException) as exc_info:
            await _handle_approval_decision(inv_id, payload, mock_user)

        assert exc_info.value.status_code == 409
        assert "INVESTIGATION_EXECUTION_IN_PROGRESS" in exc_info.value.detail

    # Clean up
    register_worker_done(inv_id)
    inv_lock.release()


@pytest.mark.asyncio
async def test_4_shutdown_during_active_worker_keeps_sqlite_usable(tmp_path):
    """4. Initiate application shutdown during an active worker. Verify SQLite connection remains usable."""
    db_file = str(tmp_path / "test_shutdown_sqlite.db")
    saver = get_sqlite_checkpointer(db_path=db_file)
    reset_shared_graph(checkpointer=saver)

    inv_id = "inv-worker-shutdown-04"
    register_worker_start(inv_id)

    # While worker is active, close_shared_checkpointer MUST refuse to close the connection
    closed = close_shared_checkpointer()
    assert closed is False, "close_shared_checkpointer must refuse to close while workers are active"

    # Verify connection remains open and completely usable
    cfg = {"configurable": {"thread_id": inv_id, "checkpoint_ns": ""}}
    saver.put(cfg, {"v": 1, "id": "chk-active", "ts": "2026-11-14T12:00:00Z", "channel_values": {"step": 1}, "channel_versions": {}, "versions_seen": {}, "pending_sends": []}, {"source": "test", "step": 1, "writes": {}}, {})
    tuple_res = saver.get_tuple(cfg)
    assert tuple_res is not None

    # Disengage worker
    register_worker_done(inv_id)

    # Now close_shared_checkpointer should succeed
    closed_after = close_shared_checkpointer()
    assert closed_after is True


@pytest.mark.asyncio
async def test_5_server_lock_remains_held_until_all_workers_disengage(tmp_path):
    """5. Verify .server.lock remains held until all workers disengage."""
    lock_file = str(tmp_path / ".test_server.lock")
    acquire_process_exclusivity(lock_file)

    inv_id = "inv-drain-lock-05"
    register_worker_start(inv_id)

    # Simulate shutdown drain with a very short timeout (0.1s) while worker is still running
    drained = await wait_for_all_workers_drain(timeout=0.1)
    assert drained is False, "Drain must report False when workers fail to complete in time"
    assert has_active_workers() is True

    # Invariant: .server.lock must NOT be released if workers did not drain!
    # Test that another process attempt to acquire the lock raises RuntimeError
    with pytest.raises(RuntimeError, match="Process exclusivity violation"):
        acquire_process_exclusivity(lock_file)

    # Worker finally finishes
    register_worker_done(inv_id)
    assert has_active_workers() is False

    # Now release_process_exclusivity can cleanly release the lock
    release_process_exclusivity()

    # Second acquisition now succeeds
    f = acquire_process_exclusivity(lock_file)
    assert f is not None
    release_process_exclusivity()


@pytest.mark.asyncio
async def test_6_normal_shutdown_completes_cleanly(tmp_path):
    """6. Verify normal shutdown still completes cleanly when no workers are active."""
    lock_file = str(tmp_path / ".clean_server.lock")
    db_file = str(tmp_path / "clean_shutdown.db")

    custom_settings = Settings(
        server_lock_path=lock_file,
        audit_db_path=db_file,
        shutdown_timeout_seconds=2.0,
    )

    with patch("backend.app.main.get_settings", return_value=custom_settings):
        # Run lifespan context manager
        async with lifespan(app):
            # Assert lock is held during app lifespan
            with pytest.raises(RuntimeError, match="Process exclusivity violation"):
                acquire_process_exclusivity(lock_file)

        # After clean exit, lock is released and can be acquired again
        f = acquire_process_exclusivity(lock_file)
        assert f is not None
        release_process_exclusivity()


def test_7_timeout_and_unknown_outcome_never_cause_blind_redispatch(tmp_path):
    """7. Verify timeout and unknown-outcome scenarios never cause blind redispatch."""
    db_file = str(tmp_path / "test_unknown_outcome.db")
    ensure_consumption_table(db_file)
    init_auth_db(db_file)

    inv_id = "inv-fail-closed-07"
    plan_id = "plan-fc-01"
    approval_id = "appr-fc-01"
    now_str = datetime.now(timezone.utc).isoformat()

    conn = create_audit_connection(db_file)
    # Insert an interrupted claim (status RESUMED)
    conn.execute(
        """
        INSERT INTO investigation_approvals
        (investigation_id, approval_id, plan_id, content_hash, decision, approver_username, reviewer_comment, status, claimed_at, resumed_at)
        VALUES (?, NULL, ?, 'hash1', 'APPROVED', 'approver1', '', 'RESUMED', ?, ?);
        """,
        (inv_id, plan_id, now_str, now_str),
    )
    # Simulate consumption row recorded before crash, but NO EXECUTION_COMPLETED audit event
    conn.execute(
        """
        INSERT INTO approval_consumption (approval_id, investigation_id, plan_id, consumed_at, consumed_by)
        VALUES (?, ?, ?, ?, 'execution_engine');
        """,
        (approval_id, inv_id, plan_id, now_str),
    )
    conn.commit()
    conn.close()

    # Run startup reconciliation sweep
    reconciled = reconcile_startup_claims(db_file)
    assert reconciled == 1

    # Invariant: Terminal status must be INDETERMINATE, never redispatched
    conn = create_audit_connection(db_file)
    cursor = conn.execute("SELECT status, outcome_summary FROM investigation_approvals WHERE investigation_id = ?;", (inv_id,))
    row = cursor.fetchone()
    conn.close()

    assert row["status"] == "INDETERMINATE"
    assert "INTERRUPTED" in row["outcome_summary"]
