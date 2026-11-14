"""
Phase 11 Category 7: Grounded Crash Recovery & Startup Reconciliation Tests (T11-REC1..12)
Exact specifications from locked Contract v1.5 §12.7.
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
import pytest
from starlette.testclient import TestClient

from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.schemas import (
    ActionDispatchStartedPayload,
    ActionExecutedPayload,
    ActionVerifiedPayload,
    ApprovalGrantedPayload,
    ApprovalRejectedPayload,
    ApprovalRequestedPayload,
    AuditEventType,
    ExecutionAuthorizedPayload,
    ExecutionCompletedPayload,
)
from backend.app.audit.store import AuditStore, create_audit_connection
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import (
    create_session,
    create_user,
    init_auth_db,
    reconcile_startup_claims,
)
from backend.app.core.config import get_settings
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import (
    clear_execution_ownership_state,
    get_investigation_lock,
    release_process_exclusivity,
    sweep_inactive_locks,
)
from backend.app.main import app


@pytest.fixture
def recovery_env(tmp_path, monkeypatch):
    test_db = str(tmp_path / "test_recovery.db")
    ensure_consumption_table(test_db)
    init_auth_db(test_db)

    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", str(tmp_path / ".recovery_server.lock"))
    monkeypatch.setattr("backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH", test_db)
    monkeypatch.setattr("backend.app.audit.store.DEFAULT_AUDIT_DB_PATH", test_db)

    clear_execution_ownership_state()

    # Seed Admin and Approver
    conn = create_audit_connection(test_db)
    admin = create_user(conn, "admin", "AdminPassword12345!", UserRole.ADMINISTRATOR)
    admin_token = create_session(conn, admin.user_id, 3600)
    approver = create_user(conn, "approver1", "ApproverPassword12345!", UserRole.SECURITY_APPROVER)
    approver_token = create_session(conn, approver.user_id, 3600)
    conn.commit()
    conn.close()

    yield {
        "db_path": test_db,
        "admin_token": admin_token,
        "approver_token": approver_token,
        "approver": approver,
    }
    release_process_exclusivity()
    clear_execution_ownership_state()


def _insert_in_flight_claim(
    db_path: str,
    investigation_id: str,
    plan_id: str = "plan-rec-1",
    content_hash: str = "sha256:hash-1",
    status: str = "CLAIMED",
    decision: str = "APPROVED",
):
    conn = create_audit_connection(db_path)
    now_str = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO investigation_approvals
        (investigation_id, approval_id, plan_id, content_hash, decision, approver_username, reviewer_comment, status, claimed_at)
        VALUES (?, NULL, ?, ?, ?, 'approver1', 'test recovery', ?, ?);
        """,
        (investigation_id, plan_id, content_hash, decision, status, now_str),
    )
    conn.commit()
    conn.close()


def _emit(
    recorder: AuditRecorder,
    event_type: AuditEventType,
    investigation_id: str,
    component: str,
    actor: str,
    actor_type: str,
    outcome: str,
    payload: Any,
    outcome_detail: str = "",
    plan_id: str | None = None,
    approval_id: str | None = None,
    authorization_id: str | None = None,
    execution_id: str | None = None,
):
    return recorder.emit(
        event_type=event_type,
        timestamp=datetime.now(timezone.utc).isoformat(),
        investigation_id=investigation_id,
        component=component,
        actor=actor,
        actor_type=actor_type,
        outcome=outcome,
        payload=payload,
        outcome_detail=outcome_detail,
        plan_id=plan_id,
        approval_id=approval_id,
        authorization_id=authorization_id,
        execution_id=execution_id,
    )


def test_t11_rec1_startup_clean_terminal_restore(recovery_env):
    """T11-REC1: Startup reconciliation finds EXECUTION_COMPLETED audit event -> marks COMPLETED."""
    db_path = recovery_env["db_path"]
    inv_id = "inv-rec-1"
    plan_id = "plan-rec-1"
    approval_id = str(uuid.uuid4())
    execution_id = str(uuid.uuid4())
    auth_id = str(uuid.uuid4())

    _insert_in_flight_claim(db_path, inv_id, plan_id=plan_id)

    # Emit EXECUTION_COMPLETED into audit log
    recorder = AuditRecorder(AuditStore(db_path))
    _emit(
        recorder,
        event_type=AuditEventType.EXECUTION_COMPLETED,
        investigation_id=inv_id,
        component="execution_engine",
        plan_id=plan_id,
        approval_id=approval_id,
        authorization_id=auth_id,
        execution_id=execution_id,
        actor="execution_engine",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="All actions executed",
        payload=ExecutionCompletedPayload(
            execution_id=execution_id,
            authorization_id=auth_id,
            decision="EXECUTED",
            execution_hash="sha256:ex-hash-1",
            verified_count=1,
            total_actions=1,
        ),
    )

    reconciled = reconcile_startup_claims(db_path)
    assert reconciled == 1

    conn = create_audit_connection(db_path)
    row = conn.execute("SELECT status, approval_id, outcome_summary FROM investigation_approvals WHERE investigation_id = ?", (inv_id,)).fetchone()
    conn.close()
    assert row["status"] == "COMPLETED"
    assert row["approval_id"] == approval_id
    assert "decision=EXECUTED" in row["outcome_summary"]


def test_t11_rec2_startup_human_rejection_restore(recovery_env):
    """T11-REC2: Startup reconciliation finds APPROVAL_REJECTED audit event -> marks REJECTED."""
    db_path = recovery_env["db_path"]
    inv_id = "inv-rec-2"
    plan_id = "plan-rec-2"
    approval_id = str(uuid.uuid4())

    _insert_in_flight_claim(db_path, inv_id, plan_id=plan_id, decision="REJECTED")

    recorder = AuditRecorder(AuditStore(db_path))
    _emit(
        recorder,
        event_type=AuditEventType.APPROVAL_REJECTED,
        investigation_id=inv_id,
        component="approval_gate",
        plan_id=plan_id,
        approval_id=approval_id,
        actor="approver1",
        actor_type="human_claim",
        outcome="SUCCESS",
        outcome_detail="Rejected by human approver",
        payload=ApprovalRejectedPayload(
            plan_id=plan_id,
            content_hash="sha256:app-hash-2",
            approval_id=approval_id,
            reviewer_id_claim="approver1",
            reason="Plan rejected due to high operational impact",
        ),
    )

    reconciled = reconcile_startup_claims(db_path)
    assert reconciled == 1

    conn = create_audit_connection(db_path)
    row = conn.execute("SELECT status, approval_id, outcome_summary FROM investigation_approvals WHERE investigation_id = ?", (inv_id,)).fetchone()
    conn.close()
    assert row["status"] == "REJECTED"
    assert row["approval_id"] == approval_id
    assert row["outcome_summary"] == "REJECTED_BY_APPROVER"


def test_t11_rec3_startup_consumed_pre_dispatch(recovery_env):
    """T11-REC3: Startup reconciliation finds consumption but no dispatch events -> marks INDETERMINATE."""
    db_path = recovery_env["db_path"]
    inv_id = "inv-rec-3"
    plan_id = "plan-rec-3"
    approval_id = str(uuid.uuid4())

    _insert_in_flight_claim(db_path, inv_id, plan_id=plan_id)

    # Insert row in approval_consumption
    conn = create_audit_connection(db_path)
    conn.execute(
        "INSERT INTO approval_consumption (approval_id, investigation_id, plan_id, consumed_at, consumed_by) VALUES (?, ?, ?, ?, 'execution_engine')",
        (approval_id, inv_id, plan_id, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()

    reconciled = reconcile_startup_claims(db_path)
    assert reconciled == 1

    conn = create_audit_connection(db_path)
    row = conn.execute("SELECT status, approval_id, outcome_summary FROM investigation_approvals WHERE investigation_id = ?", (inv_id,)).fetchone()
    conn.close()
    assert row["status"] == "INDETERMINATE"
    assert row["approval_id"] == approval_id
    assert row["outcome_summary"] == "CONSUMED_PRE_DISPATCH_INTERRUPTED"


def test_t11_rec4_startup_unknown_dispatch_outcome(recovery_env):
    """T11-REC4: Startup reconciliation finds ACTION_DISPATCH_STARTED without result -> marks INDETERMINATE."""
    db_path = recovery_env["db_path"]
    inv_id = "inv-rec-4"
    plan_id = "plan-rec-4"
    approval_id = str(uuid.uuid4())
    auth_id = str(uuid.uuid4())
    execution_id = str(uuid.uuid4())

    _insert_in_flight_claim(db_path, inv_id, plan_id=plan_id)

    # Insert consumption
    conn = create_audit_connection(db_path)
    conn.execute(
        "INSERT INTO approval_consumption (approval_id, investigation_id, plan_id, consumed_at, consumed_by) VALUES (?, ?, ?, ?, 'execution_engine')",
        (approval_id, inv_id, plan_id, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()

    # Record ACTION_DISPATCH_STARTED but crash before execution success/failure
    recorder = AuditRecorder(AuditStore(db_path))
    _emit(
        recorder,
        event_type=AuditEventType.ACTION_DISPATCH_STARTED,
        investigation_id=inv_id,
        component="execution_engine",
        plan_id=plan_id,
        approval_id=approval_id,
        authorization_id=auth_id,
        execution_id=execution_id,
        actor="execution_engine",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Dispatching action 0",
        payload=ActionDispatchStartedPayload(
            action_index=0,
            action_type="recommend_indicator_block",
            target_namespace="INDICATOR",
            targets=["http://mock-threat-url.invalid"],
        ),
    )

    reconciled = reconcile_startup_claims(db_path)
    assert reconciled == 1

    conn = create_audit_connection(db_path)
    row = conn.execute("SELECT status, approval_id, outcome_summary FROM investigation_approvals WHERE investigation_id = ?", (inv_id,)).fetchone()
    conn.close()
    assert row["status"] == "INDETERMINATE"
    assert "started_actions=1" in row["outcome_summary"]


def test_t11_rec5_startup_partial_verification_preserved(recovery_env):
    """T11-REC5: Startup reconciliation preserves verified actions and unverified actions in outcome_summary."""
    db_path = recovery_env["db_path"]
    inv_id = "inv-rec-5"
    plan_id = "plan-rec-5"
    approval_id = str(uuid.uuid4())
    auth_id = str(uuid.uuid4())
    execution_id = str(uuid.uuid4())

    _insert_in_flight_claim(db_path, inv_id, plan_id=plan_id)

    # Insert consumption
    conn = create_audit_connection(db_path)
    conn.execute(
        "INSERT INTO approval_consumption (approval_id, investigation_id, plan_id, consumed_at, consumed_by) VALUES (?, ?, ?, ?, 'execution_engine')",
        (approval_id, inv_id, plan_id, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()

    recorder = AuditRecorder(AuditStore(db_path))
    # Action 0 started and verified
    _emit(
        recorder,
        event_type=AuditEventType.ACTION_DISPATCH_STARTED,
        investigation_id=inv_id,
        component="execution_engine",
        plan_id=plan_id,
        approval_id=approval_id,
        authorization_id=auth_id,
        execution_id=execution_id,
        actor="execution_engine",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Dispatch 0",
        payload=ActionDispatchStartedPayload(action_index=0, action_type="notify_analyst", target_namespace="ROLE", targets=["soc_analyst"]),
    )
    _emit(
        recorder,
        event_type=AuditEventType.ACTION_VERIFIED,
        investigation_id=inv_id,
        component="execution_engine",
        plan_id=plan_id,
        approval_id=approval_id,
        authorization_id=auth_id,
        execution_id=execution_id,
        actor="execution_engine",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Action 0 verified",
        payload=ActionVerifiedPayload(
            action_index=0,
            action_type="notify_analyst",
            verified=True,
            observer_system="notification_mock",
            observed_resource="soc_analyst",
            observation_method="api_query",
            details_summary="Verified",
        ),
    )
    # Action 1 started but crashed before verification
    _emit(
        recorder,
        event_type=AuditEventType.ACTION_DISPATCH_STARTED,
        investigation_id=inv_id,
        component="execution_engine",
        plan_id=plan_id,
        approval_id=approval_id,
        authorization_id=auth_id,
        execution_id=execution_id,
        actor="execution_engine",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Dispatch 1",
        payload=ActionDispatchStartedPayload(action_index=1, action_type="isolate_host", target_namespace="ENDPOINT", targets=["host-1"]),
    )

    reconciled = reconcile_startup_claims(db_path)
    assert reconciled == 1

    conn = create_audit_connection(db_path)
    row = conn.execute("SELECT status, outcome_summary FROM investigation_approvals WHERE investigation_id = ?", (inv_id,)).fetchone()
    conn.close()
    assert row["status"] == "INDETERMINATE"
    assert "verified_actions=1" in row["outcome_summary"]
    assert "started_actions=2" in row["outcome_summary"]


def test_t11_rec6_startup_unconsumed_checkpoint_lost(recovery_env):
    """T11-REC6: Startup reconciliation finds unconsumed CLAIMED/RESUMED -> marks INTERRUPTED_CHECKPOINT_LOST."""
    db_path = recovery_env["db_path"]
    inv_id = "inv-rec-6"

    _insert_in_flight_claim(db_path, inv_id, status="CLAIMED")

    reconciled = reconcile_startup_claims(db_path)
    assert reconciled == 1

    conn = create_audit_connection(db_path)
    row = conn.execute("SELECT status, outcome_summary FROM investigation_approvals WHERE investigation_id = ?", (inv_id,)).fetchone()
    conn.close()
    assert row["status"] == "INTERRUPTED_CHECKPOINT_LOST"
    assert row["outcome_summary"] == "CHECKPOINT_LOST_ON_PROCESS_EXIT"


def test_t11_rec7_authoritative_approval_id_parity(recovery_env):
    """T11-REC7: Verified that stamped approval_id matches approval_consumption and all audit_events."""
    db_path = recovery_env["db_path"]
    inv_id = "inv-rec-7"
    plan_id = "plan-rec-7"
    stamped_approval_id = str(uuid.uuid4())

    _insert_in_flight_claim(db_path, inv_id, plan_id=plan_id)

    # Insert consumption with stamped_approval_id
    conn = create_audit_connection(db_path)
    conn.execute(
        "INSERT INTO approval_consumption (approval_id, investigation_id, plan_id, consumed_at, consumed_by) VALUES (?, ?, ?, ?, 'execution_engine')",
        (stamped_approval_id, inv_id, plan_id, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()

    recorder = AuditRecorder(AuditStore(db_path))
    _emit(
        recorder,
        event_type=AuditEventType.EXECUTION_COMPLETED,
        investigation_id=inv_id,
        component="execution_engine",
        plan_id=plan_id,
        approval_id=stamped_approval_id,
        authorization_id=str(uuid.uuid4()),
        execution_id=str(uuid.uuid4()),
        actor="execution_engine",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Completed",
        payload=ExecutionCompletedPayload(
            execution_id=str(uuid.uuid4()),
            authorization_id=str(uuid.uuid4()),
            decision="EXECUTED",
            execution_hash="sha256:hash-rec-7",
            verified_count=1,
            total_actions=1,
        ),
    )

    reconcile_startup_claims(db_path)

    conn = create_audit_connection(db_path)
    claim = conn.execute("SELECT approval_id FROM investigation_approvals WHERE investigation_id = ?", (inv_id,)).fetchone()
    cons = conn.execute("SELECT approval_id FROM approval_consumption WHERE investigation_id = ?", (inv_id,)).fetchone()
    audit_ev = conn.execute("SELECT approval_id FROM audit_events WHERE investigation_id = ?", (inv_id,)).fetchone()
    conn.close()

    assert claim["approval_id"] == stamped_approval_id
    assert cons["approval_id"] == stamped_approval_id
    assert audit_ev["approval_id"] == stamped_approval_id


def test_t11_rec8_multiple_consumption_conflict(recovery_env):
    """T11-REC8: Startup reconciliation detects >1 consumption rows for investigation -> marks INDETERMINATE."""
    db_path = recovery_env["db_path"]
    inv_id = "inv-rec-8"
    plan_id = "plan-rec-8"

    _insert_in_flight_claim(db_path, inv_id, plan_id=plan_id)

    conn = create_audit_connection(db_path)
    # Insert 2 consumption rows (simulating anomalous multiple authorizations)
    conn.execute(
        "INSERT INTO approval_consumption (approval_id, investigation_id, plan_id, consumed_at, consumed_by) VALUES (?, ?, ?, ?, 'execution_engine')",
        ("app-1", inv_id, plan_id, datetime.now(timezone.utc).isoformat()),
    )
    conn.execute(
        "INSERT INTO approval_consumption (approval_id, investigation_id, plan_id, consumed_at, consumed_by) VALUES (?, ?, ?, ?, 'execution_engine')",
        ("app-2", inv_id, plan_id, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()

    reconciled = reconcile_startup_claims(db_path)
    assert reconciled == 1

    conn = create_audit_connection(db_path)
    row = conn.execute("SELECT status, outcome_summary FROM investigation_approvals WHERE investigation_id = ?", (inv_id,)).fetchone()
    conn.close()
    assert row["status"] == "INDETERMINATE"
    assert row["outcome_summary"] == "MULTIPLE_CONSUMPTIONS_DETECTED"


def test_t11_rec9_missing_verification_after_success(recovery_env):
    """T11-REC9: Recovery records executor success with verification unrecorded; does not convert to unavailable."""
    db_path = recovery_env["db_path"]
    inv_id = "inv-rec-9"
    plan_id = "plan-rec-9"
    approval_id = str(uuid.uuid4())
    auth_id = str(uuid.uuid4())
    execution_id = str(uuid.uuid4())

    _insert_in_flight_claim(db_path, inv_id, plan_id=plan_id)

    conn = create_audit_connection(db_path)
    conn.execute(
        "INSERT INTO approval_consumption (approval_id, investigation_id, plan_id, consumed_at, consumed_by) VALUES (?, ?, ?, ?, 'execution_engine')",
        (approval_id, inv_id, plan_id, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()

    recorder = AuditRecorder(AuditStore(db_path))
    _emit(
        recorder,
        event_type=AuditEventType.ACTION_DISPATCH_STARTED,
        investigation_id=inv_id,
        component="execution_engine",
        plan_id=plan_id,
        approval_id=approval_id,
        authorization_id=auth_id,
        execution_id=execution_id,
        actor="execution_engine",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Dispatch 0",
        payload=ActionDispatchStartedPayload(action_index=0, action_type="isolate_host", target_namespace="ENDPOINT", targets=["host-1"]),
    )
    # Execution succeeded, but verification crashed before running
    _emit(
        recorder,
        event_type=AuditEventType.ACTION_EXECUTED,
        investigation_id=inv_id,
        component="execution_engine",
        plan_id=plan_id,
        approval_id=approval_id,
        authorization_id=auth_id,
        execution_id=execution_id,
        actor="execution_engine",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Host isolated successfully",
        payload=ActionExecutedPayload(
            action_index=0,
            action_type="isolate_host",
            executor_success=True,
            target_system="endpoint_manager",
            target_resource="host-1",
            details_summary="Host isolated",
        ),
    )

    reconcile_startup_claims(db_path)

    conn = create_audit_connection(db_path)
    row = conn.execute("SELECT status, outcome_summary FROM investigation_approvals WHERE investigation_id = ?", (inv_id,)).fetchone()
    conn.close()

    # Must be marked INDETERMINATE (not VERIFICATION_UNAVAILABLE, not COMPLETED)
    assert row["status"] == "INDETERMINATE"
    assert "verified_actions=0" in row["outcome_summary"]
    assert "started_actions=1" in row["outcome_summary"]


def test_t11_rec10_audit_chain_verification_gate(recovery_env):
    """T11-REC10: Startup reconciliation checks AuditQuery.verify_global_chain(); flags INDETERMINATE if broken."""
    db_path = recovery_env["db_path"]
    inv_id = "inv-rec-10"

    _insert_in_flight_claim(db_path, inv_id)

    # Record legitimate audit event
    recorder = AuditRecorder(AuditStore(db_path))
    _emit(
        recorder,
        event_type=AuditEventType.APPROVAL_REQUESTED,
        investigation_id=inv_id,
        component="approval_gate",
        actor="approval_gate",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Approval requested",
        payload=ApprovalRequestedPayload(
            plan_id="p-10",
            content_hash="sha256:h-10",
            risk_level="low",
            risk_score=10.0,
            valid_until=datetime.now(timezone.utc).isoformat(),
        ),
    )

    # Tamper with the audit log payload directly to break the SHA-256 chain (dropping trigger to simulate raw file tampering)
    conn = create_audit_connection(db_path)
    conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
    conn.execute("UPDATE audit_events SET payload = '{\"tampered\": true}';")
    conn.commit()
    conn.close()

    reconciled = reconcile_startup_claims(db_path)
    assert reconciled == 1

    conn = create_audit_connection(db_path)
    row = conn.execute("SELECT status, outcome_summary FROM investigation_approvals WHERE investigation_id = ?", (inv_id,)).fetchone()
    conn.close()
    assert row["status"] == "INDETERMINATE"
    assert row["outcome_summary"] == "AUDIT_CHAIN_INTEGRITY_FAILURE"


def test_t11_rec11_immutable_decision_check(recovery_env):
    """T11-REC11: Retry supplying differing decision, plan_id, or content_hash returns 409 Conflict."""
    client = TestClient(app)
    approver_token = recovery_env["approver_token"]
    db_path = recovery_env["db_path"]
    inv_id = "inv-rec-11"

    # Pre-seed claim with APPROVED, plan_id="p1", content_hash="h1"
    conn = create_audit_connection(db_path)
    now_str = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO investigation_approvals
        (investigation_id, approval_id, plan_id, content_hash, decision, approver_username, reviewer_comment, status, claimed_at)
        VALUES (?, NULL, 'p1', 'h1', 'APPROVED', 'approver1', 'orig', 'CLAIMED', ?);
        """,
        (inv_id, now_str),
    )
    conn.commit()
    conn.close()

    # Retry with differing decision (REJECTED instead of APPROVED)
    resp = client.post(
        f"/investigations/{inv_id}/approve",
        json={"decision": "REJECTED", "plan_id": "p1", "content_hash": "h1"},
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert resp.status_code == 409
    assert "immutable" in resp.json()["detail"].lower()

    # Retry with differing content_hash
    resp2 = client.post(
        f"/investigations/{inv_id}/approve",
        json={"decision": "APPROVED", "plan_id": "p1", "content_hash": "h2-differing"},
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert resp2.status_code == 409
    assert "immutable" in resp2.json()["detail"].lower()


@pytest.mark.asyncio
async def test_t11_rec12_safe_mutex_entry_cleanup():
    """T11-REC12: Periodic cleanup prunes inactive unlocked mutex entries without touching active executions."""
    clear_execution_ownership_state()

    # Active lock
    active_inv = "inv-active"
    active_lock = get_investigation_lock(active_inv)
    await active_lock.acquire()

    # Idle locks
    idle_inv1 = "inv-idle-1"
    idle_inv2 = "inv-idle-2"
    get_investigation_lock(idle_inv1)
    get_investigation_lock(idle_inv2)

    # Run sweep: active_inv must be kept; idle_inv1 and idle_inv2 must be deleted
    swept = sweep_inactive_locks()
    assert swept == 2

    # Active lock is still locked
    assert active_lock.locked() is True

    # Release active lock
    active_lock.release()

    # Now sweeping again sweeps the newly released lock
    swept_again = sweep_inactive_locks()
    assert swept_again == 1
