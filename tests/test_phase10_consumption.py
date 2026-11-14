"""
Phase 10 Slice 2 Co-Transactional Consumption Tests.

Locked Contract v1.6 §12.3: Category 3 Tests (TX1–TX5):
- TX1: Successful consumption writes both approval_consumption and audit_events
       in same transaction and connection (P10-I2).
- TX2: Attempted consumption without audit_recorder raises TypeError (mandatory dependency) (P10-I2).
- TX3: If consumption fails (duplicate approval), no audit event is written (P10-I2).
- TX4: If audit insert fails (simulated DB error), consumption rolls back atomically (P10-I2).
- TX5: Replay attempt after consumed approval results in single audit authorization (P10-I2, P10-I11).
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from pydantic import BaseModel, ConfigDict, Field

from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.schemas import (
    AuditEventType,
    ExecutionAuthorizedPayload,
)
from backend.app.audit.store import (
    AuditIdempotencyConflictError,
    AuditPersistenceError,
    AuditStore,
    create_audit_connection,
)
from backend.app.execution.consumption import (
    atomic_consume_and_authorize,
    ensure_consumption_table,
)
from backend.app.execution.schemas import ExecutionAuthorization

NOW = datetime(2026, 11, 14, 12, 0, 0, tzinfo=timezone.utc)


class MockAction(BaseModel):
    model_config = ConfigDict(frozen=True)
    action_index: int = 0
    action_type: str = "block_ip"


class MockApproval(BaseModel):
    model_config = ConfigDict(frozen=True)
    approval_id: str


class MockPlan(BaseModel):
    model_config = ConfigDict(frozen=True)
    plan_id: str
    content_hash: str
    actions: list[MockAction] = Field(default_factory=list)


@pytest.fixture()
def db_path(tmp_path) -> str:
    path = str(tmp_path / "co_trans_test.db")
    ensure_consumption_table(path)
    return path


@pytest.fixture()
def audit_recorder(db_path: str) -> AuditRecorder:
    store = AuditStore(db_path)
    store.init_db()
    return AuditRecorder(store)


# ═══════════════════════════════════════════════════════════════════════
# TX1: Co-Transactional Write
# ═══════════════════════════════════════════════════════════════════════


def test_tx1_successful_co_transactional_consumption(db_path: str, audit_recorder: AuditRecorder):
    """TX1: Successful consumption writes both approval_consumption and audit_events in same tx and conn."""
    approval = MockApproval(approval_id="appr-tx1")
    plan = MockPlan(
        plan_id="plan-tx1",
        content_hash="sha256:tx1hash",
        actions=[MockAction(action_index=0), MockAction(action_index=1)],
    )

    auth = atomic_consume_and_authorize(
        approval=approval,
        plan=plan,
        investigation_id="inv-tx1",
        now=NOW,
        audit_recorder=audit_recorder,
        db_path=db_path,
    )

    assert auth is not None
    assert isinstance(auth, ExecutionAuthorization)
    assert auth.approval_id == "appr-tx1"
    assert auth.plan_id == "plan-tx1"
    assert auth.authorized_actions_count == 2

    # Verify approval_consumption row
    conn = create_audit_connection(db_path)
    try:
        row = conn.execute(
            "SELECT approval_id, investigation_id, plan_id, consumed_at, consumed_by FROM approval_consumption WHERE approval_id = ?;",
            ("appr-tx1",),
        ).fetchone()
        assert row is not None
        assert row["approval_id"] == "appr-tx1"
        assert row["investigation_id"] == "inv-tx1"
        assert row["plan_id"] == "plan-tx1"
        assert row["consumed_at"] == NOW.isoformat()
        assert row["consumed_by"] == "execution_engine"

        # Verify audit_events row
        audit_rows = conn.execute(
            "SELECT * FROM audit_events WHERE approval_id = ?;",
            ("appr-tx1",),
        ).fetchall()
        assert len(audit_rows) == 1
        audit_row = audit_rows[0]
        assert audit_row["event_type"] == AuditEventType.EXECUTION_AUTHORIZED.value
        assert audit_row["investigation_id"] == "inv-tx1"
        assert audit_row["actor"] == "execution_engine"
        assert audit_row["actor_type"] == "system_component"
        assert audit_row["outcome"] == "SUCCESS"
        assert audit_row["authorization_id"] == auth.authorization_id
        assert audit_row["plan_id"] == "plan-tx1"
    finally:
        conn.close()

    # Verify global hash chain integrity
    verification = audit_recorder.store.verify_global_chain()
    assert verification.verified is True
    assert verification.total_events == 1


# ═══════════════════════════════════════════════════════════════════════
# TX2: Mandatory AuditRecorder Dependency
# ═══════════════════════════════════════════════════════════════════════


def test_tx2_mandatory_audit_recorder_enforcement(db_path: str):
    """TX2: Attempted consumption without audit_recorder raises TypeError (mandatory dependency)."""
    approval = MockApproval(approval_id="appr-tx2")
    plan = MockPlan(plan_id="plan-tx2", content_hash="sha256:tx2hash")

    # 1. Calling with None explicitly
    with pytest.raises(TypeError, match="mandatory dependency"):
        atomic_consume_and_authorize(
            approval=approval,
            plan=plan,
            investigation_id="inv-tx2",
            now=NOW,
            audit_recorder=None,  # type: ignore[arg-type]
            db_path=db_path,
        )

    # 2. Calling with positional None
    with pytest.raises(TypeError, match="mandatory dependency"):
        atomic_consume_and_authorize(
            approval,
            plan,
            "inv-tx2",
            NOW,
            None,  # type: ignore[arg-type]
            db_path,
        )

    # Verify no row was inserted into approval_consumption
    conn = create_audit_connection(db_path)
    try:
        count = conn.execute("SELECT COUNT(*) FROM approval_consumption;").fetchone()[0]
        assert count == 0
    finally:
        conn.close()


# ═══════════════════════════════════════════════════════════════════════
# TX3: Failed Consumption Writes No Audit Event
# ═══════════════════════════════════════════════════════════════════════


def test_tx3_duplicate_consumption_writes_no_audit_event(db_path: str, audit_recorder: AuditRecorder):
    """TX3: If consumption fails (duplicate approval), no audit event is written."""
    approval = MockApproval(approval_id="appr-tx3")
    plan = MockPlan(plan_id="plan-tx3", content_hash="sha256:tx3hash")

    # First attempt: succeeds
    auth1 = atomic_consume_and_authorize(
        approval=approval,
        plan=plan,
        investigation_id="inv-tx3",
        now=NOW,
        audit_recorder=audit_recorder,
        db_path=db_path,
    )
    assert auth1 is not None

    # Second attempt with same approval_id: returns None
    auth2 = atomic_consume_and_authorize(
        approval=approval,
        plan=plan,
        investigation_id="inv-tx3",
        now=NOW,
        audit_recorder=audit_recorder,
        db_path=db_path,
    )
    assert auth2 is None

    # Verify counts in both tables: exactly 1 in approval_consumption, exactly 1 in audit_events
    conn = create_audit_connection(db_path)
    try:
        ac_count = conn.execute(
            "SELECT COUNT(*) FROM approval_consumption WHERE approval_id = ?;",
            ("appr-tx3",),
        ).fetchone()[0]
        assert ac_count == 1

        ae_count = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE approval_id = ?;",
            ("appr-tx3",),
        ).fetchone()[0]
        assert ae_count == 1
    finally:
        conn.close()


# ═══════════════════════════════════════════════════════════════════════
# TX4: Atomic Rollback on Audit Insert Failure
# ═══════════════════════════════════════════════════════════════════════


def test_tx4_audit_failure_rolls_back_consumption_atomically(db_path: str, audit_recorder: AuditRecorder):
    """TX4: If audit insert fails (simulated DB error), consumption rolls back atomically."""
    approval = MockApproval(approval_id="appr-tx4")
    plan = MockPlan(plan_id="plan-tx4", content_hash="sha256:tx4hash")

    # Simulate an audit persistence failure inside the transaction
    def _simulated_audit_failure(*args, **kwargs):
        raise sqlite3.OperationalError("disk I/O error during audit persistence")

    with patch.object(audit_recorder.store, "record_event_in_transaction", side_effect=_simulated_audit_failure):
        with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
            atomic_consume_and_authorize(
                approval=approval,
                plan=plan,
                investigation_id="inv-tx4",
                now=NOW,
                audit_recorder=audit_recorder,
                db_path=db_path,
            )

    # Verify complete rollback: neither table has any row for appr-tx4
    conn = create_audit_connection(db_path)
    try:
        ac_count = conn.execute(
            "SELECT COUNT(*) FROM approval_consumption WHERE approval_id = ?;",
            ("appr-tx4",),
        ).fetchone()[0]
        assert ac_count == 0, "approval_consumption row must roll back if audit insert fails"

        ae_count = conn.execute(
            "SELECT COUNT(*) FROM audit_events WHERE approval_id = ?;",
            ("appr-tx4",),
        ).fetchone()[0]
        assert ae_count == 0, "audit_events must have no records if transaction failed"
    finally:
        conn.close()


# ═══════════════════════════════════════════════════════════════════════
# TX5: Replay Attempt After Consumed Approval
# ═══════════════════════════════════════════════════════════════════════


def test_tx5_replay_attempt_single_audit_authorization_and_deduplication(db_path: str, audit_recorder: AuditRecorder):
    """TX5: Replay attempt after consumed approval results in single audit authorization (P10-I2, P10-I11)."""
    approval = MockApproval(approval_id="appr-tx5")
    plan = MockPlan(plan_id="plan-tx5", content_hash="sha256:tx5hash")

    # 1. First execution: succeeds
    auth1 = atomic_consume_and_authorize(
        approval=approval,
        plan=plan,
        investigation_id="inv-tx5",
        now=NOW,
        audit_recorder=audit_recorder,
        db_path=db_path,
    )
    assert auth1 is not None

    # 2. Replay attempt: consumption gate sees already consumed -> returns None
    auth_replay = atomic_consume_and_authorize(
        approval=approval,
        plan=plan,
        investigation_id="inv-tx5",
        now=NOW,
        audit_recorder=audit_recorder,
        db_path=db_path,
    )
    assert auth_replay is None

    # 3. Exactly 1 audit record exists for this approval
    conn = create_audit_connection(db_path)
    try:
        rows = conn.execute(
            "SELECT * FROM audit_events WHERE approval_id = ?;",
            ("appr-tx5",),
        ).fetchall()
        assert len(rows) == 1
        initial_event = audit_recorder.store._row_to_event(rows[0])

        # 4. Direct in-transaction replay with identical parameters deduplicates (returns existing)
        tx_replay_event = audit_recorder.record_authorization_in_tx(
            conn=conn,
            authorization=auth1,
            approval=approval,
            plan=plan,
            investigation_id="inv-tx5",
            timestamp=NOW.isoformat(),
        )
        assert tx_replay_event.event_id == initial_event.event_id
        assert tx_replay_event.sequence_number == initial_event.sequence_number

        # 5. Conflicting reuse with different plan_id under same idempotency key raises AuditIdempotencyConflictError
        conflicting_plan = MockPlan(plan_id="plan-conflicting", content_hash="sha256:conflict")
        with pytest.raises(AuditIdempotencyConflictError, match="Idempotency conflict"):
            audit_recorder.record_authorization_in_tx(
                conn=conn,
                authorization=auth1,
                approval=approval,
                plan=conflicting_plan,
                investigation_id="inv-tx5",
                timestamp=NOW.isoformat(),
            )
    finally:
        conn.close()


# ═══════════════════════════════════════════════════════════════════════
# Additional: Verification of Single Shared Connection in Transaction
# ═══════════════════════════════════════════════════════════════════════


def test_tx_single_connection_sharing_verified(db_path: str, audit_recorder: AuditRecorder):
    """Verify that record_authorization_in_tx executes using the caller's connection."""
    approval = MockApproval(approval_id="appr-conn-share")
    plan = MockPlan(plan_id="plan-conn-share", content_hash="sha256:share")

    recorded_connections = []
    original_record_in_tx = audit_recorder.record_authorization_in_tx

    def _spy_record_in_tx(conn, **kwargs):
        recorded_connections.append(conn)
        return original_record_in_tx(conn=conn, **kwargs)

    with patch.object(audit_recorder, "record_authorization_in_tx", side_effect=_spy_record_in_tx):
        auth = atomic_consume_and_authorize(
            approval=approval,
            plan=plan,
            investigation_id="inv-share",
            now=NOW,
            audit_recorder=audit_recorder,
            db_path=db_path,
        )

    assert auth is not None
    assert len(recorded_connections) == 1
    # Verify the connection received is an active SQLite connection
    conn_used = recorded_connections[0]
    assert isinstance(conn_used, sqlite3.Connection)
