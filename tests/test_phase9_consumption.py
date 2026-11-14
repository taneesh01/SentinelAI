"""
Phase 9 atomic consumption engine tests — Slice 2.

Covers:
  - Table creation
  - First consumption succeeds → exactly one ExecutionAuthorization returned
  - Persisted row correctness
  - Duplicate approval_id rejection (returns None)
  - Rollback on IntegrityError
  - DatabaseLockTimeoutError on SQLite lock/busy
  - Generic exception rollback
  - Connection cleanup
  - EXEC-CONC1: concurrent threads, exactly one wins

No LLM, no network (beyond SQLite file I/O).
"""
from __future__ import annotations

import os
import sqlite3
import tempfile
import threading
from datetime import datetime, timezone
from typing import Any
from unittest.mock import patch

import pytest
from pydantic import BaseModel, ConfigDict, Field

from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.store import AuditStore
from backend.app.execution.consumption import (
    DEFAULT_CONSUMPTION_DB_PATH,
    DatabaseLockTimeoutError,
    atomic_consume_and_authorize,
    ensure_consumption_table,
)
from backend.app.execution.schemas import ExecutionAuthorization


# ── Lightweight mock schemas ─────────────────────────────────────────
# Mirrors the subset of ApprovalDecision and ResponsePlan needed by
# atomic_consume_and_authorize.  We do NOT import Phase 7/8 schemas
# directly to keep Slice 2 tests self-contained and avoid coupling.


class MockValidatedAction(BaseModel):
    model_config = ConfigDict(frozen=True)
    action_index: int = 0
    action_type: str = "notify_analyst"


class MockApproval(BaseModel):
    """Minimal mock for ApprovalDecision — only approval_id is consumed."""

    model_config = ConfigDict(frozen=True)
    approval_id: str


class MockPlan(BaseModel):
    """Minimal mock for ResponsePlan — plan_id, content_hash, actions."""

    model_config = ConfigDict(frozen=True)
    plan_id: str
    content_hash: str
    actions: list[MockValidatedAction] = Field(default_factory=list)


# ── Fixture helpers ──────────────────────────────────────────────────


@pytest.fixture()
def db_path(tmp_path):
    """Temporary SQLite database path — cleaned up automatically."""
    path = str(tmp_path / "test_consumption.db")
    ensure_consumption_table(path)
    return path


@pytest.fixture()
def audit_recorder(db_path):
    store = AuditStore(db_path)
    store.init_db()
    return AuditRecorder(store)


def _make_approval(approval_id: str = "approval-1") -> MockApproval:
    return MockApproval(approval_id=approval_id)


def _make_plan(
    plan_id: str = "plan-1",
    content_hash: str = "sha256:abc",
    n_actions: int = 2,
) -> MockPlan:
    actions = [
        MockValidatedAction(action_index=i, action_type="notify_analyst")
        for i in range(n_actions)
    ]
    return MockPlan(plan_id=plan_id, content_hash=content_hash, actions=actions)


NOW = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


# ═══════════════════════════════════════════════════════════════════════
# Table Creation Tests
# ═══════════════════════════════════════════════════════════════════════


class TestTableCreation:
    """ensure_consumption_table creates the schema correctly."""

    def test_table_created(self, tmp_path):
        path = str(tmp_path / "new.db")
        ensure_consumption_table(path)

        conn = sqlite3.connect(path)
        cursor = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='approval_consumption'"
        )
        assert cursor.fetchone() is not None
        conn.close()

    def test_table_columns(self, tmp_path):
        path = str(tmp_path / "cols.db")
        ensure_consumption_table(path)

        conn = sqlite3.connect(path)
        cursor = conn.execute("PRAGMA table_info(approval_consumption)")
        columns = {row[1]: row[2] for row in cursor.fetchall()}
        conn.close()

        assert columns == {
            "approval_id": "TEXT",
            "investigation_id": "TEXT",
            "plan_id": "TEXT",
            "consumed_at": "TEXT",
            "consumed_by": "TEXT",
        }

    def test_idempotent_creation(self, tmp_path):
        path = str(tmp_path / "idem.db")
        ensure_consumption_table(path)
        ensure_consumption_table(path)  # Should not raise

    def test_approval_id_is_primary_key(self, tmp_path):
        path = str(tmp_path / "pk.db")
        ensure_consumption_table(path)

        conn = sqlite3.connect(path)
        cursor = conn.execute("PRAGMA table_info(approval_consumption)")
        rows = cursor.fetchall()
        conn.close()

        pk_columns = [row[1] for row in rows if row[5] == 1]
        assert pk_columns == ["approval_id"]


# ═══════════════════════════════════════════════════════════════════════
# First Consumption Tests
# ═══════════════════════════════════════════════════════════════════════


class TestFirstConsumption:
    """First call to atomic_consume_and_authorize succeeds."""

    def test_returns_execution_authorization(self, db_path, audit_recorder):
        approval = _make_approval()
        plan = _make_plan()

        auth = atomic_consume_and_authorize(
            approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
        )

        assert auth is not None
        assert isinstance(auth, ExecutionAuthorization)

    def test_authorization_fields(self, db_path, audit_recorder):
        approval = _make_approval("appr-42")
        plan = _make_plan("plan-42", "sha256:xyz", n_actions=3)

        auth = atomic_consume_and_authorize(
            approval, plan, "inv-42", NOW, audit_recorder=audit_recorder, db_path=db_path
        )

        assert auth.approval_id == "appr-42"
        assert auth.plan_id == "plan-42"
        assert auth.content_hash == "sha256:xyz"
        assert auth.investigation_id == "inv-42"
        assert auth.consumed_at == NOW.isoformat()
        assert auth.authorized_actions_count == 3
        assert auth.schema_version == "9.0"
        # authorization_id is a UUID string
        assert len(auth.authorization_id) > 0

    def test_persisted_row_correct(self, db_path, audit_recorder):
        approval = _make_approval("appr-check")
        plan = _make_plan("plan-check")

        atomic_consume_and_authorize(
            approval, plan, "inv-check", NOW, audit_recorder=audit_recorder, db_path=db_path
        )

        conn = sqlite3.connect(db_path)
        row = conn.execute(
            "SELECT * FROM approval_consumption WHERE approval_id = ?",
            ("appr-check",),
        ).fetchone()
        conn.close()

        assert row is not None
        assert row[0] == "appr-check"       # approval_id
        assert row[1] == "inv-check"         # investigation_id
        assert row[2] == "plan-check"        # plan_id
        assert row[3] == NOW.isoformat()     # consumed_at
        assert row[4] == "execution_engine"  # consumed_by (F7)

    def test_exactly_one_row_inserted(self, db_path, audit_recorder):
        approval = _make_approval("appr-single")
        plan = _make_plan()

        atomic_consume_and_authorize(
            approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
        )

        conn = sqlite3.connect(db_path)
        count = conn.execute(
            "SELECT COUNT(*) FROM approval_consumption"
        ).fetchone()[0]
        conn.close()

        assert count == 1


# ═══════════════════════════════════════════════════════════════════════
# Duplicate Rejection Tests
# ═══════════════════════════════════════════════════════════════════════


class TestDuplicateRejection:
    """Same approval_id cannot be consumed twice."""

    def test_second_attempt_returns_none(self, db_path, audit_recorder):
        approval = _make_approval("dup-1")
        plan = _make_plan()

        first = atomic_consume_and_authorize(
            approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
        )
        second = atomic_consume_and_authorize(
            approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
        )

        assert first is not None
        assert second is None

    def test_row_count_stays_one_after_duplicate(self, db_path, audit_recorder):
        approval = _make_approval("dup-row")
        plan = _make_plan()

        atomic_consume_and_authorize(
            approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
        )
        atomic_consume_and_authorize(
            approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
        )

        conn = sqlite3.connect(db_path)
        count = conn.execute(
            "SELECT COUNT(*) FROM approval_consumption WHERE approval_id = ?",
            ("dup-row",),
        ).fetchone()[0]
        conn.close()

        assert count == 1

    def test_different_approval_ids_both_succeed(self, db_path, audit_recorder):
        plan = _make_plan()

        a1 = atomic_consume_and_authorize(
            _make_approval("a1"), plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
        )
        a2 = atomic_consume_and_authorize(
            _make_approval("a2"), plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
        )

        assert a1 is not None
        assert a2 is not None
        assert a1.authorization_id != a2.authorization_id


# ═══════════════════════════════════════════════════════════════════════
# Rollback on IntegrityError
# ═══════════════════════════════════════════════════════════════════════


class TestRollbackOnIntegrityError:
    """IntegrityError rolls back and returns None."""

    def test_rollback_preserves_original_row(self, db_path, audit_recorder):
        approval = _make_approval("rollback-1")
        plan = _make_plan("original-plan")

        atomic_consume_and_authorize(
            approval, plan, "inv-original", NOW, audit_recorder=audit_recorder, db_path=db_path
        )

        # Attempt with different plan — same approval_id
        plan2 = _make_plan("different-plan")
        result = atomic_consume_and_authorize(
            approval, plan2, "inv-different", NOW, audit_recorder=audit_recorder, db_path=db_path
        )
        assert result is None

        # Original row unchanged
        conn = sqlite3.connect(db_path)
        row = conn.execute(
            "SELECT plan_id, investigation_id FROM approval_consumption WHERE approval_id = ?",
            ("rollback-1",),
        ).fetchone()
        conn.close()

        assert row[0] == "original-plan"
        assert row[1] == "inv-original"


# ═══════════════════════════════════════════════════════════════════════
# DatabaseLockTimeoutError Translation (F11)
# ═══════════════════════════════════════════════════════════════════════


class TestDatabaseLockTimeoutError:
    """SQLite 'locked'/'busy' OperationalError → DatabaseLockTimeoutError."""

    def test_locked_error_translated(self, db_path, audit_recorder):
        approval = _make_approval("lock-1")
        plan = _make_plan()

        with patch("backend.app.execution.consumption.create_audit_connection") as mock_conn_fn:
            mock_conn = mock_conn_fn.return_value
            mock_cursor = mock_conn.cursor.return_value
            mock_cursor.execute.side_effect = sqlite3.OperationalError(
                "database is locked"
            )

            with pytest.raises(DatabaseLockTimeoutError, match="lock contention"):
                atomic_consume_and_authorize(
                    approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
                )

            mock_conn.rollback.assert_called_once()

    def test_busy_error_translated(self, db_path, audit_recorder):
        approval = _make_approval("busy-1")
        plan = _make_plan()

        with patch("backend.app.execution.consumption.create_audit_connection") as mock_conn_fn:
            mock_conn = mock_conn_fn.return_value
            mock_cursor = mock_conn.cursor.return_value
            mock_cursor.execute.side_effect = sqlite3.OperationalError(
                "database table is busy"
            )

            with pytest.raises(DatabaseLockTimeoutError):
                atomic_consume_and_authorize(
                    approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
                )

    def test_other_operational_error_propagated(self, db_path, audit_recorder):
        """Non-lock OperationalError re-raised without translation."""
        approval = _make_approval("other-1")
        plan = _make_plan()

        with patch("backend.app.execution.consumption.create_audit_connection") as mock_conn_fn:
            mock_conn = mock_conn_fn.return_value
            mock_cursor = mock_conn.cursor.return_value
            mock_cursor.execute.side_effect = sqlite3.OperationalError(
                "disk I/O error"
            )

            with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
                atomic_consume_and_authorize(
                    approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
                )

            mock_conn.rollback.assert_called_once()


# ═══════════════════════════════════════════════════════════════════════
# Generic Exception Rollback
# ═══════════════════════════════════════════════════════════════════════


class TestGenericExceptionRollback:
    """Unexpected exceptions roll back and propagate."""

    def test_generic_exception_rolls_back_and_propagates(self, db_path, audit_recorder):
        approval = _make_approval("gen-1")
        plan = _make_plan()

        with patch("backend.app.execution.consumption.create_audit_connection") as mock_conn_fn:
            mock_conn = mock_conn_fn.return_value
            mock_cursor = mock_conn.cursor.return_value
            mock_cursor.execute.side_effect = RuntimeError("unexpected crash")

            with pytest.raises(RuntimeError, match="unexpected crash"):
                atomic_consume_and_authorize(
                    approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
                )

            mock_conn.rollback.assert_called_once()


# ═══════════════════════════════════════════════════════════════════════
# Connection Cleanup
# ═══════════════════════════════════════════════════════════════════════


class TestConnectionCleanup:
    """Connection is always closed in finally block."""

    def test_connection_closed_on_success(self, db_path, audit_recorder):
        approval = _make_approval("cleanup-ok")
        plan = _make_plan()

        with patch("backend.app.execution.consumption.create_audit_connection") as mock_conn_fn:
            mock_conn = mock_conn_fn.return_value
            mock_cursor = mock_conn.cursor.return_value
            mock_cursor.execute.return_value = None
            mock_conn.execute.return_value.fetchone.return_value = None

            atomic_consume_and_authorize(
                approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
            )

            mock_conn.close.assert_called_once()

    def test_connection_closed_on_integrity_error(self, db_path, audit_recorder):
        approval = _make_approval("cleanup-dup")
        plan = _make_plan()

        with patch("backend.app.execution.consumption.create_audit_connection") as mock_conn_fn:
            mock_conn = mock_conn_fn.return_value
            mock_cursor = mock_conn.cursor.return_value
            mock_cursor.execute.side_effect = sqlite3.IntegrityError("UNIQUE")
            mock_conn.execute.return_value.fetchone.return_value = (1,)

            result = atomic_consume_and_authorize(
                approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
            )

            assert result is None
            mock_conn.close.assert_called_once()

    def test_connection_closed_on_generic_exception(self, db_path, audit_recorder):
        approval = _make_approval("cleanup-err")
        plan = _make_plan()

        with patch("backend.app.execution.consumption.create_audit_connection") as mock_conn_fn:
            mock_conn = mock_conn_fn.return_value
            mock_cursor = mock_conn.cursor.return_value
            mock_cursor.execute.side_effect = ValueError("bad")

            with pytest.raises(ValueError):
                atomic_consume_and_authorize(
                    approval, plan, "inv-1", NOW, audit_recorder=audit_recorder, db_path=db_path
                )

            mock_conn.close.assert_called_once()


# ═══════════════════════════════════════════════════════════════════════
# EXEC-CONC1: Concurrent Consumption — Exactly One Winner
# ═══════════════════════════════════════════════════════════════════════


class TestConcurrentConsumption:
    """EXEC-CONC1: Two threads race to consume the same approval_id.

    Exactly one gets an ExecutionAuthorization; the other gets None.
    This tests the SQLite-level guarantee for the tested configuration,
    NOT distributed/multi-host execution (contract scope).
    """

    def test_exec_conc1_exactly_one_winner(self, db_path, audit_recorder):
        approval = _make_approval("conc-race")
        plan = _make_plan()
        results: list[ExecutionAuthorization | None] = [None, None]
        errors: list[Exception | None] = [None, None]
        barrier = threading.Barrier(2, timeout=5)

        def consume(index: int) -> None:
            try:
                barrier.wait()
                results[index] = atomic_consume_and_authorize(
                    approval, plan, "inv-conc", NOW, audit_recorder=audit_recorder, db_path=db_path
                )
            except Exception as e:
                errors[index] = e

        t0 = threading.Thread(target=consume, args=(0,))
        t1 = threading.Thread(target=consume, args=(1,))
        t0.start()
        t1.start()
        t0.join(timeout=10)
        t1.join(timeout=10)

        # No unexpected exceptions
        assert errors[0] is None, f"Thread 0 error: {errors[0]}"
        assert errors[1] is None, f"Thread 1 error: {errors[1]}"

        # Exactly one winner
        winners = [r for r in results if r is not None]
        losers = [r for r in results if r is None]

        assert len(winners) == 1, f"Expected exactly 1 winner, got {len(winners)}"
        assert len(losers) == 1, f"Expected exactly 1 loser, got {len(losers)}"

        # Winner has correct fields
        winner = winners[0]
        assert isinstance(winner, ExecutionAuthorization)
        assert winner.approval_id == "conc-race"
        assert winner.plan_id == plan.plan_id

        # Only one row in the database
        conn = sqlite3.connect(db_path)
        count = conn.execute(
            "SELECT COUNT(*) FROM approval_consumption WHERE approval_id = ?",
            ("conc-race",),
        ).fetchone()[0]
        conn.close()
        assert count == 1
