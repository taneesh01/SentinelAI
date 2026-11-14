"""
Phase 9 & 10 atomic approval consumption engine.

Contract v3.0 §5 & Phase 10 Locked Contract v1.6 §2.3:
- At-most-once consumption per approval_id via SQLite PRIMARY KEY.
- Mandatory AuditRecorder dependency (P10-I2).
- Single-connection co-transactional insertion of approval_consumption row
  and EXECUTION_AUTHORIZED audit event within BEGIN IMMEDIATE.
- Atomic commit or complete rollback on failure.
- Append-only: no UPDATE or DELETE in application code.
- consumed_by = "execution_engine" (system component ID, not human identity).

No LLM, no network (beyond SQLite file I/O), no subprocess.
"""
from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.store import create_audit_connection
from backend.app.execution.schemas import ExecutionAuthorization

if TYPE_CHECKING:
    from backend.app.approval.schemas import ApprovalDecision
    from backend.app.response.schemas import ResponsePlan

# ── Default database path (dev-mode; swappable in Phase 12) ──────────

DEFAULT_CONSUMPTION_DB_PATH = "approval_consumption.db"


def get_effective_audit_db_path(db_path: str | None = None) -> str:
    """Return effective audit database path, respecting test monkeypatching and Phase 11/12 settings."""
    if db_path:
        return db_path
    if DEFAULT_CONSUMPTION_DB_PATH != "approval_consumption.db":
        return DEFAULT_CONSUMPTION_DB_PATH
    from backend.app.core.config import get_settings

    return get_settings().audit_db_path or DEFAULT_CONSUMPTION_DB_PATH


# ── Table DDL (§5) ───────────────────────────────────────────────────

_CREATE_TABLE_SQL = """\
CREATE TABLE IF NOT EXISTS approval_consumption (
    approval_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    consumed_at TEXT NOT NULL,
    consumed_by TEXT NOT NULL
);
"""

# ── Exception (§5 F11) ──────────────────────────────────────────────


class DatabaseLockTimeoutError(Exception):
    """Raised when SQLite reports database locked or busy beyond timeout."""

    pass


# ── Table initialization ────────────────────────────────────────────


def ensure_consumption_table(db_path: str | None = None) -> None:
    """Create the approval_consumption and audit_events tables if they do not already exist."""
    from backend.app.audit.store import AuditStore

    target_db = get_effective_audit_db_path(db_path)
    conn = create_audit_connection(target_db)
    try:
        conn.execute(_CREATE_TABLE_SQL)
        AuditStore(target_db).init_db(conn)
        conn.commit()
    finally:
        conn.close()


# ── Atomic consumption gate (Phase 10 §2.3) ──────────────────────────


def atomic_consume_and_authorize(
    approval: ApprovalDecision,
    plan: ResponsePlan,
    investigation_id: str,
    now: datetime,
    audit_recorder: AuditRecorder,
    db_path: str | None = None,
) -> ExecutionAuthorization | None:
    """Atomically consume an approval_id and issue an ExecutionAuthorization.

    Requires AuditRecorder as a mandatory dependency (P10-I2). Both the
    consumption record and the EXECUTION_AUTHORIZED audit event are inserted
    using the exact same SQLite connection and transaction under BEGIN IMMEDIATE.

    Returns:
        ExecutionAuthorization — on successful first consumption.
        None — if approval_id was already consumed (IntegrityError).

    Raises:
        TypeError — if audit_recorder is not provided.
        DatabaseLockTimeoutError — SQLite "locked"/"busy" OperationalError.
        Any other unexpected exception is rolled back and re-raised.
    """
    if audit_recorder is None:
        raise TypeError("audit_recorder is a mandatory dependency of atomic_consume_and_authorize")

    target_db = db_path
    if target_db is None:
        if hasattr(audit_recorder, "store") and audit_recorder.store.db_path:
            target_db = audit_recorder.store.db_path
        else:
            target_db = get_effective_audit_db_path()

    conn = create_audit_connection(target_db)
    try:
        cursor = conn.cursor()
        cursor.execute("BEGIN IMMEDIATE")

        # 1. Insert into approval_consumption
        cursor.execute(
            """
            INSERT INTO approval_consumption
            (approval_id, investigation_id, plan_id, consumed_at, consumed_by)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                approval.approval_id,
                investigation_id,
                plan.plan_id,
                now.isoformat(),
                "execution_engine",
            ),
        )

        # 2. Build ExecutionAuthorization
        auth = ExecutionAuthorization(
            authorization_id=str(uuid.uuid4()),
            approval_id=approval.approval_id,
            plan_id=plan.plan_id,
            content_hash=plan.content_hash,
            investigation_id=investigation_id,
            consumed_at=now.isoformat(),
            authorized_actions_count=len(plan.actions),
        )

        # 3. Record EXECUTION_AUTHORIZED in the EXACT SAME SQLite connection & transaction (P10-I2)
        audit_recorder.record_authorization_in_tx(
            conn=conn,
            authorization=auth,
            approval=approval,
            plan=plan,
            investigation_id=investigation_id,
            timestamp=now.isoformat(),
        )

        conn.commit()
        return auth
    except sqlite3.IntegrityError:
        conn.rollback()
        # Check if approval_id was already consumed
        row = conn.execute(
            "SELECT 1 FROM approval_consumption WHERE approval_id = ?",
            (approval.approval_id,),
        ).fetchone()
        if row:
            return None  # Already consumed
        raise
    except sqlite3.OperationalError as e:
        conn.rollback()
        err_msg = str(e).lower()
        if "locked" in err_msg or "busy" in err_msg:
            raise DatabaseLockTimeoutError(
                "SQLite lock contention timeout exceeded"
            ) from e
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
