"""
Phase 9 atomic approval consumption engine.

Contract v3.0 §5: Consumption Persistence & SQLite Transaction Specification.

Guarantees:
- At-most-once consumption per approval_id via SQLite PRIMARY KEY.
- Atomic INSERT with BEGIN IMMEDIATE (reserved write lock).
- Append-only: no UPDATE or DELETE in application code.
- consumed_by = "execution_engine" (system component ID, not human identity).
- Stronger tamper-evident audit deferred to Phase 10/12 (F3).

No LLM, no network (beyond SQLite file I/O), no subprocess.
"""
from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from backend.app.execution.schemas import ExecutionAuthorization

if TYPE_CHECKING:
    from backend.app.approval.schemas import ApprovalDecision
    from backend.app.response.schemas import ResponsePlan

# ── Default database path (dev-mode; swappable in Phase 12) ──────────

DEFAULT_CONSUMPTION_DB_PATH = "approval_consumption.db"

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


def ensure_consumption_table(db_path: str = DEFAULT_CONSUMPTION_DB_PATH) -> None:
    """Create the approval_consumption table if it does not already exist."""
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(_CREATE_TABLE_SQL)
        conn.commit()
    finally:
        conn.close()


# ── Atomic consumption gate (§5) ────────────────────────────────────


def atomic_consume_and_authorize(
    approval: ApprovalDecision,
    plan: ResponsePlan,
    investigation_id: str,
    now: datetime,
    db_path: str = DEFAULT_CONSUMPTION_DB_PATH,
) -> ExecutionAuthorization | None:
    """Atomically consume an approval_id and issue an ExecutionAuthorization.

    Returns:
        ExecutionAuthorization — on successful first consumption.
        None — if approval_id was already consumed (IntegrityError).

    Raises:
        DatabaseLockTimeoutError — SQLite "locked"/"busy" OperationalError (F11).
        Any other unexpected exception is rolled back and re-raised.

    Transaction semantics:
        BEGIN IMMEDIATE acquires a reserved write lock immediately,
        preventing concurrent writers from interleaving.  The PRIMARY KEY
        constraint on approval_id guarantees at-most-once insertion.
    """
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
    try:
        cursor = conn.cursor()
        cursor.execute("BEGIN IMMEDIATE")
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
        conn.commit()

        return ExecutionAuthorization(
            authorization_id=str(uuid.uuid4()),
            approval_id=approval.approval_id,
            plan_id=plan.plan_id,
            content_hash=plan.content_hash,
            investigation_id=investigation_id,
            consumed_at=now.isoformat(),
            authorized_actions_count=len(plan.actions),
        )
    except sqlite3.IntegrityError:
        conn.rollback()
        return None  # Already consumed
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
