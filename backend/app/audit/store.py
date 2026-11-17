"""
Phase 10 Unified SQLite Audit Store and Hash-Chain Engine.

Locked Contract v1.6 §2, §4, §6:
- Unified SQLite storage sharing approval_consumption.db (P10-I0).
- Mandatory PRAGMA recursive_triggers = ON with connection verification (P10-I1).
- Append-only database triggers prohibiting UPDATE, DELETE, and INSERT OR REPLACE.
- Atomic sequence allocation and SHA-256 hash chaining within BEGIN IMMEDIATE transactions (P10-I3, P10-I4).
- Complete-component hashed idempotency with full metadata/payload conflict detection (P10-I11).
- Single-connection in-transaction recording API (P10-I2).
- Global hash-chain verification with optional head and count anchoring (P10-I5).
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from backend.app.audit.schemas import (
    AuditEvent,
    AuditEventPayload,
    AuditEventType,
)
from backend.app.policy.canonicalize import (
    canonical_hash,
    canonical_hash_excluding,
)

DEFAULT_AUDIT_DB_PATH = "approval_consumption.db"


# ── Exceptions ────────────────────────────────────────────────────────


class AuditIdempotencyConflictError(Exception):
    """Raised when an idempotency key is reused with differing metadata or payload."""

    pass


class AuditIntegrityError(Exception):
    """Raised when global hash chain verification detects tampering or gaps."""

    pass


class AuditPersistenceError(Exception):
    """Raised when an audit event fails to persist in SQLite."""

    pass


# ── Verification Result Model (§7) ───────────────────────────────────


class ChainVerificationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    verified: bool
    total_events: int
    head_hash: str
    violations: list[str] = Field(default_factory=list)


# ── Connection Factory with Pragma Verification (§2.1, §6.1) ─────────


def create_audit_connection(db_path: str = DEFAULT_AUDIT_DB_PATH) -> sqlite3.Connection:
    """Create an SQLite connection configured with mandatory security pragmas.

    Enforces and verifies:
    - PRAGMA foreign_keys = ON;
    - PRAGMA recursive_triggers = ON; (prevents INSERT OR REPLACE trigger bypass)
    """
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA recursive_triggers = ON;")

    cursor = conn.execute("PRAGMA recursive_triggers;")
    row = cursor.fetchone()
    if not row or row[0] != 1:
        conn.close()
        raise RuntimeError("Security initialization failed: PRAGMA recursive_triggers is not enabled.")

    return conn


# ── DDL Definitions (§6) ─────────────────────────────────────────────

_CREATE_TABLE_SQL = """\
CREATE TABLE IF NOT EXISTS audit_events (
    sequence_number INTEGER PRIMARY KEY,
    event_id TEXT UNIQUE NOT NULL,
    idempotency_key TEXT UNIQUE NOT NULL,
    event_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    component TEXT NOT NULL,
    plan_id TEXT,
    approval_id TEXT,
    authorization_id TEXT,
    execution_id TEXT,
    actor TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    outcome TEXT NOT NULL,
    outcome_detail TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    previous_event_hash TEXT NOT NULL,
    schema_version TEXT NOT NULL DEFAULT '10.0'
);
"""

_CREATE_INDEXES_SQL = """\
CREATE INDEX IF NOT EXISTS idx_audit_investigation
    ON audit_events(investigation_id, sequence_number);

CREATE INDEX IF NOT EXISTS idx_audit_event_type
    ON audit_events(event_type);

CREATE INDEX IF NOT EXISTS idx_audit_timestamp
    ON audit_events(timestamp);
"""

_CREATE_TRIGGERS_SQL = """\
CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: UPDATE prohibited');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: DELETE prohibited');
END;
"""


# ── AuditStore Engine ────────────────────────────────────────────────


class AuditStore:
    """Unified SQLite audit persistence and hash-chain engine."""

    def __init__(self, db_path: str = DEFAULT_AUDIT_DB_PATH):
        self.db_path = db_path

    def init_db(self, conn: sqlite3.Connection | None = None) -> None:
        """Initialize audit table, indexes, and triggers."""
        close_on_exit = False
        if conn is None:
            conn = create_audit_connection(self.db_path)
            close_on_exit = True

        try:
            conn.execute(_CREATE_TABLE_SQL)
            conn.executescript(_CREATE_INDEXES_SQL)
            conn.executescript(_CREATE_TRIGGERS_SQL)
            if close_on_exit:
                conn.commit()
        finally:
            if close_on_exit:
                conn.close()

    @staticmethod
    def compute_event_hash(event_dict: dict[str, Any]) -> str:
        """Compute canonical SHA-256 hash covering all event fields except event_hash."""
        return canonical_hash_excluding(event_dict, {"event_hash"})

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> AuditEvent:
        """Parse an SQLite row into a validated AuditEvent."""
        raw_dict = dict(row)
        if isinstance(raw_dict["payload"], str):
            raw_dict["payload"] = json.loads(raw_dict["payload"])
        return AuditEvent.model_validate(raw_dict)

    def record_event_in_transaction(
        self,
        conn: sqlite3.Connection,
        event_type: AuditEventType,
        timestamp: str,
        investigation_id: str,
        component: str,
        actor: str,
        actor_type: str,
        outcome: str,
        payload: AuditEventPayload,
        idempotency_key: str,
        outcome_detail: str = "",
        plan_id: str | None = None,
        approval_id: str | None = None,
        authorization_id: str | None = None,
        execution_id: str | None = None,
        event_id: str | None = None,
        schema_version: str = "10.0",
    ) -> AuditEvent:
        """Record an audit event within an active caller-managed SQLite transaction.

        Uses the provided connection and transaction without calling commit() or close().
        Performs:
        1. Comprehensive idempotency check (P10-I11).
        2. Sequence number allocation from current table head (P10-I4).
        3. Canonical hash-chain calculation (P10-I3).
        4. Model construction and validation (P10-I6).
        5. Row insertion.
        """
        # 1. Comprehensive Idempotency Check (§2.2 Step 2)
        cursor = conn.execute(
            "SELECT * FROM audit_events WHERE idempotency_key = ?;",
            (idempotency_key,),
        )
        existing_row = cursor.fetchone()
        if existing_row:
            existing = self._row_to_event(existing_row)

            # Metadata equality check across all 11 core fields
            metadata_matches = (
                existing.event_type == event_type
                and existing.investigation_id == investigation_id
                and existing.component == component
                and existing.actor == actor
                and existing.actor_type == actor_type
                and existing.outcome == outcome
                and existing.outcome_detail == outcome_detail
                and existing.plan_id == plan_id
                and existing.approval_id == approval_id
                and existing.authorization_id == authorization_id
                and existing.execution_id == execution_id
            )

            # Payload equality check via canonical hashing
            payload_matches = (
                canonical_hash(existing.payload.model_dump())
                == canonical_hash(payload.model_dump())
            )

            if metadata_matches and payload_matches:
                return existing
            else:
                raise AuditIdempotencyConflictError(
                    f"Idempotency conflict for key '{idempotency_key}': "
                    f"Existing event {existing.event_id} has differing metadata or payload from candidate."
                )

        # 2. Query Current Chain Head (§2.2 Step 3)
        cursor = conn.execute(
            "SELECT sequence_number, event_hash FROM audit_events ORDER BY sequence_number DESC LIMIT 1;"
        )
        head_row = cursor.fetchone()

        # 3. Determine Sequence Number and Previous Hash (§2.2 Step 4)
        if head_row is None:
            sequence_number = 0
            previous_event_hash = "sha256:genesis"
        else:
            sequence_number = head_row["sequence_number"] + 1
            previous_event_hash = head_row["event_hash"]

        actual_event_id = event_id or str(uuid.uuid4())

        # 4. Prepare Event Dict & Compute Event Hash (§2.2 Step 5)
        event_dict: dict[str, Any] = {
            "event_id": actual_event_id,
            "sequence_number": sequence_number,
            "idempotency_key": idempotency_key,
            "event_type": event_type.value if isinstance(event_type, AuditEventType) else event_type,
            "timestamp": timestamp,
            "investigation_id": investigation_id,
            "component": component,
            "plan_id": plan_id,
            "approval_id": approval_id,
            "authorization_id": authorization_id,
            "execution_id": execution_id,
            "actor": actor,
            "actor_type": actor_type,
            "outcome": outcome,
            "outcome_detail": outcome_detail,
            "payload": payload.model_dump(),
            "previous_event_hash": previous_event_hash,
            "schema_version": schema_version,
        }
        event_hash = self.compute_event_hash(event_dict)
        event_dict["event_hash"] = event_hash

        # 5. Construct & Validate Pydantic Model (§2.2 Step 6)
        event = AuditEvent.model_validate(event_dict)

        # 6. Insert Record (§2.2 Step 7)
        conn.execute(
            """\
            INSERT INTO audit_events (
                sequence_number, event_id, idempotency_key, event_type, timestamp,
                investigation_id, component, plan_id, approval_id, authorization_id,
                execution_id, actor, actor_type, outcome, outcome_detail,
                payload, event_hash, previous_event_hash, schema_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                event.sequence_number,
                event.event_id,
                event.idempotency_key,
                event.event_type.value,
                event.timestamp,
                event.investigation_id,
                event.component,
                event.plan_id,
                event.approval_id,
                event.authorization_id,
                event.execution_id,
                event.actor,
                event.actor_type,
                event.outcome,
                event.outcome_detail,
                json.dumps(event.payload.model_dump()),
                event.event_hash,
                event.previous_event_hash,
                event.schema_version,
            ),
        )

        return event

    def record_event(
        self,
        event_type: AuditEventType,
        timestamp: str,
        investigation_id: str,
        component: str,
        actor: str,
        actor_type: str,
        outcome: str,
        payload: AuditEventPayload,
        idempotency_key: str,
        outcome_detail: str = "",
        plan_id: str | None = None,
        approval_id: str | None = None,
        authorization_id: str | None = None,
        execution_id: str | None = None,
        event_id: str | None = None,
        schema_version: str = "10.0",
    ) -> AuditEvent:
        """Record an audit event within a new standalone atomic transaction."""
        conn = create_audit_connection(self.db_path)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            event = self.record_event_in_transaction(
                conn=conn,
                event_type=event_type,
                timestamp=timestamp,
                investigation_id=investigation_id,
                component=component,
                actor=actor,
                actor_type=actor_type,
                outcome=outcome,
                payload=payload,
                idempotency_key=idempotency_key,
                outcome_detail=outcome_detail,
                plan_id=plan_id,
                approval_id=approval_id,
                authorization_id=authorization_id,
                execution_id=execution_id,
                event_id=event_id,
                schema_version=schema_version,
            )
            conn.commit()
            return event
        except Exception as e:
            conn.rollback()
            if isinstance(e, sqlite3.OperationalError) and ("busy" in str(e).lower() or "locked" in str(e).lower()):
                try:
                    from backend.app.observability.metrics import SQLITE_BUSY_ERRORS_TOTAL
                    SQLITE_BUSY_ERRORS_TOTAL.inc(labels={"operation": "write"})
                except Exception:
                    pass
            raise
        finally:
            conn.close()

    def verify_global_chain(
        self,
        conn: sqlite3.Connection | None = None,
        expected_head_hash: str | None = None,
        expected_count: int | None = None,
    ) -> ChainVerificationResult:
        """Scan audit_events table and verify hash-chain integrity.

        Detects:
        - Localized payload / metadata tampering (P10-I3)
        - Internal sequence gaps / deletions (P10-I4)
        - Backdated row insertions (P10-I3)
        - Row reordering (P10-I4)
        - Tail truncation when expected_head_hash or expected_count is provided (§4.3)
        """
        close_on_exit = False
        if conn is None:
            conn = create_audit_connection(self.db_path)
            close_on_exit = True

        try:
            cursor = conn.execute("SELECT * FROM audit_events ORDER BY sequence_number ASC;")
            rows = cursor.fetchall()
            violations: list[str] = []

            if not rows:
                if expected_count is not None and expected_count > 0:
                    violations.append(f"Expected count {expected_count}, but audit log is empty")
                if expected_head_hash is not None and expected_head_hash != "sha256:genesis":
                    violations.append(f"Expected head hash {expected_head_hash}, but audit log is empty")
                return ChainVerificationResult(
                    verified=(len(violations) == 0),
                    total_events=0,
                    head_hash="sha256:genesis",
                    violations=violations,
                )

            prev_hash = "sha256:genesis"
            for i, row in enumerate(rows):
                seq = row["sequence_number"]

                # 1. Contiguous sequence check (P10-I4)
                if seq != i:
                    violations.append(f"Sequence gap at row index {i}: expected sequence_number {i}, found {seq}")

                # 2. Previous hash linkage check (P10-I3)
                if row["previous_event_hash"] != prev_hash:
                    violations.append(
                        f"Hash-chain link broken at sequence {seq}: "
                        f"expected previous_event_hash '{prev_hash}', found '{row['previous_event_hash']}'"
                    )

                # 3. Recompute event hash check (P10-I3)
                raw_dict = dict(row)
                if isinstance(raw_dict["payload"], str):
                    raw_dict["payload"] = json.loads(raw_dict["payload"])
                computed_hash = self.compute_event_hash(raw_dict)
                if computed_hash != row["event_hash"]:
                    violations.append(
                        f"Event hash mismatch at sequence {seq}: "
                        f"stored '{row['event_hash']}', computed '{computed_hash}'"
                    )

                prev_hash = row["event_hash"]

            head_hash = rows[-1]["event_hash"]
            total_events = len(rows)

            # 4. External Anchor Verification (§4.3)
            if expected_count is not None and total_events != expected_count:
                violations.append(
                    f"Tail truncation detected by count: expected {expected_count} events, found {total_events}"
                )
            if expected_head_hash is not None and head_hash != expected_head_hash:
                violations.append(
                    f"Tail truncation detected by head hash: expected '{expected_head_hash}', found '{head_hash}'"
                )

            if violations:
                try:
                    from backend.app.observability.metrics import AUDIT_CHAIN_VERIFICATION_FAILURES_TOTAL
                    AUDIT_CHAIN_VERIFICATION_FAILURES_TOTAL.inc(len(violations))
                except Exception:
                    pass

            return ChainVerificationResult(
                verified=(len(violations) == 0),
                total_events=total_events,
                head_hash=head_hash,
                violations=violations,
            )
        finally:
            if close_on_exit:
                conn.close()
