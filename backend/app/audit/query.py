"""
Phase 10 Structured Audit Query Interface with Consistent Read Snapshots.

Locked Contract v1.6 §7, §12.8:
- Consistent read transaction snapshots enclosing global chain verification and queries (P10-I5).
- verify_global_chain() detects tampering, gaps, insertions, and tail truncation.
- get_investigation_trail() retrieves chronological event sequence for an investigation.
- get_verification_mismatches() queries ACTION_VERIFICATION_MISMATCH events.
- get_event_by_id() retrieves single audit event by ID.
"""
from __future__ import annotations

import sqlite3
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from backend.app.audit.schemas import (
    AuditEvent,
    AuditEventType,
)
from backend.app.audit.store import (
    DEFAULT_AUDIT_DB_PATH,
    AuditIntegrityError,
    AuditStore,
    ChainVerificationResult,
    create_audit_connection,
)


class InvestigationAuditTrail(BaseModel):
    """Complete chronological audit trail for a single investigation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: str
    events: list[AuditEvent]
    verified_global_head: str
    event_count: int


class AuditQuery:
    """Read-only structured query client for audit log with consistent read snapshots."""

    def __init__(self, db_path: str = DEFAULT_AUDIT_DB_PATH):
        self.db_path = db_path
        self.store = AuditStore(db_path)

    def verify_global_chain(
        self,
        conn: sqlite3.Connection | None = None,
        expected_head_hash: str | None = None,
        expected_count: int | None = None,
    ) -> ChainVerificationResult:
        """Scan audit_events table and verify hash-chain integrity.

        If expected_head_hash or expected_count are provided, verifies that
        the table head matches these external anchors (detecting tail truncation).
        If conn is provided, uses the caller's existing read transaction.
        Otherwise opens a connection via create_audit_connection(), executes BEGIN,
        verifies, and closes.
        """
        return self.store.verify_global_chain(
            conn=conn,
            expected_head_hash=expected_head_hash,
            expected_count=expected_count,
        )

    def get_investigation_trail(self, investigation_id: str) -> InvestigationAuditTrail:
        """Retrieve complete chronologically ordered audit trail for an investigation.

        Executes verify_global_chain() and event filtering inside a single
        consistent read transaction snapshot. If chain is invalid, raises AuditIntegrityError.
        """
        conn = create_audit_connection(self.db_path)
        try:
            conn.execute("BEGIN;")
            verification = self.verify_global_chain(conn=conn)
            if not verification.verified:
                raise AuditIntegrityError(
                    f"Global hash chain verification failed: {'; '.join(verification.violations)}"
                )

            cursor = conn.execute(
                "SELECT * FROM audit_events WHERE investigation_id = ? ORDER BY sequence_number ASC;",
                (investigation_id,),
            )
            rows = cursor.fetchall()
            events = [self.store._row_to_event(r) for r in rows]
            conn.rollback()  # End read-only snapshot cleanly
            return InvestigationAuditTrail(
                investigation_id=investigation_id,
                events=events,
                verified_global_head=verification.head_hash,
                event_count=len(events),
            )
        finally:
            conn.close()

    def get_verification_mismatches(self) -> list[AuditEvent]:
        """Query all ACTION_VERIFICATION_MISMATCH events across all investigations.

        Executes verify_global_chain() and query inside a single consistent
        read transaction snapshot. If chain is invalid, raises AuditIntegrityError.
        """
        conn = create_audit_connection(self.db_path)
        try:
            conn.execute("BEGIN;")
            verification = self.verify_global_chain(conn=conn)
            if not verification.verified:
                raise AuditIntegrityError(
                    f"Global hash chain verification failed: {'; '.join(verification.violations)}"
                )

            cursor = conn.execute(
                "SELECT * FROM audit_events WHERE event_type = ? ORDER BY sequence_number ASC;",
                (AuditEventType.ACTION_VERIFICATION_MISMATCH.value,),
            )
            rows = cursor.fetchall()
            events = [self.store._row_to_event(r) for r in rows]
            conn.rollback()
            return events
        finally:
            conn.close()

    def get_event_by_id(self, event_id: str) -> AuditEvent | None:
        """Retrieve a single audit event by unique event_id.

        Executes verify_global_chain() and event lookup inside a single
        consistent read transaction snapshot. If chain is invalid, raises AuditIntegrityError.
        """
        conn = create_audit_connection(self.db_path)
        try:
            conn.execute("BEGIN;")
            verification = self.verify_global_chain(conn=conn)
            if not verification.verified:
                raise AuditIntegrityError(
                    f"Global hash chain verification failed: {'; '.join(verification.violations)}"
                )

            cursor = conn.execute(
                "SELECT * FROM audit_events WHERE event_id = ?;",
                (event_id,),
            )
            row = cursor.fetchone()
            event = self.store._row_to_event(row) if row else None
            conn.rollback()
            return event
        finally:
            conn.close()

    def get_recent_events(self, limit: int = 50) -> list[AuditEvent]:
        """Retrieve recent audit events across investigations under a consistent read snapshot."""
        conn = create_audit_connection(self.db_path)
        try:
            conn.execute("BEGIN;")
            verification = self.verify_global_chain(conn=conn)
            if not verification.verified:
                raise AuditIntegrityError(
                    f"Global hash chain verification failed: {'; '.join(verification.violations)}"
                )

            cursor = conn.execute(
                "SELECT * FROM audit_events ORDER BY sequence_number DESC LIMIT ?;",
                (limit,),
            )
            rows = cursor.fetchall()
            events = [self.store._row_to_event(r) for r in rows]
            conn.rollback()
            return events
        finally:
            conn.close()
