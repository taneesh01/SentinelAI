"""
Durable SQLite Ingestion Buffering for SentinelAI.

Phase 14.3.6:
- Additive table 'ingestion_buffer' in canonical database (get_settings().audit_db_path).
- PRAGMA journal_mode = WAL, PRAGMA synchronous = FULL for durability-critical writes.
- BEGIN IMMEDIATE transactions for atomic admission, idempotency, and worker claims.
- Bounded backlog: max 64 items, max 100 MB pending storage, max 64 KB payload, max 500 MB retained.
- Explicit Idempotency-Key header support with 60s derived key fallback.
- Worker leases: 60s initial lease, 20s heartbeat, bounded by 180s investigation deadline.
- Safe crash recovery & startup reconciliation without duplicate consequential execution.
- Quarantined file fsync and authoritative SHA-256 verification.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
import sqlite3
import time
from typing import Any, Callable
import uuid

from fastapi import HTTPException, status as http_status

from backend.app.core.config import get_settings
from backend.app.ingestion.storage import (
    analyze_file_bytes_statically,
    get_effective_quarantine_dir,
)

logger = logging.getLogger(__name__)

# Bounded Backlog Limits (Section 4)
MAX_BUFFERED_ITEMS: int = 64
MAX_BUFFERED_STORAGE_BYTES: int = 100 * 1024 * 1024       # 100 MB pending storage
MAX_PAYLOAD_SIZE_BYTES: int = 64 * 1024                   # 64 KB individual normalized payload
MAX_RETAINED_STORAGE_BYTES: int = 500 * 1024 * 1024       # 500 MB total retained storage cap

# Worker Lease & Deadline Configuration (Section 6)
INVESTIGATION_LEASE_SECONDS: float = 60.0
LEASE_HEARTBEAT_INTERVAL_SECONDS: float = 20.0
INVESTIGATION_DEADLINE_SECONDS: float = 180.0
MAX_INGESTION_ATTEMPTS: int = 3
RETRY_AFTER_SECONDS: int = 30
SYSTEM_SATURATED_DETAIL: str = (
    "SYSTEM_SATURATED: Durable ingestion buffer capacity reached. Please retry later."
)

_CREATE_INGESTION_BUFFER_TABLE_SQL = """\
CREATE TABLE IF NOT EXISTS ingestion_buffer (
    buffer_id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    investigation_id TEXT NOT NULL,
    submission_id TEXT NOT NULL,
    category TEXT NOT NULL CHECK(category IN ('phishing', 'ransomware', 'brute_force', 'port_scan')),
    evidence_source TEXT NOT NULL,
    raw_payload_json TEXT NOT NULL,
    evidence_hash TEXT NOT NULL,
    file_name TEXT,
    file_sha256 TEXT,
    quarantine_path TEXT,
    file_size_bytes INTEGER DEFAULT 0,
    payload_size_bytes INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('QUEUED', 'PROCESSING', 'COMPLETED', 'FAILED', 'CORRUPTED', 'INDETERMINATE')),
    priority INTEGER NOT NULL DEFAULT 100,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    worker_id TEXT,
    claimed_at TEXT,
    lease_expires_at TEXT,
    heartbeat_at TEXT,
    investigation_deadline_utc TEXT,
    next_attempt_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    last_error TEXT,
    FOREIGN KEY(submission_id) REFERENCES evidence_submissions(submission_id)
);
"""

_CREATE_INGESTION_BUFFER_INDEXES_SQL = """\
CREATE INDEX IF NOT EXISTS idx_buf_status_fifo ON ingestion_buffer(status, priority ASC, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_buf_lease ON ingestion_buffer(status, lease_expires_at);
CREATE INDEX IF NOT EXISTS idx_buf_inv_id ON ingestion_buffer(investigation_id);
CREATE INDEX IF NOT EXISTS idx_buf_idempotency ON ingestion_buffer(idempotency_key);
CREATE INDEX IF NOT EXISTS idx_buf_sub_id ON ingestion_buffer(submission_id);
CREATE INDEX IF NOT EXISTS idx_buf_next_attempt ON ingestion_buffer(status, next_attempt_at);
"""


class EvidenceCorruptionError(HTTPException):
    """Raised when evidence fails authoritative cryptographic integrity verification."""

    def __init__(self, detail: str) -> None:
        super().__init__(
            status_code=http_status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"EVIDENCE_CORRUPTED: {detail}",
        )


def configure_durability_pragmas(conn: sqlite3.Connection, require_full_sync: bool = True) -> None:
    """Configure WAL mode, foreign keys, busy timeout, and verify synchronous=FULL."""
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA journal_mode = WAL;")
    if require_full_sync:
        conn.execute("PRAGMA synchronous = FULL;")
        cur = conn.execute("PRAGMA synchronous;")
        val = cur.fetchone()[0]
        # SQLite returns 2 for FULL, 3 for EXTRA
        if val not in (2, 3):
            raise RuntimeError(f"Failed to set PRAGMA synchronous = FULL; current value: {val}")


def ensure_ingestion_buffer_table(conn: sqlite3.Connection) -> None:
    """Idempotently initialize ingestion_buffer table and indexes."""
    conn.execute(_CREATE_INGESTION_BUFFER_TABLE_SQL)
    conn.executescript(_CREATE_INGESTION_BUFFER_INDEXES_SQL)


def derive_fallback_idempotency_key(
    username: str,
    category: str,
    evidence_hash: str,
    time_window_seconds: float = 60.0,
    timestamp: float | None = None,
) -> str:
    """Generate deterministic 60-second debouncing key when client omits Idempotency-Key header.

    Limitations:
    - Boundary crossing at second 61 creates a new key.
    - Rapid distinct submissions on identical observables within 60s will collide.
    - Callers requiring robust deduplication across arbitrary retries must supply an explicit key.
    """
    ts = timestamp if timestamp is not None else time.time()
    bucket = int(ts // time_window_seconds)
    raw = f"{username.strip().lower()}:{category.strip().lower()}:{evidence_hash}:{bucket}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def durable_quarantine_file(
    file_bytes: bytes,
    original_filename: str,
    uploader: str,
    quarantine_dir: str | None = None,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Store submitted file in non-executable quarantined storage with directory fsync and SHA-256 verification.

    Steps:
    1. Write original bytes to temporary file.
    2. Flush and fsync file.
    3. Atomically rename into quarantine location.
    4. Fsync containing directory.
    5. Authoritative SHA-256 verification.
    """
    if not file_bytes:
        raise ValueError("Cannot quarantine an empty file (0 bytes).")
    if len(file_bytes) > 10 * 1024 * 1024:
        raise ValueError("File size exceeds 10 MB limit.")

    sha256 = hashlib.sha256(file_bytes).hexdigest()
    md5 = hashlib.md5(file_bytes).hexdigest()
    dest_dir = get_effective_quarantine_dir(quarantine_dir)
    os.makedirs(dest_dir, exist_ok=True)

    safe_filename = os.path.basename(original_filename).replace(" ", "_")
    safe_filename = "".join(c for c in safe_filename if c.isalnum() or c in (".", "_", "-"))[:100] or "unnamed_sample"

    quarantine_filename = f"{sha256}.quarantine"
    quarantine_path = os.path.join(dest_dir, quarantine_filename)
    tmp_path = os.path.join(dest_dir, f"{sha256}.{uuid.uuid4().hex}.tmp")

    # 1. Write original bytes to temporary file, flush and fsync
    with open(tmp_path, "wb") as f:
        f.write(file_bytes)
        f.flush()
        os.fsync(f.fileno())

    try:
        os.chmod(tmp_path, 0o600)
    except Exception:
        pass

    # 2. Atomically rename into quarantine location
    os.replace(tmp_path, quarantine_path)

    # 3. Fsync containing directory
    try:
        dir_fd = os.open(dest_dir, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass

    # 4. Authoritative verification of written file
    with open(quarantine_path, "rb") as f:
        read_bytes = f.read()
    written_sha256 = hashlib.sha256(read_bytes).hexdigest()
    if written_sha256 != sha256:
        raise EvidenceCorruptionError("Authoritative SHA-256 check failed after writing quarantine file.")

    if expected_sha256 and expected_sha256.lower() != written_sha256.lower():
        raise EvidenceCorruptionError(
            f"Evidence corruption detected: expected SHA-256 '{expected_sha256}', computed '{written_sha256}'. "
            f"File retained at '{quarantine_path}' for forensic analysis."
        )

    now_iso = datetime.now(timezone.utc).isoformat()
    static_summary = analyze_file_bytes_statically(file_bytes, safe_filename)

    meta_record = {
        "sha256": sha256,
        "md5": md5,
        "original_filename": safe_filename,
        "file_size_bytes": len(file_bytes),
        "quarantine_path": quarantine_path,
        "quarantined_by": uploader,
        "quarantined_at": now_iso,
        "static_analysis": static_summary.model_dump(),
    }
    return meta_record


def verify_quarantined_file(quarantine_path: str, expected_sha256: str) -> bool:
    """Verify that an existing quarantined file matches its authoritative SHA-256.

    Raises:
        EvidenceCorruptionError: If file is missing or SHA-256 does not match.
    """
    if not os.path.exists(quarantine_path):
        raise EvidenceCorruptionError(f"Quarantined evidence file not found: {quarantine_path}")
    with open(quarantine_path, "rb") as f:
        actual_sha256 = hashlib.sha256(f.read()).hexdigest()
    if actual_sha256.lower() != expected_sha256.lower():
        try:
            from backend.app.observability.metrics import (
                CORRUPTED_EVIDENCE_TOTAL,
                INGESTION_TOTAL,
            )
            CORRUPTED_EVIDENCE_TOTAL.inc()
            INGESTION_TOTAL.inc(labels={"outcome": "failure"})
        except Exception:
            pass
        raise EvidenceCorruptionError(
            f"Authoritative SHA-256 verification failed for '{quarantine_path}': "
            f"expected '{expected_sha256}', got '{actual_sha256}'."
        )
    return True


def check_backlog_capacity(
    conn: sqlite3.Connection,
    incoming_payload_bytes: int,
    incoming_file_bytes: int = 0,
) -> None:
    """Atomically verify that adding work does not violate bounded backlog limits.

    Raises:
        HTTPException(413): If individual payload exceeds 64 KB.
        HTTPException(429): If pending items >= 64, pending bytes >= 100 MB, or retained bytes >= 500 MB.
    """
    if incoming_payload_bytes > MAX_PAYLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=http_status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Payload size ({incoming_payload_bytes} bytes) exceeds maximum limit of {MAX_PAYLOAD_SIZE_BYTES} bytes (64 KB).",
        )

    cursor = conn.execute(
        """
        SELECT 
            COUNT(*),
            COALESCE(SUM(payload_size_bytes + file_size_bytes), 0)
        FROM ingestion_buffer
        WHERE status IN ('QUEUED', 'PROCESSING');
        """
    )
    row = cursor.fetchone()
    pending_count = row[0] if row else 0
    pending_bytes = row[1] if row else 0

    if pending_count >= MAX_BUFFERED_ITEMS:
        raise HTTPException(
            status_code=http_status.HTTP_429_TOO_MANY_REQUESTS,
            detail=SYSTEM_SATURATED_DETAIL,
            headers={"Retry-After": str(RETRY_AFTER_SECONDS)},
        )

    if (pending_bytes + incoming_payload_bytes + incoming_file_bytes) > MAX_BUFFERED_STORAGE_BYTES:
        raise HTTPException(
            status_code=http_status.HTTP_429_TOO_MANY_REQUESTS,
            detail=SYSTEM_SATURATED_DETAIL,
            headers={"Retry-After": str(RETRY_AFTER_SECONDS)},
        )

    # Check total retained storage (including completed evidence)
    r_cursor = conn.execute(
        "SELECT COALESCE(SUM(payload_size_bytes + file_size_bytes), 0) FROM ingestion_buffer;"
    )
    r_row = r_cursor.fetchone()
    total_retained_bytes = r_row[0] if r_row else 0
    if (total_retained_bytes + incoming_payload_bytes + incoming_file_bytes) > MAX_RETAINED_STORAGE_BYTES:
        raise HTTPException(
            status_code=http_status.HTTP_429_TOO_MANY_REQUESTS,
            detail="SYSTEM_SATURATED: Maximum retained storage capacity reached. Historical evidence preserved.",
            headers={"Retry-After": str(RETRY_AFTER_SECONDS)},
        )


def buffer_submission(
    conn: sqlite3.Connection,
    submission_id: str,
    investigation_id: str,
    idempotency_key: str,
    category: str,
    evidence_source: str,
    raw_payload_json: str,
    evidence_hash: str,
    file_name: str | None = None,
    file_sha256: str | None = None,
    quarantine_path: str | None = None,
    file_size_bytes: int = 0,
    priority: int = 100,
    status: str = "QUEUED",
) -> tuple[dict[str, Any], bool]:
    """Atomically buffer an evidence submission under BEGIN IMMEDIATE with synchronous=FULL.

    Returns:
        (record_dict, is_new: bool)
    """
    ensure_ingestion_buffer_table(conn)
    configure_durability_pragmas(conn, require_full_sync=True)

    payload_size = len(raw_payload_json.encode("utf-8"))

    conn.execute("BEGIN IMMEDIATE;")
    try:
        # Check idempotency first
        cur = conn.execute(
            "SELECT * FROM ingestion_buffer WHERE idempotency_key = ?;",
            (idempotency_key,),
        )
        existing = cur.fetchone()
        if existing:
            conn.commit()
            try:
                from backend.app.observability.metrics import IDEMPOTENT_DUPLICATE_SUBMISSIONS_TOTAL
                IDEMPOTENT_DUPLICATE_SUBMISSIONS_TOTAL.inc()
            except Exception:
                pass
            return dict(existing), False

        # Check backlog capacity
        check_backlog_capacity(conn, payload_size, file_size_bytes)

        now_iso = datetime.now(timezone.utc).isoformat()
        buffer_id = str(uuid.uuid4())

        conn.execute(
            """
            INSERT INTO ingestion_buffer (
                buffer_id, idempotency_key, investigation_id, submission_id, category,
                evidence_source, raw_payload_json, evidence_hash, file_name, file_sha256,
                quarantine_path, file_size_bytes, payload_size_bytes, status, priority,
                attempts, max_attempts, next_attempt_at, created_at, updated_at
            ) VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                0, ?, ?, ?, ?
            );
            """,
            (
                buffer_id, idempotency_key, investigation_id, submission_id, category,
                evidence_source, raw_payload_json, evidence_hash, file_name, file_sha256,
                quarantine_path, file_size_bytes, payload_size, status, priority,
                MAX_INGESTION_ATTEMPTS, now_iso, now_iso, now_iso,
            ),
        )
        conn.commit()

        try:
            from backend.app.observability.metrics import (
                BUFFER_ITEMS,
                BUFFER_STORAGE_BYTES,
                INGESTION_TOTAL,
            )
            INGESTION_TOTAL.inc(labels={"outcome": "success"})
            BUFFER_ITEMS.inc(labels={"status": status.lower()})
            if file_size_bytes > 0:
                BUFFER_STORAGE_BYTES.inc(file_size_bytes)
        except Exception:
            pass

        cur2 = conn.execute("SELECT * FROM ingestion_buffer WHERE buffer_id = ?;", (buffer_id,))
        try:
            from backend.app.observability.metrics import BUFFER_DISPATCH_ATTEMPTS_TOTAL
            BUFFER_DISPATCH_ATTEMPTS_TOTAL.inc()
        except Exception:
            pass
        return dict(cur2.fetchone()), True
    except Exception:
        conn.rollback()
        try:
            from backend.app.observability.metrics import INGESTION_TOTAL
            INGESTION_TOTAL.inc(labels={"outcome": "failure"})
        except Exception:
            pass
        raise


def claim_next_buffer_item(
    conn: sqlite3.Connection,
    worker_id: str,
    lease_seconds: float = INVESTIGATION_LEASE_SECONDS,
) -> dict[str, Any] | None:
    """Atomically claim the next eligible buffer item under BEGIN IMMEDIATE.

    Ensures:
    - FIFO ordering by priority ASC, created_at ASC.
    - next_attempt_at <= now for retry backoff.
    - Lease is bounded by investigation_deadline_utc <= now + 180s.
    """
    ensure_ingestion_buffer_table(conn)
    configure_durability_pragmas(conn, require_full_sync=True)

    now_ts = datetime.now(timezone.utc)
    now_str = now_ts.isoformat()

    conn.execute("BEGIN IMMEDIATE;")
    try:
        # Find next QUEUED item ready for attempt
        cursor = conn.execute(
            """
            SELECT * FROM ingestion_buffer
            WHERE status = 'QUEUED' AND (next_attempt_at IS NULL OR next_attempt_at <= ?)
            ORDER BY priority ASC, created_at ASC
            LIMIT 1;
            """,
            (now_str,),
        )
        row = cursor.fetchone()
        if not row:
            conn.commit()
            return None

        item = dict(row)
        buffer_id = item["buffer_id"]

        # Calculate deadline (180s from initial claim or preserve existing deadline)
        if item.get("investigation_deadline_utc"):
            deadline_dt = datetime.fromisoformat(item["investigation_deadline_utc"])
        else:
            deadline_dt = now_ts + timedelta(seconds=INVESTIGATION_DEADLINE_SECONDS)
        deadline_str = deadline_dt.isoformat()

        # Lease cannot exceed investigation deadline
        lease_end_dt = min(now_ts + timedelta(seconds=lease_seconds), deadline_dt)
        lease_end_str = lease_end_dt.isoformat()

        conn.execute(
            """
            UPDATE ingestion_buffer
            SET status = 'PROCESSING',
                worker_id = ?,
                claimed_at = ?,
                lease_expires_at = ?,
                heartbeat_at = ?,
                investigation_deadline_utc = ?,
                attempts = attempts + 1,
                updated_at = ?
            WHERE buffer_id = ?;
            """,
            (worker_id, now_str, lease_end_str, now_str, deadline_str, now_str, buffer_id),
        )
        conn.commit()

        cur2 = conn.execute("SELECT * FROM ingestion_buffer WHERE buffer_id = ?;", (buffer_id,))
        try:
            from backend.app.observability.metrics import BUFFER_DISPATCH_ATTEMPTS_TOTAL
            BUFFER_DISPATCH_ATTEMPTS_TOTAL.inc()
        except Exception:
            pass
        return dict(cur2.fetchone())
    except Exception:
        conn.rollback()
        raise


def heartbeat_buffer_lease(
    conn: sqlite3.Connection,
    buffer_id: str,
    worker_id: str,
    extension_seconds: float = INVESTIGATION_LEASE_SECONDS,
) -> bool:
    """Extend lease by extension_seconds, strictly capped by investigation_deadline_utc."""
    ensure_ingestion_buffer_table(conn)
    now_ts = datetime.now(timezone.utc)
    now_str = now_ts.isoformat()

    conn.execute("BEGIN IMMEDIATE;")
    try:
        cursor = conn.execute(
            """
            SELECT investigation_deadline_utc FROM ingestion_buffer
            WHERE buffer_id = ? AND worker_id = ? AND status = 'PROCESSING';
            """,
            (buffer_id, worker_id),
        )
        row = cursor.fetchone()
        if not row or not row[0]:
            conn.commit()
            return False

        deadline_dt = datetime.fromisoformat(row[0])
        if now_ts >= deadline_dt:
            # Deadline expired; cannot extend
            conn.commit()
            return False

        new_lease_dt = min(now_ts + timedelta(seconds=extension_seconds), deadline_dt)
        conn.execute(
            """
            UPDATE ingestion_buffer
            SET lease_expires_at = ?, heartbeat_at = ?, updated_at = ?
            WHERE buffer_id = ? AND worker_id = ?;
            """,
            (new_lease_dt.isoformat(), now_str, now_str, buffer_id, worker_id),
        )
        conn.commit()
        return True
    except Exception:
        conn.rollback()
        raise


def complete_buffer_item(
    conn: sqlite3.Connection,
    buffer_id: str,
    status: str = "COMPLETED",
    error: str | None = None,
) -> None:
    """Mark a buffer item as completed, failed, corrupted, or indeterminate."""
    ensure_ingestion_buffer_table(conn)
    now_str = datetime.now(timezone.utc).isoformat()
    conn.execute("BEGIN IMMEDIATE;")
    try:
        conn.execute(
            """
            UPDATE ingestion_buffer
            SET status = ?, completed_at = ?, last_error = ?, updated_at = ?
            WHERE buffer_id = ?;
            """,
            (status, now_str, error, now_str, buffer_id),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def reclaim_expired_buffer_leases(
    conn: sqlite3.Connection,
    is_worker_alive_fn: Callable[[str], bool] | None = None,
) -> int:
    """Reclaim expired worker leases where previous worker is confirmed dead."""
    ensure_ingestion_buffer_table(conn)
    now_ts = datetime.now(timezone.utc)
    now_str = now_ts.isoformat()

    if is_worker_alive_fn is None:
        try:
            from backend.app.execution.ownership import is_worker_active
            is_worker_alive_fn = is_worker_active
        except ImportError:
            is_worker_alive_fn = lambda _: False

    conn.execute("BEGIN IMMEDIATE;")
    try:
        cursor = conn.execute(
            """
            SELECT * FROM ingestion_buffer
            WHERE status = 'PROCESSING' AND lease_expires_at < ?;
            """,
            (now_str,),
        )
        expired_rows = cursor.fetchall()
        reclaimed_count = 0

        for r in expired_rows:
            inv_id = r["investigation_id"]
            buffer_id = r["buffer_id"]
            attempts = r["attempts"]
            max_attempts = r["max_attempts"]

            # Verify worker is actually dead
            if is_worker_alive_fn and is_worker_alive_fn(inv_id):
                # Worker is still active in memory! Do not reclaim!
                continue

            # Worker confirmed dead; reclaim
            if attempts >= max_attempts:
                # Retries exhausted
                conn.execute(
                    """
                    UPDATE ingestion_buffer
                    SET status = 'FAILED', last_error = 'EXHAUSTED_RETRIES_AFTER_CRASH',
                        completed_at = ?, updated_at = ?
                    WHERE buffer_id = ?;
                    """,
                    (now_str, now_str, buffer_id),
                )
            else:
                # Re-queue with exponential backoff scheduling (does NOT mutate created_at or priority)
                backoff_delay = 5.0 * attempts
                next_attempt = (now_ts + timedelta(seconds=backoff_delay)).isoformat()
                conn.execute(
                    """
                    UPDATE ingestion_buffer
                    SET status = 'QUEUED', worker_id = NULL, lease_expires_at = NULL,
                        next_attempt_at = ?, updated_at = ?
                    WHERE buffer_id = ?;
                    """,
                    (next_attempt, now_str, buffer_id),
                )
            reclaimed_count += 1

        conn.commit()
        if reclaimed_count > 0:
            try:
                from backend.app.observability.metrics import BUFFER_RECOVERY_EVENTS_TOTAL
                BUFFER_RECOVERY_EVENTS_TOTAL.inc(reclaimed_count, labels={"recovery_type": "lease_reclaim"})
            except Exception:
                pass
        return reclaimed_count
    except Exception:
        conn.rollback()
        raise


def reconcile_ingestion_buffer(
    conn: sqlite3.Connection,
    checkpointer: Any | None = None,
) -> dict[str, int]:
    """Reconcile all in-flight buffer records on startup before exposing API."""
    ensure_ingestion_buffer_table(conn)
    now_ts = datetime.now(timezone.utc)
    now_str = now_ts.isoformat()

    counts = {"completed": 0, "queued": 0, "failed": 0, "indeterminate": 0}

    conn.execute("BEGIN IMMEDIATE;")
    try:
        # Check existing auxiliary tables
        table_rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table';").fetchall()
        existing_tables = {row[0] for row in table_rows}
        has_registry = "investigation_registry" in existing_tables
        has_approvals = "investigation_approvals" in existing_tables
        has_audit = "audit_events" in existing_tables

        cursor = conn.execute(
            "SELECT * FROM ingestion_buffer WHERE status = 'PROCESSING';"
        )
        rows = cursor.fetchall()

        for r in rows:
            buffer_id = r["buffer_id"]
            inv_id = r["investigation_id"]

            # 1. Inspect investigation_registry
            reg_row = None
            if has_registry:
                reg_cur = conn.execute(
                    "SELECT status, outcome_summary FROM investigation_registry WHERE investigation_id = ?;",
                    (inv_id,),
                )
                reg_row = reg_cur.fetchone()

            if reg_row:
                reg_status = reg_row[0].lower() if reg_row[0] else ""
                if reg_status in ("completed", "inconclusive", "rejected"):
                    conn.execute(
                        """
                        UPDATE ingestion_buffer
                        SET status = 'COMPLETED', completed_at = ?, updated_at = ?
                        WHERE buffer_id = ?;
                        """,
                        (now_str, now_str, buffer_id),
                    )
                    counts["completed"] += 1
                    continue
                elif reg_status == "pending_approval":
                    conn.execute(
                        """
                        UPDATE ingestion_buffer
                        SET status = 'COMPLETED', completed_at = ?, updated_at = ?
                        WHERE buffer_id = ?;
                        """,
                        (now_str, now_str, buffer_id),
                    )
                    counts["completed"] += 1
                    continue
                elif reg_status == "indeterminate":
                    conn.execute(
                        """
                        UPDATE ingestion_buffer
                        SET status = 'INDETERMINATE', completed_at = ?, updated_at = ?,
                            last_error = 'AMBIGUOUS_EXECUTION_OUTCOME'
                        WHERE buffer_id = ?;
                        """,
                        (now_str, now_str, buffer_id),
                    )
                    counts["indeterminate"] += 1
                    continue

            # 2. Inspect investigation_approvals
            appr_row = None
            if has_approvals:
                appr_cur = conn.execute(
                    "SELECT status FROM investigation_approvals WHERE investigation_id = ?;",
                    (inv_id,),
                )
                appr_row = appr_cur.fetchone()

            if appr_row and appr_row[0] in ("CLAIMED", "RESUMED"):
                has_exec_completed = False
                if has_audit:
                    aud_cur = conn.execute(
                        "SELECT 1 FROM audit_events WHERE investigation_id = ? AND event_type = 'EXECUTION_COMPLETED';",
                        (inv_id,),
                    )
                    has_exec_completed = bool(aud_cur.fetchone())

                if not has_exec_completed:
                    conn.execute(
                        """
                        UPDATE ingestion_buffer
                        SET status = 'INDETERMINATE', completed_at = ?, updated_at = ?,
                            last_error = 'AMBIGUOUS_CONSEQUENTIAL_EXECUTION'
                        WHERE buffer_id = ?;
                        """,
                        (now_str, now_str, buffer_id),
                    )
                    counts["indeterminate"] += 1
                    continue

            # 3. Check LangGraph checkpointer
            has_checkpoint = False
            if checkpointer:
                try:
                    cfg = {"configurable": {"thread_id": inv_id}}
                    state = checkpointer.get_tuple(cfg) if hasattr(checkpointer, "get_tuple") else checkpointer.get(cfg)
                    if state and (getattr(state, "values", None) or getattr(state, "checkpoint", None)):
                        has_checkpoint = True
                except Exception:
                    pass

            if has_checkpoint and r["attempts"] < r["max_attempts"]:
                conn.execute(
                    """
                    UPDATE ingestion_buffer
                    SET status = 'QUEUED', worker_id = NULL, lease_expires_at = NULL,
                        next_attempt_at = ?, updated_at = ?
                    WHERE buffer_id = ?;
                    """,
                    (now_str, now_str, buffer_id),
                )
                counts["queued"] += 1
            elif r["attempts"] >= r["max_attempts"]:
                conn.execute(
                    """
                    UPDATE ingestion_buffer
                    SET status = 'FAILED', completed_at = ?, updated_at = ?,
                        last_error = 'EXHAUSTED_RETRIES_AFTER_CRASH'
                    WHERE buffer_id = ?;
                    """,
                    (now_str, now_str, buffer_id),
                )
                counts["failed"] += 1
            else:
                conn.execute(
                    """
                    UPDATE ingestion_buffer
                    SET status = 'QUEUED', worker_id = NULL, lease_expires_at = NULL,
                        next_attempt_at = ?, updated_at = ?
                    WHERE buffer_id = ?;
                    """,
                    (now_str, now_str, buffer_id),
                )
                counts["queued"] += 1

        conn.commit()
        total_rec = sum(counts.values())
        if total_rec > 0:
            try:
                from backend.app.observability.metrics import BUFFER_RECOVERY_EVENTS_TOTAL
                BUFFER_RECOVERY_EVENTS_TOTAL.inc(total_rec, labels={"recovery_type": "startup_reconcile"})
            except Exception:
                pass
        return counts
    except Exception:
        conn.rollback()
        raise
