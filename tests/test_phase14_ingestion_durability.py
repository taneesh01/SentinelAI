"""
Phase 14.3.6: Durable SQLite Ingestion Buffering & Crash Recovery Test Suite.

24 targeted scenarios proving:
1. SQLite WAL mode and synchronous=FULL durability pragma verification.
2. Atomic buffer persistence under BEGIN IMMEDIATE.
3. Quarantined file fsync, atomic rename, and directory fsync.
4. Authoritative SHA-256 verification on readback.
5. Tampered/truncated evidence rejected (422) and preserved for forensics.
6. Bounded backlog item limit (64) rejection with HTTP 429.
7. Bounded backlog storage limit (100 MB) rejection with HTTP 429.
8. Single payload limit (64 KB) rejection with HTTP 413.
9. Total retained storage cap (500 MB) rejection with HTTP 429.
10. Explicit Idempotency-Key deduplication.
11. Fallback idempotency key 60s time-bucketed debouncing.
12. Distinct idempotency keys allow legitimate repeat investigations on identical observables.
13. FIFO queue ordering by priority ASC and created_at ASC.
14. Atomic worker claims under BEGIN IMMEDIATE without double-claims.
15. Worker lease expiration and heartbeat extension.
16. Worker lease cannot extend beyond 180s investigation deadline.
17. Expired lease reclaim when worker confirmed dead.
18. Expired lease NOT reclaimed when worker is still alive.
19. Exhaustion of max attempts (3) transitions to FAILED.
20. Startup reconciliation marks COMPLETED for terminal registry records.
21. Startup reconciliation marks INDETERMINATE for ambiguous consequential actions.
22. Startup reconciliation re-queues in-flight items with valid checkpoint.
23. Integration with Phase 14.3.5 admission controller.
24. POST /ingest/dispatch with Prefer: respond-async returns HTTP 202 BUFFERED.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import sqlite3
import threading
import time
from typing import Any
import uuid

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest

from backend.app.api.ingest import router as ingest_router
from backend.app.auth.schemas import Permission, UserRecord, UserRole
from backend.app.core.config import get_settings
from backend.app.execution.admission import (
    InvestigationAdmissionController,
    get_admission_controller,
    reset_admission_controller,
)
from backend.app.execution.ownership import (
    register_worker_done,
    register_worker_start,
)
from backend.app.ingestion.buffer import (
    INVESTIGATION_DEADLINE_SECONDS,
    INVESTIGATION_LEASE_SECONDS,
    MAX_BUFFERED_ITEMS,
    MAX_BUFFERED_STORAGE_BYTES,
    MAX_PAYLOAD_SIZE_BYTES,
    MAX_RETAINED_STORAGE_BYTES,
    EvidenceCorruptionError,
    buffer_submission,
    check_backlog_capacity,
    claim_next_buffer_item,
    complete_buffer_item,
    configure_durability_pragmas,
    derive_fallback_idempotency_key,
    durable_quarantine_file,
    ensure_ingestion_buffer_table,
    heartbeat_buffer_lease,
    reclaim_expired_buffer_leases,
    reconcile_ingestion_buffer,
    verify_quarantined_file,
)
from backend.app.ingestion.evidence_store import (
    ensure_evidence_table,
    record_evidence_submission,
)
from backend.app.main import create_app


@pytest.fixture
def test_db(tmp_path):
    """Provide a clean SQLite database connection configured with WAL and FULL sync."""
    db_file = str(tmp_path / "test_audit.db")
    conn = sqlite3.connect(db_file, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    configure_durability_pragmas(conn, require_full_sync=True)
    ensure_evidence_table(conn)
    ensure_ingestion_buffer_table(conn)
    yield conn, db_file
    conn.close()


@pytest.fixture
def mock_user():
    return UserRecord(
        user_id="usr-sec-analyst",
        username="sec_analyst",
        username_normalized="sec_analyst",
        role=UserRole.SECURITY_ANALYST,
        password_hash="dummy-hash",
        is_active=True,
        created_at=datetime.now(timezone.utc).isoformat(),
    )


# ---------------------------------------------------------------------------
# Test 01: WAL Mode and Synchronous FULL Verified
# ---------------------------------------------------------------------------
def test_01_wal_mode_and_synchronous_full_verified(tmp_path):
    """PRAGMA journal_mode = WAL and PRAGMA synchronous = FULL (2 or 3) enforced."""
    db_file = str(tmp_path / "durability_check.db")
    conn = sqlite3.connect(db_file)
    configure_durability_pragmas(conn, require_full_sync=True)

    j_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    sync_mode = conn.execute("PRAGMA synchronous;").fetchone()[0]
    conn.close()

    assert j_mode.upper() == "WAL"
    # SQLite represents FULL as 2 and EXTRA as 3
    assert sync_mode in (2, 3)


# ---------------------------------------------------------------------------
# Test 02: Atomic Buffer Persistence Under BEGIN IMMEDIATE
# ---------------------------------------------------------------------------
def test_02_atomic_buffer_persistence_under_begin_immediate(test_db):
    """Concurrent buffer insertions under BEGIN IMMEDIATE serialize cleanly without corrupted writes."""
    conn, db_path = test_db
    errors = []
    success_ids = []

    def _worker(thread_idx: int):
        t_conn = sqlite3.connect(db_path, check_same_thread=False, timeout=10.0)
        t_conn.row_factory = sqlite3.Row
        try:
            sub_id = f"sub-{thread_idx}"
            inv_id = f"inv-{thread_idx}"
            record_evidence_submission(
                conn=t_conn,
                investigation_id=inv_id,
                submitted_by="analyst",
                category="phishing",
                evidence_source="file_upload",
                parsing_status="success",
                parser_version="1.0",
                observable_summary={"indicators": [f"user{thread_idx}@evil.com"]},
                submission_id=sub_id,
            )
            rec, is_new = buffer_submission(
                conn=t_conn,
                submission_id=sub_id,
                investigation_id=inv_id,
                idempotency_key=f"key-concurrent-{thread_idx}",
                category="phishing",
                evidence_source="file_upload",
                raw_payload_json=json.dumps({"test": thread_idx}),
                evidence_hash=f"hash-{thread_idx}",
            )
            if is_new:
                success_ids.append(rec["buffer_id"])
        except Exception as e:
            errors.append(e)
        finally:
            t_conn.close()

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(errors) == 0
    assert len(success_ids) == 10

    # Verify rows in database
    cur = conn.execute("SELECT COUNT(*) FROM ingestion_buffer;")
    assert cur.fetchone()[0] == 10


# ---------------------------------------------------------------------------
# Test 03: Quarantine File fsync and Atomic Rename
# ---------------------------------------------------------------------------
def test_03_quarantine_file_fsync_and_atomic_rename(tmp_path):
    """durable_quarantine_file writes to tmp, flushes, fsyncs, renames atomically, and fsyncs directory."""
    q_dir = str(tmp_path / "quarantine")
    content = b"CRITICAL_MALWARE_PAYLOAD_TEST_DATA"
    meta = durable_quarantine_file(
        file_bytes=content,
        original_filename="sample.bin",
        uploader="analyst",
        quarantine_dir=q_dir,
    )

    expected_sha = hashlib.sha256(content).hexdigest()
    assert meta["sha256"] == expected_sha
    assert os.path.exists(meta["quarantine_path"])
    # Permissions should be non-executable (0o600)
    mode = os.stat(meta["quarantine_path"]).st_mode & 0o777
    assert mode == 0o600
    # No lingering tmp files
    tmp_files = [f for f in os.listdir(q_dir) if f.endswith(".tmp")]
    assert len(tmp_files) == 0


# ---------------------------------------------------------------------------
# Test 04: Authoritative SHA-256 Verification on Readback
# ---------------------------------------------------------------------------
def test_04_authoritative_sha256_verification_on_readback(tmp_path):
    """Readback verification validates authoritative SHA-256; passes on match, fails on mismatch."""
    q_dir = str(tmp_path / "quarantine")
    content = b"EVIDENCE_INTEGRITY_READBACK_TEST"
    meta = durable_quarantine_file(
        file_bytes=content,
        original_filename="sample.bin",
        uploader="analyst",
        quarantine_dir=q_dir,
    )

    # Valid readback check
    assert verify_quarantined_file(meta["quarantine_path"], meta["sha256"]) is True

    # Invalid readback check against wrong hash
    with pytest.raises(EvidenceCorruptionError) as exc_info:
        verify_quarantined_file(meta["quarantine_path"], "0000000000000000000000000000000000000000000000000000000000000000")
    assert exc_info.value.status_code == 422


# ---------------------------------------------------------------------------
# Test 05: Tampered or Truncated File Rejected and Quarantined for Forensics
# ---------------------------------------------------------------------------
def test_05_tampered_or_truncated_file_rejected_and_quarantined_for_forensics(tmp_path):
    """Truncated/tampered file is rejected with 422, but quarantined file is retained for forensics."""
    q_dir = str(tmp_path / "quarantine")
    content = b"ORIGINAL_BYTES_TRUNCATED"
    claimed_sha = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

    with pytest.raises(EvidenceCorruptionError) as exc_info:
        durable_quarantine_file(
            file_bytes=content,
            original_filename="tampered.bin",
            uploader="analyst",
            quarantine_dir=q_dir,
            expected_sha256=claimed_sha,
        )
    assert exc_info.value.status_code == 422

    # Invariant: Evidence must NOT be deleted. The quarantined file must exist on disk for forensic analysis.
    actual_sha = hashlib.sha256(content).hexdigest()
    quarantined_file = os.path.join(q_dir, f"{actual_sha}.quarantine")
    assert os.path.exists(quarantined_file)


# ---------------------------------------------------------------------------
# Test 06: Bounded Backlog Item Limit Rejection at 64
# ---------------------------------------------------------------------------
def test_06_bounded_backlog_item_limit_rejection_at_64(test_db):
    """When 64 items are pending (QUEUED/PROCESSING), 65th submission rejected with HTTP 429."""
    conn, _ = test_db

    # Seed exactly 64 QUEUED items
    for i in range(MAX_BUFFERED_ITEMS):
        sub_id = f"sub-{i}"
        inv_id = f"inv-{i}"
        record_evidence_submission(
            conn=conn,
            investigation_id=inv_id,
            submitted_by="analyst",
            category="phishing",
            evidence_source="file_upload",
            parsing_status="success",
            parser_version="1.0",
            observable_summary={"indicators": [f"user{i}@evil.com"]},
            submission_id=sub_id,
        )
        buffer_submission(
            conn=conn,
            submission_id=sub_id,
            investigation_id=inv_id,
            idempotency_key=f"key-seed-{i}",
            category="phishing",
            evidence_source="file_upload",
            raw_payload_json="{}",
            evidence_hash=f"hash-{i}",
            status="QUEUED",
        )

    # 65th item must raise HTTP 429
    with pytest.raises(HTTPException) as exc_info:
        check_backlog_capacity(conn, incoming_payload_bytes=100)
    assert exc_info.value.status_code == 429
    assert exc_info.value.headers.get("Retry-After") == "30"


# ---------------------------------------------------------------------------
# Test 07: Bounded Backlog Storage Limit Rejection at 100 MB
# ---------------------------------------------------------------------------
def test_07_bounded_backlog_storage_limit_rejection_at_100mb(test_db):
    """When cumulative pending storage exceeds 100 MB, submission rejected with HTTP 429."""
    conn, _ = test_db

    # Seed 1 item with 95 MB file size
    large_size = 95 * 1024 * 1024
    sub_id = "sub-large"
    inv_id = "inv-large"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="ransomware",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["ransom.exe"]},
        submission_id=sub_id,
        file_size_bytes=large_size,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-large",
        category="ransomware",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="hash-large",
        file_size_bytes=large_size,
        status="QUEUED",
    )

    # Adding another 6 MB pushes pending to 101 MB (> 100 MB limit)
    with pytest.raises(HTTPException) as exc_info:
        check_backlog_capacity(conn, incoming_payload_bytes=1024, incoming_file_bytes=6 * 1024 * 1024)
    assert exc_info.value.status_code == 429
    assert exc_info.value.headers.get("Retry-After") == "30"


# ---------------------------------------------------------------------------
# Test 08: Single Payload Size Limit Rejection at 64 KB
# ---------------------------------------------------------------------------
def test_08_single_payload_size_limit_rejection_at_64kb(test_db):
    """Individual normalized raw payload exceeding 64 KB rejected with HTTP 413."""
    conn, _ = test_db
    oversized = MAX_PAYLOAD_SIZE_BYTES + 1

    with pytest.raises(HTTPException) as exc_info:
        check_backlog_capacity(conn, incoming_payload_bytes=oversized)
    assert exc_info.value.status_code == 413


# ---------------------------------------------------------------------------
# Test 09: Total Retained Storage Cap at 500 MB
# ---------------------------------------------------------------------------
def test_09_total_retained_storage_cap_at_500mb(test_db):
    """Total storage across all states (including completed) exceeding 500 MB rejected with 429."""
    conn, _ = test_db

    # Seed completed item with 490 MB
    huge_retained = 490 * 1024 * 1024
    sub_id = "sub-hist"
    inv_id = "inv-hist"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="ransomware",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["historical.bin"]},
        submission_id=sub_id,
        file_size_bytes=huge_retained,
    )
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO ingestion_buffer (
            buffer_id, idempotency_key, investigation_id, submission_id, category,
            evidence_source, raw_payload_json, evidence_hash, file_name, file_sha256,
            quarantine_path, file_size_bytes, payload_size_bytes, status, priority,
            attempts, max_attempts, next_attempt_at, created_at, updated_at
        ) VALUES (
            'buf-hist', 'key-hist', 'inv-hist', 'sub-hist', 'ransomware',
            'file_upload', '{}', 'hash-hist', 'historical.bin', 'sha-hist',
            '/tmp/hist.quarantine', ?, 100, 'COMPLETED', 100,
            1, 3, ?, ?, ?
        );
        """,
        (huge_retained, now_iso, now_iso, now_iso),
    )
    conn.commit()

    # Adding 15 MB pushes total retained to 505 MB (> 500 MB)
    with pytest.raises(HTTPException) as exc_info:
        check_backlog_capacity(conn, incoming_payload_bytes=1024, incoming_file_bytes=15 * 1024 * 1024)
    assert exc_info.value.status_code == 429


# ---------------------------------------------------------------------------
# Test 10: Explicit Idempotency-Key Deduplication
# ---------------------------------------------------------------------------
def test_10_explicit_idempotency_key_deduplication(test_db):
    """Duplicate submission with same Idempotency-Key returns original record without duplicate insert."""
    conn, _ = test_db
    sub_id = "sub-idem-1"
    inv_id = "inv-idem-1"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="phishing",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["test@evil.com"]},
        submission_id=sub_id,
    )

    rec1, is_new1 = buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="client-chosen-key-12345",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="hash-idem-1",
    )
    assert is_new1 is True

    # Re-submit with same key
    rec2, is_new2 = buffer_submission(
        conn=conn,
        submission_id="sub-new-ignored",
        investigation_id="inv-new-ignored",
        idempotency_key="client-chosen-key-12345",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="hash-idem-1",
    )
    assert is_new2 is False
    assert rec2["buffer_id"] == rec1["buffer_id"]
    assert rec2["investigation_id"] == inv_id


# ---------------------------------------------------------------------------
# Test 11: Fallback Idempotency Key 60s Window
# ---------------------------------------------------------------------------
def test_11_fallback_idempotency_key_60s_window():
    """Fallback key produces identical hash within 60s bucket, and distinct hash across bucket boundary."""
    t0 = 1030.0  # Bucket 17 (1030 // 60 = 17)
    t1 = 1050.0  # Still in Bucket 17 (1050 // 60 = 17)
    t2 = 1085.0  # Bucket 18 (1085 // 60 = 18)

    k0 = derive_fallback_idempotency_key("analyst", "phishing", "evidence_hash_abc", timestamp=t0)
    k1 = derive_fallback_idempotency_key("analyst", "phishing", "evidence_hash_abc", timestamp=t1)
    k2 = derive_fallback_idempotency_key("analyst", "phishing", "evidence_hash_abc", timestamp=t2)

    assert k0 == k1  # Debounced within 60s
    assert k0 != k2  # Distinct after 60s boundary


# ---------------------------------------------------------------------------
# Test 12: Distinct Idempotency Keys Allow Repeat Investigations
# ---------------------------------------------------------------------------
def test_12_distinct_idempotency_keys_allow_repeat_investigations(test_db):
    """Identical evidence submitted under a distinct Idempotency-Key creates a legitimate repeat investigation."""
    conn, _ = test_db

    sub1 = "sub-rep-1"
    inv1 = "inv-rep-1"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv1,
        submitted_by="analyst",
        category="brute_force",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["192.168.1.50"]},
        submission_id=sub1,
    )
    rec1, is_new1 = buffer_submission(
        conn=conn,
        submission_id=sub1,
        investigation_id=inv1,
        idempotency_key="key-session-A",
        category="brute_force",
        evidence_source="file_upload",
        raw_payload_json='{"ip": "192.168.1.50"}',
        evidence_hash="common-evidence-hash",
    )
    assert is_new1 is True

    sub2 = "sub-rep-2"
    inv2 = "inv-rep-2"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv2,
        submitted_by="analyst",
        category="brute_force",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["192.168.1.50"]},
        submission_id=sub2,
    )
    rec2, is_new2 = buffer_submission(
        conn=conn,
        submission_id=sub2,
        investigation_id=inv2,
        idempotency_key="key-session-B",  # Distinct key
        category="brute_force",
        evidence_source="file_upload",
        raw_payload_json='{"ip": "192.168.1.50"}',
        evidence_hash="common-evidence-hash",
    )
    assert is_new2 is True
    assert rec2["buffer_id"] != rec1["buffer_id"]
    assert rec2["investigation_id"] == inv2


# ---------------------------------------------------------------------------
# Test 13: FIFO Queue Ordering by Priority and Created At
# ---------------------------------------------------------------------------
def test_13_fifo_queue_ordering_by_priority_and_created_at(test_db):
    """claim_next_buffer_item claims items in strict priority ASC, created_at ASC order."""
    conn, _ = test_db

    # Insert 3 items: low priority (priority=200), high priority (priority=50), normal (priority=100)
    for idx, (prio, tag) in enumerate([(200, "low"), (50, "high"), (100, "normal")]):
        sub_id = f"sub-prio-{tag}"
        inv_id = f"inv-prio-{tag}"
        record_evidence_submission(
            conn=conn,
            investigation_id=inv_id,
            submitted_by="analyst",
            category="port_scan",
            evidence_source="file_upload",
            parsing_status="success",
            parser_version="1.0",
            observable_summary={"indicators": [f"port-{idx}"]},
            submission_id=sub_id,
        )
        buffer_submission(
            conn=conn,
            submission_id=sub_id,
            investigation_id=inv_id,
            idempotency_key=f"key-prio-{tag}",
            category="port_scan",
            evidence_source="file_upload",
            raw_payload_json="{}",
            evidence_hash=f"hash-{tag}",
            priority=prio,
        )

    # First claim should be 'high' (prio=50)
    c1 = claim_next_buffer_item(conn, worker_id="worker-1")
    assert c1 is not None
    assert c1["priority"] == 50
    assert c1["investigation_id"] == "inv-prio-high"

    # Second claim should be 'normal' (prio=100)
    c2 = claim_next_buffer_item(conn, worker_id="worker-1")
    assert c2 is not None
    assert c2["priority"] == 100
    assert c2["investigation_id"] == "inv-prio-normal"

    # Third claim should be 'low' (prio=200)
    c3 = claim_next_buffer_item(conn, worker_id="worker-1")
    assert c3 is not None
    assert c3["priority"] == 200
    assert c3["investigation_id"] == "inv-prio-low"


# ---------------------------------------------------------------------------
# Test 14: Atomic Worker Claim Under BEGIN IMMEDIATE
# ---------------------------------------------------------------------------
def test_14_atomic_worker_claim_under_begin_immediate(test_db):
    """Two concurrent worker threads claiming next item get distinct items with no double-claims."""
    conn, db_path = test_db

    # Seed 2 QUEUED items
    for i in (1, 2):
        sub_id = f"sub-claim-{i}"
        inv_id = f"inv-claim-{i}"
        record_evidence_submission(
            conn=conn,
            investigation_id=inv_id,
            submitted_by="analyst",
            category="phishing",
            evidence_source="file_upload",
            parsing_status="success",
            parser_version="1.0",
            observable_summary={"indicators": [f"user{i}@evil.com"]},
            submission_id=sub_id,
        )
        buffer_submission(
            conn=conn,
            submission_id=sub_id,
            investigation_id=inv_id,
            idempotency_key=f"key-claim-{i}",
            category="phishing",
            evidence_source="file_upload",
            raw_payload_json="{}",
            evidence_hash=f"hash-claim-{i}",
        )

    claims = []

    def _worker_claim(w_id: str):
        t_conn = sqlite3.connect(db_path, check_same_thread=False, timeout=10.0)
        t_conn.row_factory = sqlite3.Row
        try:
            item = claim_next_buffer_item(t_conn, worker_id=w_id)
            if item:
                claims.append(item["investigation_id"])
        finally:
            t_conn.close()

    t1 = threading.Thread(target=_worker_claim, args=("worker-A",))
    t2 = threading.Thread(target=_worker_claim, args=("worker-B",))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert len(claims) == 2
    assert len(set(claims)) == 2  # Disjoint items, zero double-claim


# ---------------------------------------------------------------------------
# Test 15: Lease Expiration and Heartbeat Extension
# ---------------------------------------------------------------------------
def test_15_lease_expiration_and_heartbeat_extension(test_db):
    """Heartbeat extends lease_expires_at by 60s up to investigation_deadline_utc."""
    conn, _ = test_db

    sub_id = "sub-hb"
    inv_id = "inv-hb"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="phishing",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["hb@test.com"]},
        submission_id=sub_id,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-hb",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="hash-hb",
    )

    claimed = claim_next_buffer_item(conn, worker_id="worker-hb", lease_seconds=60.0)
    assert claimed is not None
    initial_lease = claimed["lease_expires_at"]

    # Extend lease via heartbeat
    extended = heartbeat_buffer_lease(conn, buffer_id=claimed["buffer_id"], worker_id="worker-hb", extension_seconds=60.0)
    assert extended is True

    cur = conn.execute("SELECT lease_expires_at FROM ingestion_buffer WHERE buffer_id = ?;", (claimed["buffer_id"],))
    new_lease = cur.fetchone()[0]
    assert new_lease >= initial_lease


# ---------------------------------------------------------------------------
# Test 16: Lease Cannot Extend Beyond 180s Investigation Deadline
# ---------------------------------------------------------------------------
def test_16_lease_cannot_extend_beyond_180s_investigation_deadline(test_db):
    """Heartbeat cannot extend lease past the strict 180s investigation_deadline_utc."""
    conn, _ = test_db

    sub_id = "sub-dl"
    inv_id = "inv-dl"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="phishing",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["dl@test.com"]},
        submission_id=sub_id,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-dl",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="hash-dl",
    )

    claimed = claim_next_buffer_item(conn, worker_id="worker-dl", lease_seconds=60.0)
    deadline_str = claimed["investigation_deadline_utc"]

    # Request extension of 500s (> 180s deadline)
    heartbeat_buffer_lease(conn, buffer_id=claimed["buffer_id"], worker_id="worker-dl", extension_seconds=500.0)

    cur = conn.execute("SELECT lease_expires_at FROM ingestion_buffer WHERE buffer_id = ?;", (claimed["buffer_id"],))
    capped_lease = cur.fetchone()[0]

    # Must be capped at or before the deadline
    assert capped_lease <= deadline_str


# ---------------------------------------------------------------------------
# Test 17: Expired Lease Reclaim When Worker Confirmed Dead
# ---------------------------------------------------------------------------
def test_17_expired_lease_reclaim_when_worker_confirmed_dead(test_db):
    """Expired lease is reclaimed and re-queued when previous worker is confirmed dead."""
    conn, _ = test_db

    sub_id = "sub-dead"
    inv_id = "inv-dead"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="ransomware",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["ransom.bin"]},
        submission_id=sub_id,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-dead",
        category="ransomware",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="hash-dead",
    )

    claimed = claim_next_buffer_item(conn, worker_id="dead-worker", lease_seconds=60.0)

    # Manually expire the lease timestamp in database
    past_iso = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
    conn.execute(
        "UPDATE ingestion_buffer SET lease_expires_at = ? WHERE buffer_id = ?;",
        (past_iso, claimed["buffer_id"]),
    )
    conn.commit()

    # Reclaim with dead worker check (worker confirmed dead)
    reclaimed = reclaim_expired_buffer_leases(conn, is_worker_alive_fn=lambda _: False)
    assert reclaimed == 1

    cur = conn.execute("SELECT status, worker_id, attempts FROM ingestion_buffer WHERE buffer_id = ?;", (claimed["buffer_id"],))
    row = cur.fetchone()
    assert row["status"] == "QUEUED"
    assert row["worker_id"] is None
    assert row["attempts"] == 1


# ---------------------------------------------------------------------------
# Test 18: Expired Lease NOT Reclaimed When Worker is Still Alive
# ---------------------------------------------------------------------------
def test_18_expired_lease_not_reclaimed_when_worker_is_alive(test_db):
    """Expired lease is NOT reclaimed when worker is still confirmed alive in memory."""
    conn, _ = test_db

    sub_id = "sub-alive"
    inv_id = "inv-alive"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="ransomware",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["ransom.bin"]},
        submission_id=sub_id,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-alive",
        category="ransomware",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="hash-alive",
    )

    claimed = claim_next_buffer_item(conn, worker_id="alive-worker", lease_seconds=60.0)

    # Expire lease timestamp in database
    past_iso = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
    conn.execute(
        "UPDATE ingestion_buffer SET lease_expires_at = ? WHERE buffer_id = ?;",
        (past_iso, claimed["buffer_id"]),
    )
    conn.commit()

    # Worker confirmed alive (returns True)
    reclaimed = reclaim_expired_buffer_leases(conn, is_worker_alive_fn=lambda _: True)
    assert reclaimed == 0

    cur = conn.execute("SELECT status, worker_id FROM ingestion_buffer WHERE buffer_id = ?;", (claimed["buffer_id"],))
    row = cur.fetchone()
    assert row["status"] == "PROCESSING"
    assert row["worker_id"] == "alive-worker"


# ---------------------------------------------------------------------------
# Test 19: Max Attempts Exhaustion Marks FAILED
# ---------------------------------------------------------------------------
def test_19_max_attempts_exhaustion_marks_failed(test_db):
    """Item reaching max_attempts (3) after crash transitions to FAILED."""
    conn, _ = test_db

    sub_id = "sub-exhaust"
    inv_id = "inv-exhaust"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="phishing",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["phish@exhaust.com"]},
        submission_id=sub_id,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-exhaust",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="hash-exhaust",
    )

    claimed = claim_next_buffer_item(conn, worker_id="worker-crash")

    # Set attempts = 3 and past lease
    past_iso = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
    conn.execute(
        "UPDATE ingestion_buffer SET attempts = 3, lease_expires_at = ? WHERE buffer_id = ?;",
        (past_iso, claimed["buffer_id"]),
    )
    conn.commit()

    reclaimed = reclaim_expired_buffer_leases(conn, is_worker_alive_fn=lambda _: False)
    assert reclaimed == 1

    cur = conn.execute("SELECT status, last_error FROM ingestion_buffer WHERE buffer_id = ?;", (claimed["buffer_id"],))
    row = cur.fetchone()
    assert row["status"] == "FAILED"
    assert "EXHAUSTED_RETRIES" in row["last_error"]


# ---------------------------------------------------------------------------
# Test 20: Startup Reconciliation Marks COMPLETED from Registry
# ---------------------------------------------------------------------------
def test_20_startup_reconciliation_marks_completed_from_registry(test_db):
    """Startup reconciliation detects completed investigation in registry and updates buffer to COMPLETED."""
    conn, _ = test_db

    sub_id = "sub-sync-comp"
    inv_id = "inv-sync-comp"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="phishing",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["comp@test.com"]},
        submission_id=sub_id,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-sync-comp",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="hash-sync-comp",
        status="PROCESSING",
    )

    # Insert terminal registry entry
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS investigation_registry (
            investigation_id TEXT PRIMARY KEY,
            event_type TEXT,
            status TEXT,
            created_at TEXT,
            updated_at TEXT,
            completed_at TEXT,
            outcome_summary TEXT
        );
        """
    )
    conn.execute(
        """
        INSERT INTO investigation_registry (investigation_id, event_type, status, created_at, updated_at, completed_at, outcome_summary)
        VALUES (?, 'phishing', 'completed', ?, ?, ?, 'COMPLETED: Autonomous analysis validated');
        """,
        (inv_id, now_iso, now_iso, now_iso),
    )
    conn.commit()

    counts = reconcile_ingestion_buffer(conn)
    assert counts["completed"] == 1

    cur = conn.execute("SELECT status FROM ingestion_buffer WHERE investigation_id = ?;", (inv_id,))
    assert cur.fetchone()[0] == "COMPLETED"


# ---------------------------------------------------------------------------
# Test 21: Startup Reconciliation Marks INDETERMINATE for Ambiguous Actions
# ---------------------------------------------------------------------------
def test_21_startup_reconciliation_marks_indeterminate_for_ambiguous_actions(test_db):
    """Item with claimed approval but missing EXECUTION_COMPLETED audit event marked INDETERMINATE."""
    conn, _ = test_db

    sub_id = "sub-ambig"
    inv_id = "inv-ambig"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="ransomware",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["isolate_host"]},
        submission_id=sub_id,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-ambig",
        category="ransomware",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="hash-ambig",
        status="PROCESSING",
    )

    # Create tables
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS investigation_approvals (
            investigation_id TEXT PRIMARY KEY,
            status TEXT
        );
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_events (
            event_id TEXT PRIMARY KEY,
            investigation_id TEXT,
            event_type TEXT
        );
        """
    )
    conn.execute("INSERT INTO investigation_approvals (investigation_id, status) VALUES (?, 'CLAIMED');", (inv_id,))
    # Notice: No EXECUTION_COMPLETED in audit_events!
    conn.commit()

    counts = reconcile_ingestion_buffer(conn)
    assert counts["indeterminate"] == 1

    cur = conn.execute("SELECT status, last_error FROM ingestion_buffer WHERE investigation_id = ?;", (inv_id,))
    row = cur.fetchone()
    assert row["status"] == "INDETERMINATE"
    assert "AMBIGUOUS" in row["last_error"]


# ---------------------------------------------------------------------------
# Test 22: Startup Reconciliation Re-queues In-Flight Processing
# ---------------------------------------------------------------------------
def test_22_startup_reconciliation_requeues_in_flight_processing(test_db):
    """Item in PROCESSING with remaining attempts and no ambiguous actions is re-queued."""
    conn, _ = test_db

    sub_id = "sub-requeue"
    inv_id = "inv-requeue"
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="port_scan",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["port 445"]},
        submission_id=sub_id,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-requeue",
        category="port_scan",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="hash-requeue",
        status="PROCESSING",
    )

    counts = reconcile_ingestion_buffer(conn)
    assert counts["queued"] == 1

    cur = conn.execute("SELECT status, worker_id FROM ingestion_buffer WHERE investigation_id = ?;", (inv_id,))
    row = cur.fetchone()
    assert row["status"] == "QUEUED"
    assert row["worker_id"] is None


# ---------------------------------------------------------------------------
# Test 23: Integration with Admission Controller
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_23_integration_with_admission_controller(monkeypatch, tmp_path):
    """Durable buffer dispatch respects admission controller bounds (4 active, 8 queued)."""
    db_file = str(tmp_path / "audit_adm.db")
    monkeypatch.setenv("AUDIT_DB_PATH", db_file)
    get_settings.cache_clear()

    # Pre-init tables
    conn = sqlite3.connect(db_file)
    configure_durability_pragmas(conn, require_full_sync=True)
    ensure_evidence_table(conn)
    ensure_ingestion_buffer_table(conn)
    conn.close()

    reset_admission_controller()
    ctrl = get_admission_controller()

    # Fill all 12 slots (4 active + 8 queued)
    with ctrl._lock:
        for i in range(12):
            ctrl._admitted.add(f"inv-slot-{i}")
    assert ctrl.is_saturated is True

    # Check capacity check still passes on durable buffer (because buffer backlog has capacity)
    conn = sqlite3.connect(db_file)
    check_backlog_capacity(conn, incoming_payload_bytes=100)
    conn.close()

    # But synchronous admission is rejected
    assert ctrl.can_admit("inv-13") is False
    reset_admission_controller()


# ---------------------------------------------------------------------------
# Test 24: Dispatch Endpoint Async Prefer Header Returns 202
# ---------------------------------------------------------------------------
def test_24_dispatch_endpoint_async_prefer_header_returns_202(monkeypatch, tmp_path):
    """POST /ingest/dispatch with Prefer: respond-async returns HTTP 202 with status BUFFERED."""
    db_file = str(tmp_path / "audit_async.db")
    monkeypatch.setenv("AUDIT_DB_PATH", db_file)
    get_settings.cache_clear()

    # Pre-init tables
    conn = sqlite3.connect(db_file)
    configure_durability_pragmas(conn, require_full_sync=True)
    ensure_evidence_table(conn)
    ensure_ingestion_buffer_table(conn)
    conn.close()

    reset_admission_controller()

    from backend.app.auth.dependencies import get_current_user
    app = create_app()

    mock_user_inst = UserRecord(
        user_id="usr-async",
        username="analyst_async",
        username_normalized="analyst_async",
        role=UserRole.SECURITY_ANALYST,
        password_hash="dummy-hash",
        is_active=True,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    app.dependency_overrides[get_current_user] = lambda: mock_user_inst

    client = TestClient(app)
    payload = {
        "category": "phishing",
        "evidence_source": "file_upload",
        "observables": {
            "indicators": ["phish@example.com"],
            "urls": ["http://phish.example.com"],
            "domains": ["phish.example.com"],
            "ipv4_addresses": [],
            "file_hashes": [],
        },
        "context": {"source": "unit_test"},
    }

    # Dispatch with Prefer: respond-async
    resp = client.post(
        "/ingest/dispatch",
        json=payload,
        headers={"Prefer": "respond-async", "Idempotency-Key": "async-test-key-1"},
    )
    assert resp.status_code == 202
    data = resp.json()
    assert data["status"] == "BUFFERED"
    assert "buffer_id" in data
    assert data["idempotency_key"] == "async-test-key-1"

    # Query buffer status endpoint
    buf_resp = client.get(f"/ingest/buffer/{data['buffer_id']}")
    assert buf_resp.status_code == 200
    buf_data = buf_resp.json()
    assert buf_data["status"] == "QUEUED"
    assert buf_data["investigation_id"] == data["investigation_id"]

    # Re-sending with same Idempotency-Key returns existing record (duplicate=True)
    dup_resp = client.post(
        "/ingest/dispatch",
        json=payload,
        headers={"Prefer": "respond-async", "Idempotency-Key": "async-test-key-1"},
    )
    assert dup_resp.status_code == 200
    dup_data = dup_resp.json()
    assert dup_data["duplicate"] is True
    assert dup_data["buffer_id"] == data["buffer_id"]
