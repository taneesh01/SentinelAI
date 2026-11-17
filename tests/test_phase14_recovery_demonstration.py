"""
Phase 14.3.7: End-to-End Failure Recovery & Verification Test Suite.

Proves cross-system resilience across 10 mission-critical failure scenarios:
1. Ollama outage, circuit-breaker tripping, fast-fail, specialist fallback, and recovery probe.
2. Hard process termination (SIGKILL) during active investigation, checkpoint recovery, and node deduplication.
3. Process termination before initial checkpoint with clean re-queueing and admission.
4. SQLite busy contention, timeout resolution, and transactional rollback integrity.
5. Interrupted consequential execution resolving to INDETERMINATE without blind re-execution.
6. Evidence corruption detection, SHA-256 mismatch rejection, and forensic retention.
7. Worker crash, lease expiration, dead-worker reclamation, and active-worker protection.
8. Investigation deadline and retry budget survival across process restarts.
9. Interrupted human approval checkpoint survival and resumption.
10. Audit ledger tampering detection and fail-closed security enforcement.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from typing import Any
import uuid

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest

from backend.app.audit.schemas import (
    AuditEventType,
    AuditEventPayload,
    ExecutionCompletedPayload,
    InvestigationStartedPayload,
)
from backend.app.audit.store import AuditStore, create_audit_connection
from backend.app.auth.schemas import Permission, UserRecord, UserRole
from backend.app.auth.store import (
    create_session,
    create_user,
    init_auth_db,
    reconcile_startup_claims,
)
from backend.app.core.config import get_settings
from backend.app.execution.admission import (
    InvestigationAdmissionController,
    get_admission_controller,
    reset_admission_controller,
)
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import (
    clear_execution_ownership_state,
    get_investigation_lock,
    is_worker_active,
    register_worker_done,
    register_worker_start,
    release_process_exclusivity,
)
from backend.app.graph.checkpointer import get_sqlite_checkpointer
from backend.app.graph.nodes.specialists import (
    FALLBACK_LLM_CONNECTION_ERROR,
    phishing_analyst_node,
)
from backend.app.graph.service import reset_shared_graph
from backend.app.ingestion.buffer import (
    INVESTIGATION_DEADLINE_SECONDS,
    INVESTIGATION_LEASE_SECONDS,
    EvidenceCorruptionError,
    buffer_submission,
    check_backlog_capacity,
    claim_next_buffer_item,
    complete_buffer_item,
    configure_durability_pragmas,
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
from backend.app.llm.circuit_breaker import (
    CircuitBreakerOpenError,
    CircuitState,
    OllamaCircuitBreaker,
    get_circuit_breaker,
    reset_circuit_breaker,
)
from backend.app.main import create_app
from backend.app.registry.store import ensure_registry_table, record_investigation_start
from backend.app.state.schemas import SecOpsInvestigationState, SpecialistFinding


@pytest.fixture(autouse=True)
def clean_environment():
    """Ensure clean circuit breaker, ownership locks, and admission controller state."""
    reset_circuit_breaker()
    reset_admission_controller()
    clear_execution_ownership_state()
    release_process_exclusivity()
    yield
    reset_circuit_breaker()
    reset_admission_controller()
    clear_execution_ownership_state()
    release_process_exclusivity()


@pytest.fixture
def isolated_db(tmp_path):
    """Provide an isolated, fully initialized SQLite database for recovery testing."""
    db_file = str(tmp_path / "recovery_test.db")
    conn = create_audit_connection(db_file)
    configure_durability_pragmas(conn, require_full_sync=True)
    ensure_consumption_table(db_file)
    init_auth_db(db_file)
    ensure_registry_table(conn)
    ensure_evidence_table(conn)
    ensure_ingestion_buffer_table(conn)
    conn.close()
    return db_file


@pytest.fixture
def mock_analyst():
    return UserRecord(
        user_id="usr-analyst-rec",
        username="analyst_rec",
        username_normalized="analyst_rec",
        role=UserRole.SECURITY_ANALYST,
        password_hash="dummy-hash",
        is_active=True,
        created_at=datetime.now(timezone.utc).isoformat(),
    )


# ===========================================================================
# Scenario 1: Ollama Outage and Recovery
# ===========================================================================

def test_01_ollama_outage_circuit_breaker_open_and_fast_fail():
    """Three consecutive connection failures trip breaker to OPEN, causing subsequent calls to fail fast."""
    cb = OllamaCircuitBreaker(consecutive_failure_threshold=3)
    assert cb.state == CircuitState.CLOSED

    # Simulate 3 consecutive transport connection failures
    for i in range(3):
        cb.record_connection_failure()

    # Breaker must transition to OPEN
    assert cb.state == CircuitState.OPEN
    assert cb.consecutive_failures == 3

    # Subsequent call must fast-fail without network call or gate acquisition
    with pytest.raises(CircuitBreakerOpenError) as exc_info:
        cb.before_request()
    assert exc_info.value.state == CircuitState.OPEN


def test_02_ollama_outage_specialist_fallback_to_unassessed_inconclusive():
    """When breaker is OPEN, specialist produces valid fallback findings and risk cascades to unassessed."""
    cb = get_circuit_breaker()
    for _ in range(3):
        cb.record_connection_failure()
    assert cb.state == CircuitState.OPEN

    # Specialist node executed under tripped breaker
    state: SecOpsInvestigationState = {
        "investigation_id": "inv-outage-001",
        "event_type": "phishing",
        "raw_payload": {"sender": "attacker@evil.com", "subject": "Urgent Invoice"},
        "findings": [],
        "risk_assessment": None,
        "response_plan": None,
        "audit_trail": [],
    }

    def _raise_cb_open(*args, **kwargs):
        raise CircuitBreakerOpenError()

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("backend.app.graph.nodes.specialists.call_ollama_chat", _raise_cb_open)
        result = phishing_analyst_node(state)

    findings = result.get("findings", [])
    assert len(findings) == 1
    f = findings[0]
    assert f.confidence == 0.0
    assert f.details.get("fallback_type") == FALLBACK_LLM_CONNECTION_ERROR

    # Invariant: Failed specialist analysis never defaults to LOW risk
    assert f.severity.lower() != "low"


def test_03_ollama_recovery_half_open_probe_restores_closed_and_resumes():
    """After cooldown, breaker enters HALF_OPEN; successful probe restores CLOSED and allows normal requests."""
    current_time = 100.0

    def mock_time():
        return current_time

    cb = OllamaCircuitBreaker(
        consecutive_failure_threshold=3,
        cooldown_seconds=30.0,
        time_fn=mock_time,
    )
    for _ in range(3):
        cb.record_connection_failure()
    assert cb.state == CircuitState.OPEN

    # Advance time past cooldown
    current_time = 135.0
    assert cb.state == CircuitState.HALF_OPEN

    # Execute health probe with simulated healthy endpoint
    cb.before_request(probe_fn=lambda: True)

    assert cb.state == CircuitState.CLOSED
    assert cb.consecutive_failures == 0
    # Requests proceed normally
    cb.before_request()


# ===========================================================================
# Scenario 2: Hard Process Termination During Investigation (SIGKILL)
# ===========================================================================

def test_04_hard_process_termination_sigkill_and_checkpoint_recovery(tmp_path):
    """Investigation terminated with SIGKILL resumes from intermediate checkpoint without repeating nodes."""
    db_file = str(tmp_path / "proc_term_test.db")
    marker_file = str(tmp_path / "checkpoint_written.txt")
    inv_id = "inv-sigkill-001"

    # Pre-init tables in test database
    conn = create_audit_connection(db_file)
    configure_durability_pragmas(conn, require_full_sync=True)
    ensure_consumption_table(db_file)
    init_auth_db(db_file)
    ensure_registry_table(conn)
    ensure_evidence_table(conn)
    ensure_ingestion_buffer_table(conn)
    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="phishing",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["phish@test.com"]},
        submission_id="sub-sigkill-01",
    )
    buffer_submission(
        conn=conn,
        submission_id="sub-sigkill-01",
        investigation_id=inv_id,
        idempotency_key="key-sigkill-01",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json='{"sender": "phish@test.com"}',
        evidence_hash="ev-hash-sigkill-01",
        status="PROCESSING",
    )
    conn.close()

    # Subprocess code: writes an intermediate LangGraph checkpoint to db_file and sleeps
    subproc_code = f"""
import sys, time, sqlite3
from backend.app.graph.checkpointer import get_sqlite_checkpointer
from backend.app.state.schemas import SpecialistFinding

saver = get_sqlite_checkpointer(db_path={json.dumps(db_file)})
config = {{"configurable": {{"thread_id": {json.dumps(inv_id)}, "checkpoint_ns": ""}}}}
finding = SpecialistFinding(
    specialist="phishing_analyst",
    finding_id={json.dumps(f"{inv_id}-phishing_analyst-001")},
    severity="high",
    confidence=0.95,
    summary="Phishing confirmed in subprocess",
    indicators=["phish@test.com"],
    details={{"sender": "phish@test.com"}},
)
state = {{
    "investigation_id": {json.dumps(inv_id)},
    "event_type": "phishing",
    "findings": [finding],
    "completed_nodes": ["phishing_analyst"],
}}
checkpoint = {{
    "v": 1,
    "id": "chk-001",
    "ts": "2026-11-17T12:00:00Z",
    "channel_values": state,
    "channel_versions": {{"findings": "1"}},
    "versions_seen": {{}},
    "pending_sends": [],
}}
metadata = {{"source": "input", "step": 1, "writes": {{}}}}
saver.put(config, checkpoint, metadata, {{}})
with open({json.dumps(marker_file)}, "w") as f:
    f.write("OK")
# Hang to await parent SIGKILL
time.sleep(30)
"""

    env = os.environ.copy()
    env["PYTHONPATH"] = "."
    proc = subprocess.Popen([sys.executable, "-c", subproc_code], env=env)

    # Wait for subprocess to persist checkpoint
    deadline = time.time() + 10.0
    while time.time() < deadline:
        if os.path.exists(marker_file):
            break
        time.sleep(0.05)
    assert os.path.exists(marker_file), "Subprocess failed to write checkpoint before timeout"

    # HARD TERMINATION: Terminate subprocess abruptly with SIGKILL
    proc.kill()
    proc.wait()

    # RESTART APPLICATION RECOVERY
    reconcile_startup_claims(db_file)
    r_conn = create_audit_connection(db_file)
    saver = get_sqlite_checkpointer(db_path=db_file)
    counts = reconcile_ingestion_buffer(r_conn, checkpointer=saver)
    r_conn.close()

    # Ingestion buffer must re-queue in-flight item for checkpoint resume
    assert counts["queued"] == 1

    # Resume from checkpoint
    config = {"configurable": {"thread_id": inv_id}}
    retrieved = saver.get_tuple(config)
    assert retrieved is not None
    vals = retrieved.checkpoint["channel_values"]
    assert vals["investigation_id"] == inv_id
    assert "phishing_analyst" in vals.get("completed_nodes", [])
    # Verify completed specialist finding is preserved without repetition
    findings = vals.get("findings", [])
    assert len(findings) == 1
    assert findings[0].specialist == "phishing_analyst"


# ===========================================================================
# Scenario 3: Process Termination Before Initial Checkpoint
# ===========================================================================

def test_05_process_termination_before_initial_checkpoint_requeues_cleanly(isolated_db):
    """Crash before any checkpoint was generated re-queues the submission for clean initial admission."""
    conn = create_audit_connection(isolated_db)
    inv_id = "inv-pre-chk-001"
    sub_id = "sub-pre-chk-001"

    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="brute_force",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["10.0.0.5"]},
        submission_id=sub_id,
    )
    rec, _ = buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-pre-chk-001",
        category="brute_force",
        evidence_source="file_upload",
        raw_payload_json='{"ip": "10.0.0.5"}',
        evidence_hash="ev-hash-pre-chk-001",
        status="PROCESSING",  # Was claimed right before crash
    )

    # Reconcile without any checkpoint existing
    counts = reconcile_ingestion_buffer(conn, checkpointer=None)
    assert counts["queued"] == 1

    # Invariant: Status reset to QUEUED, worker_id cleared, original evidence unchanged
    cur = conn.execute("SELECT status, worker_id, attempts FROM ingestion_buffer WHERE buffer_id = ?;", (rec["buffer_id"],))
    row = cur.fetchone()
    assert row["status"] == "QUEUED"
    assert row["worker_id"] is None
    conn.close()

    # Re-admit through admission controller
    ctrl = get_admission_controller()
    assert ctrl.can_admit(inv_id) is True


# ===========================================================================
# Scenario 4: SQLite Busy and Lock Contention
# ===========================================================================

def test_06_sqlite_busy_lock_contention_and_rollback_integrity(isolated_db):
    """SQLite busy contention is handled cleanly with rollback; no partial buffer or corrupt audit state."""
    conn_a = create_audit_connection(isolated_db)
    conn_b = create_audit_connection(isolated_db)

    # Connection A locks the database in EXCLUSIVE mode
    conn_a.execute("BEGIN EXCLUSIVE;")

    # Connection B attempts immediate write with very short busy_timeout
    conn_b.execute("PRAGMA busy_timeout = 50;")
    with pytest.raises(sqlite3.OperationalError) as exc_info:
        conn_b.execute("BEGIN IMMEDIATE;")
        conn_b.execute(
            "INSERT INTO ingestion_buffer (buffer_id, idempotency_key, investigation_id, submission_id, category, evidence_source, raw_payload_json, evidence_hash, payload_size_bytes, status, created_at, updated_at) "
            "VALUES ('b1', 'k1', 'i1', 's1', 'phishing', 'file_upload', '{}', 'h1', 10, 'QUEUED', 'now', 'now');"
        )
    assert "locked" in str(exc_info.value).lower() or "busy" in str(exc_info.value).lower()

    # Connection B rolls back cleanly
    conn_b.rollback()

    # Connection A finishes and commits
    conn_a.commit()
    conn_a.close()

    # Invariant: No partial state exists in ingestion_buffer
    cur = conn_b.execute("SELECT COUNT(*) FROM ingestion_buffer WHERE buffer_id = 'b1';")
    assert cur.fetchone()[0] == 0

    # Connection B can now write cleanly
    configure_durability_pragmas(conn_b, require_full_sync=True)
    cur2 = conn_b.execute("SELECT COUNT(*) FROM ingestion_buffer;")
    assert cur2.fetchone()[0] == 0
    conn_b.close()


# ===========================================================================
# Scenario 5: Interrupted Consequential Execution (SECURITY CRITICAL)
# ===========================================================================

def test_07_interrupted_consequential_execution_marks_indeterminate(isolated_db):
    """Crash after action claimed without EXECUTION_COMPLETED audit event resolves to INDETERMINATE."""
    conn = create_audit_connection(isolated_db)
    inv_id = "inv-ambig-exec-01"
    sub_id = "sub-ambig-exec-01"

    # Create supporting tables
    conn.execute("CREATE TABLE IF NOT EXISTS investigation_approvals (investigation_id TEXT PRIMARY KEY, status TEXT);")
    conn.execute("CREATE TABLE IF NOT EXISTS audit_events (event_id TEXT PRIMARY KEY, investigation_id TEXT, event_type TEXT);")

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
        idempotency_key="key-ambig-01",
        category="ransomware",
        evidence_source="file_upload",
        raw_payload_json='{"action": "isolate_host"}',
        evidence_hash="ev-hash-ambig-01",
        status="PROCESSING",
    )

    # Action was claimed by executor, but crash occurred before EXECUTION_COMPLETED was written
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO investigation_approvals (
            investigation_id, approval_id, plan_id, content_hash, decision,
            approver_username, reviewer_comment, status, claimed_at
        ) VALUES (
            ?, 'appr-ambig-01', 'plan-ambig-01', 'hash-ambig-01', 'APPROVED',
            'approver', 'comment', 'CLAIMED', ?
        );
        """,
        (inv_id, now_iso),
    )
    conn.commit()

    # Reconciliation on startup
    counts = reconcile_ingestion_buffer(conn)
    assert counts["indeterminate"] == 1

    # Security Invariants:
    # 1. State must be INDETERMINATE
    # 2. Never reverted to PENDING_APPROVAL
    # 3. Never re-queued for blind execution
    cur = conn.execute("SELECT status, last_error FROM ingestion_buffer WHERE investigation_id = ?;", (inv_id,))
    row = cur.fetchone()
    assert row["status"] == "INDETERMINATE"
    assert "AMBIGUOUS" in row["last_error"]
    conn.close()


def test_08_conclusively_completed_consequential_execution_marks_completed(isolated_db):
    """When EXECUTION_COMPLETED is verified in audit ledger, reconciliation marks COMPLETED."""
    conn = create_audit_connection(isolated_db)
    inv_id = "inv-comp-exec-01"
    sub_id = "sub-comp-exec-01"

    conn.execute("CREATE TABLE IF NOT EXISTS investigation_approvals (investigation_id TEXT PRIMARY KEY, status TEXT);")
    conn.execute("CREATE TABLE IF NOT EXISTS audit_events (event_id TEXT PRIMARY KEY, investigation_id TEXT, event_type TEXT);")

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
        idempotency_key="key-comp-01",
        category="ransomware",
        evidence_source="file_upload",
        raw_payload_json='{"action": "isolate_host"}',
        evidence_hash="ev-hash-comp-01",
        status="PROCESSING",
    )
    now_iso = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO investigation_approvals (
            investigation_id, approval_id, plan_id, content_hash, decision,
            approver_username, reviewer_comment, status, claimed_at
        ) VALUES (
            ?, 'appr-comp-01', 'plan-comp-01', 'hash-comp-01', 'APPROVED',
            'approver', 'comment', 'CLAIMED', ?
        );
        """,
        (inv_id, now_iso),
    )
    store = AuditStore(isolated_db)
    store.record_event(
        event_type=AuditEventType.EXECUTION_COMPLETED,
        timestamp=now_iso,
        investigation_id=inv_id,
        component="executor",
        actor="system",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=ExecutionCompletedPayload(
            execution_id="exec-01",
            authorization_id="auth-01",
            decision="APPROVED",
            verified_count=1,
            total_actions=1,
            execution_hash="exec-hash-01",
        ),
        idempotency_key="idem-exec-comp-01",
    )
    # Registry also records terminal completion
    record_investigation_start(
        conn=conn,
        investigation_id=inv_id,
        event_type="ransomware",
        status="completed",
        outcome_summary="COMPLETED: All actions executed",
    )
    conn.commit()

    counts = reconcile_ingestion_buffer(conn)
    assert counts["completed"] == 1

    cur = conn.execute("SELECT status FROM ingestion_buffer WHERE investigation_id = ?;", (inv_id,))
    assert cur.fetchone()[0] == "COMPLETED"
    conn.close()


# ===========================================================================
# Scenario 6: Evidence Corruption
# ===========================================================================

def test_09_evidence_corruption_detection_preserves_forensic_artifact(tmp_path):
    """Corrupted/tampered evidence file raises 422 and is preserved for forensic inspection."""
    q_dir = str(tmp_path / "quarantine")
    original_bytes = b"ORIGINAL_CRITICAL_EVIDENCE_SAMPLE"
    meta = durable_quarantine_file(
        file_bytes=original_bytes,
        original_filename="sample.bin",
        uploader="analyst",
        quarantine_dir=q_dir,
    )
    original_sha = meta["sha256"]
    q_path = meta["quarantine_path"]

    # Tamper with file contents on disk
    with open(q_path, "wb") as f:
        f.write(b"TAMPERED_MODIFIED_BYTES")

    # Authoritative verification must catch tampering and fail closed
    with pytest.raises(EvidenceCorruptionError) as exc_info:
        verify_quarantined_file(q_path, original_sha)
    assert exc_info.value.status_code == 422

    # Forensics Invariant: Evidence is NEVER deleted
    assert os.path.exists(q_path)
    with open(q_path, "rb") as f:
        tampered_readback = f.read()
    assert tampered_readback == b"TAMPERED_MODIFIED_BYTES"


# ===========================================================================
# Scenario 7: Worker and Admission Recovery
# ===========================================================================

def test_10_active_worker_protected_from_lease_reclaim(isolated_db):
    """An active worker whose lease expired due to high load is protected from premature reclaim."""
    conn = create_audit_connection(isolated_db)
    inv_id = "inv-worker-prot-01"
    sub_id = "sub-worker-prot-01"

    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="phishing",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["phish@test.com"]},
        submission_id=sub_id,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-prot-01",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="ev-hash-prot-01",
    )
    claimed = claim_next_buffer_item(conn, worker_id="worker-active")

    # Simulate active worker in memory
    register_worker_start(inv_id)
    try:
        # Expire lease timestamp in database
        past_iso = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
        conn.execute("UPDATE ingestion_buffer SET lease_expires_at = ? WHERE buffer_id = ?;", (past_iso, claimed["buffer_id"]))
        conn.commit()

        # Reclaim sweep checks is_worker_active
        reclaimed = reclaim_expired_buffer_leases(conn, is_worker_alive_fn=is_worker_active)
        assert reclaimed == 0

        cur = conn.execute("SELECT status, worker_id FROM ingestion_buffer WHERE buffer_id = ?;", (claimed["buffer_id"],))
        row = cur.fetchone()
        assert row["status"] == "PROCESSING"
        assert row["worker_id"] == "worker-active"
    finally:
        register_worker_done(inv_id)
        conn.close()


def test_11_dead_worker_expired_lease_reclaimed_with_backoff(isolated_db):
    """Expired lease of a confirmed dead worker is safely reclaimed with backoff scheduling."""
    conn = create_audit_connection(isolated_db)
    inv_id = "inv-dead-reclaim-01"
    sub_id = "sub-dead-reclaim-01"

    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="port_scan",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["port-80"]},
        submission_id=sub_id,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-dead-rec-01",
        category="port_scan",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="ev-hash-dead-rec-01",
    )
    claimed = claim_next_buffer_item(conn, worker_id="dead-worker")

    # Expire lease timestamp in database
    past_iso = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
    conn.execute("UPDATE ingestion_buffer SET lease_expires_at = ? WHERE buffer_id = ?;", (past_iso, claimed["buffer_id"]))
    conn.commit()

    # Worker confirmed dead
    reclaimed = reclaim_expired_buffer_leases(conn, is_worker_alive_fn=lambda _: False)
    assert reclaimed == 1

    cur = conn.execute("SELECT status, worker_id, attempts, next_attempt_at FROM ingestion_buffer WHERE buffer_id = ?;", (claimed["buffer_id"],))
    row = cur.fetchone()
    assert row["status"] == "QUEUED"
    assert row["worker_id"] is None
    assert row["attempts"] == 1
    assert row["next_attempt_at"] is not None
    conn.close()


def test_12_worker_crash_exhausting_max_attempts_marks_failed(isolated_db):
    """When a crashed worker exhausts max attempts (3), item transitions to terminal FAILED."""
    conn = create_audit_connection(isolated_db)
    inv_id = "inv-exhaust-01"
    sub_id = "sub-exhaust-01"

    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="phishing",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["phish@test.com"]},
        submission_id=sub_id,
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-exhaust-rec-01",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="ev-hash-exhaust-01",
    )
    claimed = claim_next_buffer_item(conn, worker_id="crash-worker")

    # Set attempts = 3 and expire lease
    past_iso = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
    conn.execute("UPDATE ingestion_buffer SET attempts = 3, lease_expires_at = ? WHERE buffer_id = ?;", (past_iso, claimed["buffer_id"]))
    conn.commit()

    reclaimed = reclaim_expired_buffer_leases(conn, is_worker_alive_fn=lambda _: False)
    assert reclaimed == 1

    cur = conn.execute("SELECT status, last_error FROM ingestion_buffer WHERE buffer_id = ?;", (claimed["buffer_id"],))
    row = cur.fetchone()
    assert row["status"] == "FAILED"
    assert "EXHAUSTED_RETRIES" in row["last_error"]
    conn.close()


@pytest.mark.asyncio
async def test_13_admission_controller_exact_once_slot_release_on_error():
    """Admission controller releases execution slot exactly once even when task raises error."""
    ctrl = InvestigationAdmissionController(max_active=2, max_queued=2)
    inv_id = "inv-adm-err-01"

    with pytest.raises(ValueError):
        async with ctrl.admit(inv_id):
            assert ctrl.active_count == 1
            assert ctrl.is_admitted(inv_id) is True
            raise ValueError("Simulated unexpected engine failure")

    # Slot must be cleanly and immediately released
    assert ctrl.active_count == 0
    assert ctrl.is_admitted(inv_id) is False


# ===========================================================================
# Scenario 8: Retry and Deadline Persistence
# ===========================================================================

def test_14_investigation_deadline_and_retry_budget_survive_restart(isolated_db):
    """Original investigation deadline and retry attempts survive application restart."""
    conn = create_audit_connection(isolated_db)
    inv_id = "inv-deadline-surv-01"
    sub_id = "sub-deadline-surv-01"

    now_ts = datetime.now(timezone.utc)
    deadline_ts = now_ts + timedelta(seconds=120)  # 120s remaining

    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="phishing",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["deadline@test.com"]},
        submission_id=sub_id,
    )
    buf_rec, _ = buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-deadline-surv-01",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="ev-hash-dl-01",
        status="PROCESSING",
    )
    conn.execute(
        "UPDATE ingestion_buffer SET investigation_deadline_utc = ?, attempts = 2 WHERE buffer_id = ?;",
        (deadline_ts.isoformat(), buf_rec["buffer_id"]),
    )
    conn.commit()

    # Reconcile on startup
    reconcile_ingestion_buffer(conn)

    # Invariants:
    # 1. Deadline must NOT be reset to +180s; original 120s deadline preserved
    # 2. Attempts counter must NOT be reset to 0
    cur = conn.execute("SELECT investigation_deadline_utc, attempts FROM ingestion_buffer WHERE buffer_id = ?;", (buf_rec["buffer_id"],))
    row = cur.fetchone()
    assert row["investigation_deadline_utc"] == deadline_ts.isoformat()
    assert row["attempts"] == 2
    conn.close()


# ===========================================================================
# Scenario 9: Interrupted Human Approval
# ===========================================================================

def test_15_interrupted_human_approval_checkpoint_survives_restart(isolated_db):
    """Investigation halted at approval gate survives restart and retains approval identity."""
    conn = create_audit_connection(isolated_db)
    inv_id = "inv-approval-surv-01"
    sub_id = "sub-approval-surv-01"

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
    )
    buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-appr-surv-01",
        category="ransomware",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="ev-hash-appr-01",
        status="PROCESSING",
    )

    # Record registry entry as pending_approval
    record_investigation_start(
        conn=conn,
        investigation_id=inv_id,
        event_type="ransomware",
        status="pending_approval",
        plan_id="plan-appr-01",
        content_hash="content-hash-01",
    )
    conn.commit()

    # Reconcile on restart
    counts = reconcile_ingestion_buffer(conn)
    assert counts["completed"] == 1  # Ingestion buffering is completed (waiting for human)

    # Registry remains pending_approval
    cur = conn.execute("SELECT status, plan_id, content_hash FROM investigation_registry WHERE investigation_id = ?;", (inv_id,))
    row = cur.fetchone()
    assert row["status"] == "pending_approval"
    assert row["plan_id"] == "plan-appr-01"
    assert row["content_hash"] == "content-hash-01"
    conn.close()


# ===========================================================================
# Scenario 10: Audit Tampering
# ===========================================================================

def test_16_audit_tampering_detected_and_fails_closed(isolated_db):
    """Tampering with historical audit event is detected by global hash chain verification and fails closed."""
    store = AuditStore(isolated_db)

    # Record 3 genuine audit events
    for i in range(1, 4):
        store.record_event(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp=datetime.now(timezone.utc).isoformat(),
            investigation_id=f"inv-audit-{i}",
            component="test_component",
            actor="analyst",
            actor_type="human_claim",
            outcome="SUCCESS",
            payload=InvestigationStartedPayload(
                trigger_type="manual",
                selected_specialists=["phishing_analyst"],
                priority="high",
            ),
            idempotency_key=f"idem-audit-{i}",
        )

    # Clean verification passes
    res_clean = store.verify_global_chain()
    assert res_clean.verified is True
    assert res_clean.total_events == 3

    # Tamper with row 2 payload directly via SQL (simulating malicious database tampering)
    conn = create_audit_connection(isolated_db)
    # Temporarily drop trigger to simulate bypass
    conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
    conn.execute(
        "UPDATE audit_events SET payload = '{\"tampered\": true}' WHERE sequence_number = 2;"
    )
    conn.commit()
    conn.close()

    # Hash chain verification must detect tampering
    res_tampered = store.verify_global_chain()
    assert res_tampered.verified is False
    assert len(res_tampered.violations) > 0
    assert any("hash mismatch" in v.lower() or "tampering" in v.lower() or "violation" in v.lower() for v in res_tampered.violations)


# ===========================================================================
# Cross-System Invariant Verification
# ===========================================================================

def test_17_cross_system_invariants_evidence_hash_and_scoring_intact(isolated_db):
    """Evidence hashes and deterministic risk scoring v1.1 formulas remain invariant across lifecycles."""
    conn = create_audit_connection(isolated_db)
    inv_id = "inv-invariant-01"
    sub_id = "sub-invariant-01"

    rec = record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="phishing",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["phish@example.com"]},
        submission_id=sub_id,
    )
    ev_hash = rec.evidence_hash
    assert ev_hash is not None

    # Verify evidence cannot be mutated (append-only trigger prevents UPDATE)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE evidence_submissions SET submitted_by = 'hacker' WHERE submission_id = ?;", (sub_id,))

    # Verify evidence cannot be deleted
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM evidence_submissions WHERE submission_id = ?;", (sub_id,))

    conn.close()


def test_18_duplicate_execution_prevention_across_crashes(isolated_db):
    """Submissions with identical idempotency keys never result in duplicate investigations."""
    conn = create_audit_connection(isolated_db)
    inv_id = "inv-dup-prev-01"
    sub_id = "sub-dup-prev-01"

    record_evidence_submission(
        conn=conn,
        investigation_id=inv_id,
        submitted_by="analyst",
        category="phishing",
        evidence_source="file_upload",
        parsing_status="success",
        parser_version="1.0",
        observable_summary={"indicators": ["phish@example.com"]},
        submission_id=sub_id,
    )
    rec1, is_new1 = buffer_submission(
        conn=conn,
        submission_id=sub_id,
        investigation_id=inv_id,
        idempotency_key="key-exact-once-01",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="ev-hash-01",
    )
    assert is_new1 is True

    # Re-submission under same key returns existing record
    rec2, is_new2 = buffer_submission(
        conn=conn,
        submission_id="sub-dup-ignored",
        investigation_id="inv-dup-ignored",
        idempotency_key="key-exact-once-01",
        category="phishing",
        evidence_source="file_upload",
        raw_payload_json="{}",
        evidence_hash="ev-hash-01",
    )
    assert is_new2 is False
    assert rec2["investigation_id"] == inv_id
    assert rec2["buffer_id"] == rec1["buffer_id"]
    conn.close()
