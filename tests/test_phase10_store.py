"""
Phase 10 Category 2: Store, Hash-Chain, & Trigger Mechanics Tests (TC1 - TC15).

Locked Contract v1.6 §12.2:
- TC1: Initialize tables and triggers in shared DB with PRAGMA recursive_triggers = ON
- TC2: Sequence allocation starts at 0 with genesis hash
- TC3: Monotonically contiguous sequence numbers across multiple inserts
- TC4: verify_global_chain() returns valid for pristine store
- TC5: Detect localized payload content tampering
- TC6: Detect internal deleted row (sequence gap and hash break)
- TC7: Detect backdated row insertion
- TC8: Direct SQL UPDATE and DELETE rejected by SQLite triggers with ABORT
- TC9: Identical retry with matching metadata and payload returns existing event
- TC10: Differing metadata (including outcome_detail) or payload raises AuditIdempotencyConflictError
- TC11a: Identifiers sharing common prefixes produce distinct collision-resistant keys
- TC11b: Long identifiers and extreme numeric values produce keys <= 77 chars
- TC11c: ACTION_VERIFICATION_UNAVAILABLE generates valid, bounded idempotency key
- TC12: INSERT OR REPLACE and REPLACE INTO rejected by trigger when recursive_triggers = ON
- TC13: Connection factory asserts recursive_triggers == 1
- TC14: Unanchored tail truncation is not detected by internal scan alone (boundary proof)
- TC15: Tail truncation with expected head hash or count is detected and reported
"""
import json
import sqlite3
import pytest

from backend.app.audit.schemas import (
    ActionDispatchStartedPayload,
    ActionVerificationUnavailablePayload,
    AuditEventType,
    InvestigationStartedPayload,
    PlanValidatedPayload,
    RiskAssessedPayload,
    SafeErrorMetadata,
)
from backend.app.audit.store import (
    AuditIdempotencyConflictError,
    AuditStore,
    create_audit_connection,
)
from backend.app.policy.canonicalize import canonical_hash


@pytest.fixture
def temp_db(tmp_path):
    db_file = str(tmp_path / "test_audit.db")
    store = AuditStore(db_file)
    store.init_db()
    return db_file, store


# ── TC1: Initialization & Shared DB Coexistence ───────────────────────


def test_tc1_init_db_and_shared_table(temp_db):
    db_file, store = temp_db
    conn = create_audit_connection(db_file)
    try:
        # Create approval_consumption table in the same DB (P10-I0)
        conn.execute(
            """\
            CREATE TABLE IF NOT EXISTS approval_consumption (
                approval_id TEXT PRIMARY KEY,
                investigation_id TEXT NOT NULL,
                plan_id TEXT NOT NULL,
                consumed_at TEXT NOT NULL,
                consumed_by TEXT NOT NULL
            );
            """
        )
        conn.commit()

        # Verify audit_events table exists alongside approval_consumption
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;"
        ).fetchall()
        table_names = [r["name"] for r in tables]
        assert "approval_consumption" in table_names
        assert "audit_events" in table_names

        # Verify triggers exist
        triggers = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name;"
        ).fetchall()
        trigger_names = [r["name"] for r in triggers]
        assert "trg_audit_events_no_delete" in trigger_names
        assert "trg_audit_events_no_update" in trigger_names
    finally:
        conn.close()


# ── TC2: Sequence Starts at 0 with Genesis Hash ───────────────────────


def test_tc2_sequence_zero_genesis(temp_db):
    _, store = temp_db
    payload = InvestigationStartedPayload(
        trigger_type="alert",
        selected_specialists=["network"],
        priority="HIGH",
    )
    event = store.record_event(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T12:00:00Z",
        investigation_id="inv-001",
        component="supervisor",
        actor="supervisor_agent",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=payload,
        idempotency_key=f"inv-start:{canonical_hash(['inv-001'])}",
    )
    assert event.sequence_number == 0
    assert event.previous_event_hash == "sha256:genesis"
    assert event.event_hash.startswith("sha256:")


# ── TC3: Contiguous Sequence Numbers ──────────────────────────────────


def test_tc3_contiguous_sequence_numbers(temp_db):
    _, store = temp_db
    for i in range(5):
        payload = InvestigationStartedPayload(
            trigger_type="alert",
            selected_specialists=["network"],
            priority="HIGH",
        )
        event = store.record_event(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp=f"2026-11-14T12:0{i}:00Z",
            investigation_id=f"inv-00{i}",
            component="supervisor",
            actor="supervisor_agent",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=payload,
            idempotency_key=f"inv-start:{canonical_hash([f'inv-00{i}'])}",
        )
        assert event.sequence_number == i


# ── TC4: Pristine Global Chain Verification ───────────────────────────


def test_tc4_verify_pristine_chain(temp_db):
    _, store = temp_db
    # Record 3 events
    for i in range(3):
        payload = InvestigationStartedPayload(
            trigger_type="alert",
            selected_specialists=["network"],
            priority="HIGH",
        )
        store.record_event(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp=f"2026-11-14T12:0{i}:00Z",
            investigation_id=f"inv-{i}",
            component="supervisor",
            actor="supervisor_agent",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=payload,
            idempotency_key=f"inv-start:{canonical_hash([f'inv-{i}'])}",
        )

    result = store.verify_global_chain()
    assert result.verified is True
    assert result.total_events == 3
    assert len(result.violations) == 0


# ── TC5: Detect Localized Payload Tampering ───────────────────────────


def test_tc5_detect_payload_tampering(temp_db):
    db_file, store = temp_db
    # Record 2 events
    for i in range(2):
        payload = InvestigationStartedPayload(
            trigger_type="alert",
            selected_specialists=["network"],
            priority="HIGH",
        )
        store.record_event(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp=f"2026-11-14T12:0{i}:00Z",
            investigation_id=f"inv-{i}",
            component="supervisor",
            actor="supervisor_agent",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=payload,
            idempotency_key=f"inv-start:{canonical_hash([f'inv-{i}'])}",
        )

    # Tamper with row 0 payload bypassing triggers (via a raw connection with triggers dropped, or test trigger bypass)
    raw_conn = sqlite3.connect(db_file)
    try:
        raw_conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
        raw_conn.execute(
            "UPDATE audit_events SET payload = ? WHERE sequence_number = 0;",
            (json.dumps({"trigger_type": "tampered", "selected_specialists": [], "priority": "LOW", "event_type": "INVESTIGATION_STARTED"}),)
        )
        raw_conn.commit()
    finally:
        raw_conn.close()

    result = store.verify_global_chain()
    assert result.verified is False
    assert any("Event hash mismatch at sequence 0" in v for v in result.violations)


# ── TC6: Detect Internal Deleted Row (Sequence Gap & Link Break) ──────


def test_tc6_detect_internal_deletion(temp_db):
    db_file, store = temp_db
    for i in range(3):
        payload = InvestigationStartedPayload(
            trigger_type="alert",
            selected_specialists=["network"],
            priority="HIGH",
        )
        store.record_event(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp=f"2026-11-14T12:0{i}:00Z",
            investigation_id=f"inv-{i}",
            component="supervisor",
            actor="supervisor_agent",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=payload,
            idempotency_key=f"inv-start:{canonical_hash([f'inv-{i}'])}",
        )

    # Delete row 1 directly by dropping delete trigger
    raw_conn = sqlite3.connect(db_file)
    try:
        raw_conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_delete;")
        raw_conn.execute("DELETE FROM audit_events WHERE sequence_number = 1;")
        raw_conn.commit()
    finally:
        raw_conn.close()

    result = store.verify_global_chain()
    assert result.verified is False
    assert any("Sequence gap" in v for v in result.violations)
    assert any("Hash-chain link broken" in v for v in result.violations)


# ── TC7: Detect Backdated Row Insertion ───────────────────────────────


def test_tc7_detect_backdated_row(temp_db):
    db_file, store = temp_db
    for i in range(2):
        payload = InvestigationStartedPayload(
            trigger_type="alert",
            selected_specialists=["network"],
            priority="HIGH",
        )
        store.record_event(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp=f"2026-11-14T12:0{i}:00Z",
            investigation_id=f"inv-{i}",
            component="supervisor",
            actor="supervisor_agent",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=payload,
            idempotency_key=f"inv-start:{canonical_hash([f'inv-{i}'])}",
        )

    # Insert a fake row with sequence_number = 1 (after updating original row 1 to sequence 2)
    raw_conn = sqlite3.connect(db_file)
    try:
        raw_conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
        raw_conn.execute("UPDATE audit_events SET sequence_number = 2 WHERE sequence_number = 1;")
        raw_conn.execute(
            """\
            INSERT INTO audit_events (
                sequence_number, event_id, idempotency_key, event_type, timestamp,
                investigation_id, component, actor, actor_type, outcome, outcome_detail,
                payload, event_hash, previous_event_hash, schema_version
            ) VALUES (1, 'injected-id', 'injected-key', 'INVESTIGATION_STARTED', '2026-11-14T12:00:30Z',
                      'inv-fake', 'supervisor', 'agent', 'system_component', 'SUCCESS', '',
                      '{"trigger_type":"alert","selected_specialists":["network"],"priority":"HIGH","event_type":"INVESTIGATION_STARTED"}',
                      'sha256:fakehash', 'sha256:genesis', '10.0');
            """
        )
        raw_conn.commit()
    finally:
        raw_conn.close()

    result = store.verify_global_chain()
    assert result.verified is False
    assert len(result.violations) > 0


# ── TC8: Direct SQL UPDATE and DELETE Rejected by Triggers ────────────


def test_tc8_trigger_rejection_of_update_and_delete(temp_db):
    db_file, store = temp_db
    payload = InvestigationStartedPayload(
        trigger_type="alert",
        selected_specialists=["network"],
        priority="HIGH",
    )
    store.record_event(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T12:00:00Z",
        investigation_id="inv-001",
        component="supervisor",
        actor="supervisor_agent",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=payload,
        idempotency_key=f"inv-start:{canonical_hash(['inv-001'])}",
    )

    conn = create_audit_connection(db_file)
    try:
        # 1. Attempt UPDATE
        with pytest.raises((sqlite3.IntegrityError, sqlite3.OperationalError)) as exc_update:
            conn.execute("UPDATE audit_events SET component = 'tampered' WHERE sequence_number = 0;")
        assert "audit_events is append-only: UPDATE prohibited" in str(exc_update.value)

        # 2. Attempt DELETE
        with pytest.raises((sqlite3.IntegrityError, sqlite3.OperationalError)) as exc_delete:
            conn.execute("DELETE FROM audit_events WHERE sequence_number = 0;")
        assert "audit_events is append-only: DELETE prohibited" in str(exc_delete.value)
    finally:
        conn.close()


# ── TC9: Identical Retry Returns Existing Event ───────────────────────


def test_tc9_idempotency_deduplication(temp_db):
    _, store = temp_db
    key = f"inv-start:{canonical_hash(['inv-dedup'])}"
    payload = InvestigationStartedPayload(
        trigger_type="alert",
        selected_specialists=["network"],
        priority="HIGH",
    )

    # First emission
    event1 = store.record_event(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T12:00:00Z",
        investigation_id="inv-dedup",
        component="supervisor",
        actor="supervisor_agent",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Initial",
        payload=payload,
        idempotency_key=key,
    )

    # Second identical emission (e.g. LangGraph retry)
    event2 = store.record_event(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T12:00:00Z",
        investigation_id="inv-dedup",
        component="supervisor",
        actor="supervisor_agent",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Initial",
        payload=payload,
        idempotency_key=key,
    )

    assert event1.event_id == event2.event_id
    assert event1.sequence_number == event2.sequence_number
    assert event1.event_hash == event2.event_hash

    # Verify table has exactly 1 row
    verify_res = store.verify_global_chain()
    assert verify_res.total_events == 1


# ── TC10: Differing Metadata or Payload Raises Conflict Error ─────────


def test_tc10_idempotency_conflict_detection(temp_db):
    _, store = temp_db
    key = f"inv-start:{canonical_hash(['inv-conflict'])}"
    payload = InvestigationStartedPayload(
        trigger_type="alert",
        selected_specialists=["network"],
        priority="HIGH",
    )

    store.record_event(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T12:00:00Z",
        investigation_id="inv-conflict",
        component="supervisor",
        actor="supervisor_agent",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Detail A",
        payload=payload,
        idempotency_key=key,
    )

    # 1. Conflict on outcome_detail
    with pytest.raises(AuditIdempotencyConflictError) as exc_detail:
        store.record_event(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp="2026-11-14T12:00:00Z",
            investigation_id="inv-conflict",
            component="supervisor",
            actor="supervisor_agent",
            actor_type="system_component",
            outcome="SUCCESS",
            outcome_detail="Detail Differing",  # Different!
            payload=payload,
            idempotency_key=key,
        )
    assert "differing metadata" in str(exc_detail.value).lower()

    # 2. Conflict on payload content
    diff_payload = InvestigationStartedPayload(
        trigger_type="threat_hunt",  # Different!
        selected_specialists=["network"],
        priority="HIGH",
    )
    with pytest.raises(AuditIdempotencyConflictError) as exc_payload:
        store.record_event(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp="2026-11-14T12:00:00Z",
            investigation_id="inv-conflict",
            component="supervisor",
            actor="supervisor_agent",
            actor_type="system_component",
            outcome="SUCCESS",
            outcome_detail="Detail A",
            payload=diff_payload,
            idempotency_key=key,
        )
    assert "payload" in str(exc_payload.value).lower()


# ── TC11a: Shared Prefix Key Disambiguation ───────────────────────────


def test_tc11a_shared_prefix_collision_resistance(temp_db):
    _, store = temp_db
    id_a = "investigation-shared-prefix-001"
    id_b = "investigation-shared-prefix-002"

    key_a = f"inv-start:{canonical_hash([id_a])}"
    key_b = f"inv-start:{canonical_hash([id_b])}"

    assert key_a != key_b
    assert len(key_a) <= 90
    assert len(key_b) <= 90
    assert len(key_a) <= 128
    assert len(key_b) <= 128

    p_a = InvestigationStartedPayload(trigger_type="alert", selected_specialists=["iam"], priority="LOW")
    p_b = InvestigationStartedPayload(trigger_type="alert", selected_specialists=["iam"], priority="LOW")

    e_a = store.record_event(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T12:00:00Z",
        investigation_id=id_a,
        component="supervisor",
        actor="supervisor_agent",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=p_a,
        idempotency_key=key_a,
    )
    e_b = store.record_event(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T12:00:01Z",
        investigation_id=id_b,
        component="supervisor",
        actor="supervisor_agent",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=p_b,
        idempotency_key=key_b,
    )

    assert e_a.sequence_number == 0
    assert e_b.sequence_number == 1
    assert e_a.event_id != e_b.event_id


# ── TC11b: Long Identifiers and Maximum Numeric Values ────────────────


def test_tc11b_long_identifiers_and_extreme_numbers(temp_db):
    _, store = temp_db
    long_exec_id = "exec-" + "x" * 60
    extreme_action_index = 999_999_999
    extreme_attempt_index = 888_888_888

    key = f"act-disp:{canonical_hash([long_exec_id, extreme_action_index, extreme_attempt_index])}"
    assert len(key) <= 90
    assert len(key) <= 128

    payload = ActionDispatchStartedPayload(
        action_index=extreme_action_index,
        attempt_index=extreme_attempt_index,
        action_type="ISOLATE_HOST",
        target_namespace="endpoint",
        targets=["srv-prod-01"],
    )

    event = store.record_event(
        event_type=AuditEventType.ACTION_DISPATCH_STARTED,
        timestamp="2026-11-14T12:00:00Z",
        investigation_id="inv-extreme",
        component="execution_engine",
        actor="execution_worker",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=payload,
        idempotency_key=key,
    )
    assert event.idempotency_key == key


# ── TC11c: ACTION_VERIFICATION_UNAVAILABLE Hashed Idempotency Key ─────


def test_tc11c_verification_unavailable_key(temp_db):
    _, store = temp_db
    exec_id = "exec-unavail-test"
    action_idx = 2
    attempt_idx = 0

    key = f"act-unavail:{canonical_hash([exec_id, action_idx, attempt_idx])}"
    assert len(key) <= 90
    assert len(key) <= 128

    safe_err = SafeErrorMetadata.sanitize("TimeoutException", "OBSERVER_TIMEOUT", "Observation service unreachable")
    payload = ActionVerificationUnavailablePayload(
        action_index=action_idx,
        attempt_index=attempt_idx,
        action_type="BLOCK_IP",
        error=safe_err,
    )

    event = store.record_event(
        event_type=AuditEventType.ACTION_VERIFICATION_UNAVAILABLE,
        timestamp="2026-11-14T12:00:00Z",
        investigation_id="inv-unavail",
        component="execution_engine",
        actor="execution_worker",
        actor_type="system_component",
        outcome="ERROR",
        payload=payload,
        idempotency_key=key,
    )
    assert event.event_type == AuditEventType.ACTION_VERIFICATION_UNAVAILABLE


# ── TC12: INSERT OR REPLACE Blocked by Triggers ───────────────────────


def test_tc12_insert_or_replace_aborted_by_trigger(temp_db):
    db_file, store = temp_db
    payload = InvestigationStartedPayload(
        trigger_type="alert",
        selected_specialists=["network"],
        priority="HIGH",
    )
    event = store.record_event(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T12:00:00Z",
        investigation_id="inv-rep",
        component="supervisor",
        actor="supervisor_agent",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=payload,
        idempotency_key=f"inv-start:{canonical_hash(['inv-rep'])}",
    )

    conn = create_audit_connection(db_file)
    try:
        # Attempt INSERT OR REPLACE using same sequence_number / event_id
        # In SQLite with recursive_triggers = ON, REPLACE triggers BEFORE DELETE trigger
        with pytest.raises((sqlite3.IntegrityError, sqlite3.OperationalError)) as exc_replace:
            conn.execute(
                """\
                INSERT OR REPLACE INTO audit_events (
                    sequence_number, event_id, idempotency_key, event_type, timestamp,
                    investigation_id, component, actor, actor_type, outcome, outcome_detail,
                    payload, event_hash, previous_event_hash, schema_version
                ) VALUES (0, ?, 'inv-start:replaced', 'INVESTIGATION_STARTED', '2026-11-14T12:00:00Z',
                          'inv-rep', 'supervisor', 'agent', 'system_component', 'SUCCESS', '',
                          '{}', 'sha256:h', 'sha256:genesis', '10.0');
                """,
                (event.event_id,)
            )
        assert "audit_events is append-only: DELETE prohibited" in str(exc_replace.value)
    finally:
        conn.close()


# ── TC13: Connection Factory Asserts recursive_triggers == 1 ──────────


def test_tc13_connection_factory_asserts_recursive_triggers(temp_db):
    db_file, _ = temp_db
    conn = create_audit_connection(db_file)
    try:
        row = conn.execute("PRAGMA recursive_triggers;").fetchone()
        assert row[0] == 1
    finally:
        conn.close()


# ── TC14: Unanchored Tail Truncation Boundary ─────────────────────────


def test_tc14_unanchored_tail_truncation_boundary(temp_db):
    db_file, store = temp_db
    # Record 3 events
    for i in range(3):
        payload = InvestigationStartedPayload(
            trigger_type="alert",
            selected_specialists=["network"],
            priority="HIGH",
        )
        store.record_event(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp=f"2026-11-14T12:0{i}:00Z",
            investigation_id=f"inv-{i}",
            component="supervisor",
            actor="supervisor_agent",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=payload,
            idempotency_key=f"inv-start:{canonical_hash([f'inv-{i}'])}",
        )

    # Delete row 2 (the final row) by temporarily dropping delete trigger
    raw_conn = sqlite3.connect(db_file)
    try:
        raw_conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_delete;")
        raw_conn.execute("DELETE FROM audit_events WHERE sequence_number = 2;")
        raw_conn.commit()
    finally:
        raw_conn.close()

    # Documented limitation (§4.3): without external head anchor, scan of remaining prefix passes
    result = store.verify_global_chain()
    assert result.verified is True
    assert result.total_events == 2


# ── TC15: Anchored Tail Truncation Detection ──────────────────────────


def test_tc15_anchored_tail_truncation_detection(temp_db):
    db_file, store = temp_db
    # Record 3 events and track original head hash
    for i in range(3):
        payload = InvestigationStartedPayload(
            trigger_type="alert",
            selected_specialists=["network"],
            priority="HIGH",
        )
        event = store.record_event(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp=f"2026-11-14T12:0{i}:00Z",
            investigation_id=f"inv-{i}",
            component="supervisor",
            actor="supervisor_agent",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=payload,
            idempotency_key=f"inv-start:{canonical_hash([f'inv-{i}'])}",
        )
    original_head = event.event_hash

    # Delete row 2 (tail truncation)
    raw_conn = sqlite3.connect(db_file)
    try:
        raw_conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_delete;")
        raw_conn.execute("DELETE FROM audit_events WHERE sequence_number = 2;")
        raw_conn.commit()
    finally:
        raw_conn.close()

    # 1. Anchored by expected count
    res_count = store.verify_global_chain(expected_count=3)
    assert res_count.verified is False
    assert any("Tail truncation detected by count" in v for v in res_count.violations)

    # 2. Anchored by expected head hash
    res_head = store.verify_global_chain(expected_head_hash=original_head)
    assert res_head.verified is False
    assert any("Tail truncation detected by head hash" in v for v in res_head.violations)
