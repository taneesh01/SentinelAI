"""
Phase 12 Tests: Durable SQLite-backed LangGraph Checkpoint Persistence.

Validates:
1. Checkpoint persistence across separate connections.
2. Checkpoint restoration after creating a new checkpointer instance.
3. Thread isolation.
4. Serialization of actual SentinelAI investigation state (Pydantic schemas in allowed modules).
5. Persistence of a graph paused at approval_gate.
6. Correct graph resumption from the restored checkpoint.
7. Existing Phase 10 and Phase 11 behavior remains unchanged.
8. Corrupted checkpoint handling (fails closed safely).
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from backend.app.approval.schemas import ApprovalDecision, ApprovalInput
from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.schemas import AuditEventType, InvestigationStartedPayload
from backend.app.audit.store import AuditStore
from backend.app.auth.store import init_auth_db
from backend.app.execution.consumption import (
    atomic_consume_and_authorize,
    ensure_consumption_table,
)
from backend.app.execution.schemas import ExecutionResult
from backend.app.graph.builder import create_investigation_graph
from backend.app.graph.checkpointer import (
    get_checkpointer,
    get_sqlite_checkpointer,
)
from backend.app.response.schemas import (
    ResponsePlan,
    ValidationResult,
)
from backend.app.risk.schemas import (
    CorrelatedEvidence,
    RiskAssessment,
)
from backend.app.state.schemas import (
    SpecialistFinding,
    SynthesisReport,
    TriageDecision,
)

PLANNED_ACTIONS_MOCK = [
    {
        "action_type": "notify_analyst",
        "target_namespace": "ROLE",
        "targets": ["soc_analyst"],
        "indicator_type": None,
        "rationale": "Notify SOC team of phishing domain detection",
        "priority": "medium",
    },
]


def _mock_planner_chat(messages, **kwargs):
    return {
        "message": {
            "role": "assistant",
            "content": json.dumps({
                "investigation_id": "any-inv",
                "actions": PLANNED_ACTIONS_MOCK,
            }),
        },
        "done": True,
    }


def test_t12_1_checkpoint_persistence_across_separate_connections(tmp_path):
    """1. Checkpoint persistence across separate connections."""
    db_file = str(tmp_path / "checkpoints_test1.db")

    # Connection 1: write checkpoint
    conn1 = sqlite3.connect(db_file, check_same_thread=False)
    saver1 = get_sqlite_checkpointer(conn=conn1)

    config = {"configurable": {"thread_id": "inv-001", "checkpoint_ns": ""}}
    checkpoint = {
        "v": 1,
        "id": "chk-001",
        "ts": "2026-11-14T12:00:00Z",
        "channel_values": {"status": "investigating", "step": 1},
        "channel_versions": {"status": "1", "step": "1"},
        "versions_seen": {},
        "pending_sends": [],
    }
    metadata = {"source": "input", "step": 1, "writes": {}}

    res_cfg = saver1.put(config, checkpoint, metadata, {})
    assert res_cfg["configurable"]["checkpoint_id"] == "chk-001"
    conn1.close()

    # Connection 2: read checkpoint from same database file
    conn2 = sqlite3.connect(db_file, check_same_thread=False)
    saver2 = get_sqlite_checkpointer(conn=conn2)

    retrieved = saver2.get_tuple(config)
    assert retrieved is not None
    assert retrieved.config["configurable"]["thread_id"] == "inv-001"
    assert retrieved.checkpoint["id"] == "chk-001"
    assert retrieved.checkpoint["channel_values"] == {"status": "investigating", "step": 1}
    assert retrieved.metadata["step"] == 1
    conn2.close()


def test_t12_2_checkpoint_restoration_new_instance(tmp_path):
    """2. Checkpoint restoration after creating a new checkpointer instance."""
    db_file = str(tmp_path / "checkpoints_test2.db")

    conn1 = sqlite3.connect(db_file, check_same_thread=False)
    saver1 = get_sqlite_checkpointer(conn=conn1)

    config = {"configurable": {"thread_id": "inv-002", "checkpoint_ns": ""}}

    # Write Step 1
    chk1 = {
        "v": 1,
        "id": "chk-step-1",
        "ts": "2026-11-14T12:00:01Z",
        "channel_values": {"step": 1},
        "channel_versions": {"step": "1"},
        "versions_seen": {},
        "pending_sends": [],
    }
    saver1.put(config, chk1, {"source": "loop", "step": 1, "writes": {}}, {})

    # Write Step 2 with parent pointer
    config_step2 = {"configurable": {"thread_id": "inv-002", "checkpoint_ns": "", "checkpoint_id": "chk-step-1"}}
    chk2 = {
        "v": 1,
        "id": "chk-step-2",
        "ts": "2026-11-14T12:00:02Z",
        "channel_values": {"step": 2},
        "channel_versions": {"step": "2"},
        "versions_seen": {},
        "pending_sends": [],
    }
    saver1.put(config_step2, chk2, {"source": "loop", "step": 2, "writes": {}}, {})
    conn1.close()

    # Re-open with new instance
    conn2 = sqlite3.connect(db_file, check_same_thread=False)
    saver2 = get_sqlite_checkpointer(conn=conn2)

    # Latest checkpoint should be step 2
    latest = saver2.get_tuple(config)
    assert latest is not None
    assert latest.checkpoint["id"] == "chk-step-2"
    assert latest.checkpoint["channel_values"]["step"] == 2
    assert latest.parent_config is not None
    assert latest.parent_config["configurable"]["checkpoint_id"] == "chk-step-1"

    # List history
    all_tuples = list(saver2.list(config))
    assert len(all_tuples) == 2
    ids = [t.checkpoint["id"] for t in all_tuples]
    assert ids == ["chk-step-2", "chk-step-1"]
    conn2.close()


def test_t12_3_thread_isolation(tmp_path):
    """3. Thread isolation: Thread A state does not leak to Thread B."""
    db_file = str(tmp_path / "checkpoints_test3.db")
    conn = sqlite3.connect(db_file, check_same_thread=False)
    saver = get_sqlite_checkpointer(conn=conn)

    config_a = {"configurable": {"thread_id": "inv-alpha", "checkpoint_ns": ""}}
    config_b = {"configurable": {"thread_id": "inv-beta", "checkpoint_ns": ""}}

    chk_a = {
        "v": 1,
        "id": "chk-a",
        "ts": "2026-11-14T12:00:01Z",
        "channel_values": {"target": "alpha.corp"},
        "channel_versions": {"target": "1"},
        "versions_seen": {},
        "pending_sends": [],
    }
    chk_b = {
        "v": 1,
        "id": "chk-b",
        "ts": "2026-11-14T12:00:02Z",
        "channel_values": {"target": "beta.corp"},
        "channel_versions": {"target": "1"},
        "versions_seen": {},
        "pending_sends": [],
    }

    saver.put(config_a, chk_a, {"source": "input", "step": 1, "writes": {}}, {})
    saver.put(config_b, chk_b, {"source": "input", "step": 1, "writes": {}}, {})

    retrieved_a = saver.get_tuple(config_a)
    retrieved_b = saver.get_tuple(config_b)

    assert retrieved_a.checkpoint["channel_values"]["target"] == "alpha.corp"
    assert "beta.corp" not in str(retrieved_a.checkpoint["channel_values"])

    assert retrieved_b.checkpoint["channel_values"]["target"] == "beta.corp"
    assert "alpha.corp" not in str(retrieved_b.checkpoint["channel_values"])

    list_a = list(saver.list(config_a))
    assert len(list_a) == 1
    assert list_a[0].checkpoint["id"] == "chk-a"

    conn.close()


def test_t12_4_serialization_of_sentinelai_investigation_state(tmp_path):
    """4. Serialization of actual SentinelAI investigation state with all Pydantic schemas."""
    db_file = str(tmp_path / "checkpoints_test4.db")
    conn = sqlite3.connect(db_file, check_same_thread=False)
    saver = get_sqlite_checkpointer(conn=conn)
    graph = create_investigation_graph(checkpointer=saver)

    config = {"configurable": {"thread_id": "inv-full-001", "checkpoint_ns": ""}}
    initial_state = {
        "investigation_id": "inv-full-001",
        "event_type": "phishing",
        "raw_payload": {"url": "http://mock-threat-url.invalid"},
    }

    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat", _mock_planner_chat):
        for _ in graph.stream(initial_state, config):
            pass

        state = graph.get_state(config)
        plan = state.values["response_plan"]

        appr = ApprovalInput(
            decision="APPROVED",
            plan_id=plan.plan_id,
            content_hash=plan.content_hash,
            reviewer_id="lead_analyst",
            reviewer_comment="Approved for serialization test",
        )
        for _ in graph.stream(Command(resume=appr), config):
            pass

    # Add a custom SpecialistFinding to findings
    finding = SpecialistFinding(
        specialist="threat_intel",
        finding_id="find-99",
        severity="high",
        summary="Known malicious C2 IP address detected",
        indicators=["198.51.100.24"],
        details={"asn": "AS12345", "country": "US"},
        confidence=0.92,
    )
    final_state = graph.get_state(config)
    channel_values = dict(final_state.values)
    channel_values["findings"] = [finding]

    checkpoint = {
        "v": 1,
        "id": "chk-full",
        "ts": datetime.now(timezone.utc).isoformat(),
        "channel_values": channel_values,
        "channel_versions": {k: "1" for k in channel_values},
        "versions_seen": {},
        "pending_sends": [],
    }

    saver.put(config, checkpoint, {"source": "test", "step": 99, "writes": {}}, {})
    conn.close()

    # Reconnect and deserialize on fresh connection
    conn2 = sqlite3.connect(db_file, check_same_thread=False)
    saver2 = get_sqlite_checkpointer(conn=conn2)
    retrieved = saver2.get_tuple(config)
    assert retrieved is not None

    vals = retrieved.checkpoint["channel_values"]
    assert isinstance(vals["triage"], TriageDecision)
    assert isinstance(vals["findings"][0], SpecialistFinding)
    assert vals["findings"][0].finding_id == "find-99"
    assert isinstance(vals["synthesis"], SynthesisReport)
    assert isinstance(vals["risk_assessment"], RiskAssessment)
    assert isinstance(vals["correlated_evidence"], CorrelatedEvidence)
    assert isinstance(vals["response_plan"], ResponsePlan)
    assert isinstance(vals["validation_result"], ValidationResult)
    assert isinstance(vals["approval_decision"], ApprovalDecision)
    assert vals["approval_decision"].reviewer_id == "lead_analyst"
    assert isinstance(vals["execution_result"], ExecutionResult)
    assert vals["execution_result"].decision == "EXECUTED"
    assert len(vals["execution_result"].action_results) == 1
    assert vals["execution_result"].action_results[0].status == "EXECUTED_VERIFIED"

    conn2.close()


def test_t12_5_persistence_of_graph_paused_at_approval_gate(tmp_path):
    """5. Persistence of a graph paused at approval_gate."""
    db_file = str(tmp_path / "checkpoints_test5.db")
    conn = sqlite3.connect(db_file, check_same_thread=False)
    saver = get_sqlite_checkpointer(conn=conn)
    graph = create_investigation_graph(checkpointer=saver)

    inv_id = "inv-pause-005"
    config = {"configurable": {"thread_id": inv_id}}
    initial_state = {
        "investigation_id": inv_id,
        "event_type": "phishing",
        "raw_payload": {"url": "http://mock-threat-url.invalid"},
    }

    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat", _mock_planner_chat):
        for _ in graph.stream(initial_state, config):
            pass

    state = graph.get_state(config)
    assert state.next == ("approval_gate",)
    assert state.values.get("response_plan") is not None
    assert len(state.values["response_plan"].actions) == 1

    # Inspect raw SQLite database tables
    cursor = conn.cursor()
    cursor.execute("SELECT count(*) FROM checkpoints WHERE thread_id = ?;", (inv_id,))
    chk_count = cursor.fetchone()[0]
    cursor.execute("SELECT count(*) FROM writes WHERE thread_id = ?;", (inv_id,))
    writes_count = cursor.fetchone()[0]

    assert chk_count > 0, "Checkpoints must be recorded in SQLite"
    assert writes_count > 0, "Writes must be recorded in SQLite"

    # Verify checkpoint table schema
    cursor.execute("PRAGMA table_info(checkpoints);")
    columns = {row[1] for row in cursor.fetchall()}
    assert {"thread_id", "checkpoint_ns", "checkpoint_id", "checkpoint", "metadata"}.issubset(columns)

    conn.close()


def test_t12_6_correct_graph_resumption_from_restored_checkpoint(tmp_path):
    """6. Correct graph resumption from the restored checkpoint after simulated process restart."""
    db_file = str(tmp_path / "checkpoints_test6.db")

    # Step 1: Run graph until pause at approval_gate
    conn1 = sqlite3.connect(db_file, check_same_thread=False)
    saver1 = get_sqlite_checkpointer(conn=conn1)
    graph1 = create_investigation_graph(checkpointer=saver1)

    inv_id = "inv-resume-006"
    config = {"configurable": {"thread_id": inv_id}}
    initial_state = {
        "investigation_id": inv_id,
        "event_type": "phishing",
        "raw_payload": {"url": "http://mock-threat-url.invalid"},
    }

    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat", _mock_planner_chat):
        for _ in graph1.stream(initial_state, config):
            pass

    state1 = graph1.get_state(config)
    assert state1.next == ("approval_gate",)
    plan = state1.values["response_plan"]
    plan_id = plan.plan_id
    content_hash = plan.content_hash

    # Step 2: Simulate process crash/exit
    conn1.close()
    del graph1
    del saver1

    # Step 3: Boot brand new connection and checkpointer instance
    conn2 = sqlite3.connect(db_file, check_same_thread=False)
    saver2 = get_sqlite_checkpointer(conn=conn2)
    graph2 = create_investigation_graph(checkpointer=saver2)

    restored_state = graph2.get_state(config)
    assert restored_state.next == ("approval_gate",)
    assert restored_state.values["response_plan"].plan_id == plan_id

    # Step 4: Resume graph with approval decision
    approval_input = ApprovalInput(
        decision="APPROVED",
        plan_id=plan_id,
        content_hash=content_hash,
        reviewer_id="human_approver",
        reviewer_comment="Approved after durable restore",
    )

    for _ in graph2.stream(Command(resume=approval_input), config):
        pass

    final_state = graph2.get_state(config)
    assert final_state.next == ()
    exec_res = final_state.values.get("execution_result")
    assert exec_res is not None
    assert exec_res.decision == "EXECUTED"
    assert len(exec_res.action_results) == 1
    assert exec_res.action_results[0].status == "EXECUTED_VERIFIED"
    assert exec_res.action_results[0].verification_result.get("verified") is True

    conn2.close()


def test_t12_7_existing_phase10_and_phase11_invariants_preserved(tmp_path):
    """7. Existing Phase 10 and Phase 11 behavior remains unchanged when sharing database."""
    db_file = str(tmp_path / "shared_sentinelai.db")

    # Initialize Phase 10 & 11 tables
    ensure_consumption_table(db_file)
    init_auth_db(db_file)

    # Initialize SqliteSaver on the exact same database
    conn = sqlite3.connect(db_file, check_same_thread=False)
    saver = get_sqlite_checkpointer(conn=conn)
    saver.setup()

    # Invariant 1: Checkpoint storage coexists cleanly with audit and auth tables
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
    tables = {r[0] for r in cursor.fetchall()}
    assert "checkpoints" in tables
    assert "writes" in tables
    assert "audit_events" in tables
    assert "approval_consumption" in tables
    assert "users" in tables
    assert "sessions" in tables
    assert "investigation_approvals" in tables

    # Invariant 2: Audit triggers reject UPDATE and DELETE on recorded events
    recorder = AuditRecorder(AuditStore(db_file))
    recorder.emit(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp=datetime.now(timezone.utc).isoformat(),
        investigation_id="inv-inv-01",
        component="test_suite",
        actor="system",
        actor_type="system_component",
        outcome="SUCCESS",
        outcome_detail="Testing immutable triggers",
        payload=InvestigationStartedPayload(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            trigger_type="manual",
            selected_specialists=["threat_intel"],
            priority="high",
        ),
    )

    with pytest.raises(sqlite3.IntegrityError, match="append-only: UPDATE prohibited"):
        conn.execute("UPDATE audit_events SET component = 'tampered';")

    with pytest.raises(sqlite3.IntegrityError, match="append-only: DELETE prohibited"):
        conn.execute("DELETE FROM audit_events;")

    # Invariant 3: Atomic consumption rejects duplicate approval_id
    graph = create_investigation_graph(checkpointer=saver)
    config = {"configurable": {"thread_id": "inv-inv-01"}}
    initial_state = {
        "investigation_id": "inv-inv-01",
        "event_type": "phishing",
        "raw_payload": {"url": "http://mock-threat-url.invalid"},
    }
    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat", _mock_planner_chat):
        for _ in graph.stream(initial_state, config):
            pass

    state = graph.get_state(config)
    plan = state.values["response_plan"]

    approval = ApprovalDecision(
        approval_id="appr-invariant-01",
        plan_id=plan.plan_id,
        content_hash=plan.content_hash,
        investigation_id="inv-inv-01",
        decision="APPROVED",
        denial_reasons=[],
        reviewer_id="approver1",
        reviewer_comment="",
        decided_at=datetime.now(timezone.utc).isoformat(),
        plan_valid_until=plan.valid_until,
        risk_level=plan.risk_level,
        risk_score=float(plan.risk_score),
        approval_hash="sha256:apprhash01",
    )

    auth1 = atomic_consume_and_authorize(
        approval=approval,
        plan=plan,
        investigation_id="inv-inv-01",
        now=datetime.now(timezone.utc),
        audit_recorder=recorder,
        db_path=db_file,
    )
    assert auth1 is not None

    # Duplicate consumption returns None (at-most-once gate)
    auth2 = atomic_consume_and_authorize(
        approval=approval,
        plan=plan,
        investigation_id="inv-inv-01",
        now=datetime.now(timezone.utc),
        audit_recorder=recorder,
        db_path=db_file,
    )
    assert auth2 is None

    conn.close()


def test_t12_8_corrupted_checkpoint_fails_closed(tmp_path):
    """8. Corrupted checkpoint in SQLite safely fails closed during deserialization."""
    db_file = str(tmp_path / "checkpoints_corrupt.db")
    conn = sqlite3.connect(db_file, check_same_thread=False)
    saver = get_sqlite_checkpointer(conn=conn)

    config = {"configurable": {"thread_id": "inv-corrupt", "checkpoint_ns": ""}}
    checkpoint = {
        "v": 1,
        "id": "chk-valid",
        "ts": "2026-11-14T12:00:00Z",
        "channel_values": {"status": "ok"},
        "channel_versions": {"status": "1"},
        "versions_seen": {},
        "pending_sends": [],
    }
    saver.put(config, checkpoint, {"source": "input", "step": 1, "writes": {}}, {})

    # Intentionally corrupt the checkpoint BLOB
    conn.execute("UPDATE checkpoints SET checkpoint = X'DEADBEEFCAFE' WHERE thread_id = 'inv-corrupt';")
    conn.commit()

    # Reading corrupted checkpoint must fail closed
    with pytest.raises(Exception):
        saver.get_tuple(config)

    conn.close()


# ══════════════════════════════════════════════════════════════════════
# TASK 1.1 CONFIGURATION HARDENING TESTS
# ══════════════════════════════════════════════════════════════════════


def test_t12_9_checkpointer_and_audit_database_path_consistency(tmp_path):
    """9. Verify checkpointer and audit system use the exact same configured SQLite database."""
    shared_db = str(tmp_path / "unified_sentinelai.db")

    # Initialize audit, consumption, and auth tables in the shared database
    ensure_consumption_table(shared_db)
    init_auth_db(shared_db)

    # Initialize SQLite checkpointer targeting the exact same database
    with patch("backend.app.graph.checkpointer.get_settings") as mock_settings:
        mock_settings.return_value.audit_db_path = shared_db
        mock_settings.return_value.checkpointer_backend = "sqlite"

        saver = get_checkpointer(backend="sqlite")
        assert isinstance(saver, SqliteSaver)

        # Record a test checkpoint
        config = {"configurable": {"thread_id": "inv-unified-path", "checkpoint_ns": ""}}
        saver.put(config, {"v": 1, "id": "chk-u1", "ts": "2026-11-14T12:00:00Z", "channel_values": {"status": "ok"}, "channel_versions": {}, "versions_seen": {}, "pending_sends": []}, {"source": "input", "step": 1, "writes": {}}, {})

        saver.conn.close()

    # Inspect unified database: verify checkpoint tables and audit tables coexist in the same SQLite file
    conn = sqlite3.connect(shared_db)
    cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;")
    tables = {r[0] for r in cursor.fetchall()}
    conn.close()

    assert "checkpoints" in tables
    assert "writes" in tables
    assert "audit_events" in tables
    assert "approval_consumption" in tables
    assert "users" in tables
    assert "sessions" in tables
    assert "investigation_approvals" in tables


def test_t12_10_shared_checkpointer_concurrent_investigation_requests(tmp_path):
    """10. Verify shared checkpointer handles concurrent investigation requests safely."""
    import concurrent.futures

    db_file = str(tmp_path / "concurrent_checkpoints.db")
    saver = get_sqlite_checkpointer(db_path=db_file)

    num_threads = 8

    def _worker(thread_idx: int) -> dict:
        th_id = f"inv-concurrent-{thread_idx}"
        cfg = {"configurable": {"thread_id": th_id, "checkpoint_ns": ""}}
        cp = {
            "v": 1,
            "id": f"chk-{thread_idx}",
            "ts": datetime.now(timezone.utc).isoformat(),
            "channel_values": {"index": thread_idx, "data": f"payload-{thread_idx}"},
            "channel_versions": {"index": str(thread_idx)},
            "versions_seen": {},
            "pending_sends": [],
        }
        meta = {"source": "test", "step": thread_idx, "writes": {}}
        saver.put(cfg, cp, meta, {})

        # Read back immediately
        tuple_res = saver.get_tuple(cfg)
        assert tuple_res is not None
        return tuple_res.checkpoint["channel_values"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=num_threads) as executor:
        futures = [executor.submit(_worker, i) for i in range(num_threads)]
        results = [f.result() for f in futures]

    for i, res in enumerate(results):
        assert res["index"] == i
        assert res["data"] == f"payload-{i}"

    saver.conn.close()


def test_t12_11_safe_connection_cleanup(tmp_path):
    """11. Verify safe connection cleanup on reset_shared_graph and close_shared_checkpointer."""
    from backend.app.graph.service import (
        close_shared_checkpointer,
        get_shared_checkpointer,
        get_shared_graph,
        reset_shared_graph,
    )

    db_file = str(tmp_path / "cleanup_test.db")
    custom_saver = get_sqlite_checkpointer(db_path=db_file)

    # Set as shared checkpointer
    reset_shared_graph(checkpointer=custom_saver)
    assert get_shared_checkpointer() is custom_saver

    # Reset graph with default memory checkpointer; previous custom_saver.conn must be safely closed
    reset_shared_graph()
    current_cp = get_shared_checkpointer()
    assert isinstance(current_cp, MemorySaver)

    # Verify custom_saver.conn was closed (attempting an operation on it raises ProgrammingError)
    with pytest.raises(sqlite3.ProgrammingError, match="Cannot operate on a closed database"):
        custom_saver.conn.execute("SELECT 1;")

    # Calling close_shared_checkpointer on MemorySaver must be a safe, idempotent no-op
    close_shared_checkpointer()
    close_shared_checkpointer()


def test_t12_12_configuration_behavior_sqlite_backend(tmp_path):
    """12. Verify configuration behavior when SQLite backend is selected."""
    from backend.app.core.config import Settings

    db_file = str(tmp_path / "config_sqlite.db")
    custom_settings = Settings(checkpointer_backend="sqlite", audit_db_path=db_file)

    with patch("backend.app.graph.checkpointer.get_settings", return_value=custom_settings):
        checkpointer = get_checkpointer()
        assert isinstance(checkpointer, SqliteSaver)
        assert checkpointer.is_setup is True
        checkpointer.conn.close()


def test_t12_13_memory_backend_backward_compatibility():
    """13. Verify default in-memory checkpointer backward compatibility."""
    from backend.app.core.config import Settings

    default_settings = Settings(checkpointer_backend="memory")

    with patch("backend.app.graph.checkpointer.get_settings", return_value=default_settings):
        checkpointer = get_checkpointer()
        assert isinstance(checkpointer, MemorySaver)

        graph = create_investigation_graph(checkpointer=checkpointer)
        config = {"configurable": {"thread_id": "inv-mem-compat"}}
        initial_state = {
            "investigation_id": "inv-mem-compat",
            "event_type": "phishing",
            "raw_payload": {"url": "http://example.com"},
        }
        with patch("backend.app.graph.nodes.response_planner.call_ollama_chat", _mock_planner_chat):
            for _ in graph.stream(initial_state, config):
                pass

        snapshot = graph.get_state(config)
        assert snapshot.next == ("approval_gate",)
        assert "response_plan" in snapshot.values
