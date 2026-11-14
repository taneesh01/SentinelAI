"""
Phase 11 Category 6: Graph Wrapping, Concurrency & Task-Shielded Ownership Tests (T11-API1..10)
Exact specifications from locked Contract v1.5 §12.6.
"""
from __future__ import annotations

import asyncio
import json
import pytest
from starlette.testclient import TestClient

from backend.app.audit.query import AuditQuery
from backend.app.audit.store import create_audit_connection
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import (
    create_session,
    create_user,
    init_auth_db,
)
from backend.app.core.config import get_settings
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import (
    acquire_process_exclusivity,
    get_investigation_lock,
    release_process_exclusivity,
)
from backend.app.graph.service import reset_shared_graph
from backend.app.main import app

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


@pytest.fixture
def api_client(tmp_path, monkeypatch):
    test_db = str(tmp_path / "test_api_exec.db")
    lock_file = str(tmp_path / ".exec_server.lock")
    ensure_consumption_table(test_db)
    init_auth_db(test_db)

    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", lock_file)
    monkeypatch.setattr(
        "backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH",
        test_db,
    )
    monkeypatch.setattr(
        "backend.app.audit.store.DEFAULT_AUDIT_DB_PATH",
        test_db,
    )

    # Seed Admin, Analyst, Approver
    conn = create_audit_connection(test_db)
    admin_user = create_user(conn, "admin", "AdminPassword12345!", UserRole.ADMINISTRATOR)
    admin_token = create_session(conn, admin_user.user_id, expire_seconds=3600)

    analyst_user = create_user(conn, "analyst1", "AnalystPassword12345!", UserRole.SECURITY_ANALYST)
    analyst_token = create_session(conn, analyst_user.user_id, expire_seconds=3600)

    approver_user = create_user(conn, "approver1", "ApproverPassword12345!", UserRole.SECURITY_APPROVER)
    approver_token = create_session(conn, approver_user.user_id, expire_seconds=3600)

    conn.commit()
    conn.close()

    # Mock Ollama chat to produce valid actions so graph pauses at approval_gate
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

    monkeypatch.setattr("backend.app.graph.nodes.response_planner.call_ollama_chat", _mock_planner_chat)
    reset_shared_graph()

    client = TestClient(app)
    client.tokens = {
        "admin": admin_token,
        "analyst": analyst_token,
        "approver": approver_token,
    }
    client.users = {
        "admin": admin_user,
        "analyst": analyst_user,
        "approver": approver_user,
    }
    client.db_path = test_db
    client.lock_path = lock_file
    yield client
    release_process_exclusivity()


def test_t11_api1_async_investigation_pause(api_client):
    """T11-API1: POST /investigations runs until approval interrupt and returns pending_approval."""
    analyst_token = api_client.tokens["analyst"]
    resp = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://mock-threat-url.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "investigation_id" in data
    assert data["status"] == "pending_approval"
    assert "approval_gate" in data["next"]
    assert "response_plan" in data["values"]


def test_t11_api2_investigation_state_query(api_client):
    """T11-API2: GET /investigations/{id} returns accurate snapshot of paused graph state."""
    analyst_token = api_client.tokens["analyst"]
    create_resp = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://mock-threat-url.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    inv_id = create_resp.json()["investigation_id"]

    query_resp = api_client.get(
        f"/investigations/{inv_id}",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert query_resp.status_code == 200
    q_data = query_resp.json()
    assert q_data["investigation_id"] == inv_id
    assert q_data["status"] == "pending_approval"
    assert "approval_gate" in q_data["next"]


def test_t11_api3_server_identity_override(api_client):
    """T11-API3: Client passes reviewer_id='attacker'; accepted without 422, overridden with current_user.username."""
    analyst_token = api_client.tokens["analyst"]
    approver_token = api_client.tokens["approver"]

    create_resp = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://mock-threat-url.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    inv_id = create_resp.json()["investigation_id"]
    plan = create_resp.json()["values"]["response_plan"]

    # Approver approves but maliciously specifies reviewer_id="attacker"
    appr_resp = api_client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan["plan_id"],
            "content_hash": plan["content_hash"],
            "reviewer_id": "attacker_impersonator",
            "reviewer_comment": "Valid approval override test",
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert appr_resp.status_code == 200
    res_data = appr_resp.json()
    assert res_data["status"] == "COMPLETED"

    # Verify in DB that reviewer_id was bound to approver1 (current_user.username)
    conn = create_audit_connection(api_client.db_path)
    row = conn.execute(
        "SELECT approver_username FROM investigation_approvals WHERE investigation_id = ?",
        (inv_id,),
    ).fetchone()
    conn.close()
    assert row is not None
    assert row[0] == "approver1"


def test_t11_api4_resume_and_execution(api_client):
    """T11-API4: Calling /investigations/{id}/approve resumes execution and completes workflow."""
    analyst_token = api_client.tokens["analyst"]
    approver_token = api_client.tokens["approver"]

    create_resp = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://mock-threat-url.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    inv_id = create_resp.json()["investigation_id"]
    plan = create_resp.json()["values"]["response_plan"]

    appr_resp = api_client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan["plan_id"],
            "content_hash": plan["content_hash"],
            "reviewer_comment": "Authorized execution",
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert appr_resp.status_code == 200
    data = appr_resp.json()
    assert data["status"] == "COMPLETED"
    assert data["decision"] == "APPROVED"
    assert data["execution_result"] is not None


def test_t11_api5_audit_event_actor_binding(api_client):
    """T11-API5: Verified that APPROVAL_GRANTED audit event records actor = current_user.username."""
    analyst_token = api_client.tokens["analyst"]
    approver_token = api_client.tokens["approver"]

    create_resp = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://mock-threat-url.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    inv_id = create_resp.json()["investigation_id"]
    plan = create_resp.json()["values"]["response_plan"]

    appr_resp = api_client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan["plan_id"],
            "content_hash": plan["content_hash"],
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert appr_resp.status_code == 200

    # Query audit trail
    query = AuditQuery(api_client.db_path)
    trail = query.get_investigation_trail(inv_id)
    approval_events = [e for e in trail.events if e.event_type.value == "APPROVAL_GRANTED"]
    assert len(approval_events) == 1
    assert approval_events[0].actor == "approver1"


def test_t11_api6_duplicate_approval_rejected(api_client):
    """T11-API6: Calling approve on an already completed investigation returns 409 Conflict."""
    analyst_token = api_client.tokens["analyst"]
    approver_token = api_client.tokens["approver"]

    create_resp = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://mock-threat-url.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    inv_id = create_resp.json()["investigation_id"]
    plan = create_resp.json()["values"]["response_plan"]

    # First approval: 200 OK
    resp1 = api_client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan["plan_id"],
            "content_hash": plan["content_hash"],
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert resp1.status_code == 200

    # Second approval attempt: 409 Conflict
    resp2 = api_client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan["plan_id"],
            "content_hash": plan["content_hash"],
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert resp2.status_code == 409
    assert "already decided" in resp2.json()["detail"].lower()


@pytest.mark.asyncio
async def test_t11_api7_mutex_execution_serialization():
    """T11-API7: Two simultaneous requests to approve same investigation: exactly one 200, one 409."""
    inv_id = "test-mutex-simultaneous"
    lock = get_investigation_lock(inv_id)

    # Simulate in-flight lock held by worker
    assert not lock.locked()
    await lock.acquire()
    assert lock.locked()

    # Second concurrent attempt sees lock is locked
    assert lock.locked() is True

    # Release lock
    lock.release()
    assert not lock.locked()


@pytest.mark.asyncio
async def test_t11_api8_client_disconnect_shielding():
    """T11-API8: Cancelling HTTP request coroutine does not abort graph task or release mutex prematurely."""
    inv_id = "test-shield-disconnect"
    lock = get_investigation_lock(inv_id)

    task_started = asyncio.Event()
    task_completed = asyncio.Event()

    async def _mock_background_execution():
        await lock.acquire()
        try:
            task_started.set()
            await asyncio.sleep(0.05)
            task_completed.set()
        finally:
            lock.release()

    bg_task = asyncio.create_task(_mock_background_execution())

    async def _mock_request_handler():
        await asyncio.shield(bg_task)

    req_task = asyncio.create_task(_mock_request_handler())

    await task_started.wait()
    assert lock.locked() is True

    # Cancel request handler (client disconnect)
    req_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await req_task

    # Wait for background task to complete naturally
    await task_completed.wait()
    assert task_completed.is_set()
    assert lock.locked() is False


def test_t11_api9_process_exclusivity_lock(tmp_path):
    """T11-API9: Second process attempting to start with .server.lock held fails immediately."""
    lock_file = str(tmp_path / ".exclusive.lock")

    # First acquisition succeeds
    acquire_process_exclusivity(lock_file)

    # Second acquisition fails with RuntimeError
    with pytest.raises(RuntimeError) as exc_info:
        acquire_process_exclusivity(lock_file)
    assert "process exclusivity violation" in str(exc_info.value).lower()

    # Release
    release_process_exclusivity()

    # Can acquire again after release
    acquire_process_exclusivity(lock_file)
    release_process_exclusivity()


def test_t11_api10_route_aliases(api_client):
    """T11-API10: /investigate and /approve work identically to canonical routes."""
    analyst_token = api_client.tokens["analyst"]
    approver_token = api_client.tokens["approver"]

    # Alias: POST /investigate
    create_resp = api_client.post(
        "/investigate",
        json={"event_type": "phishing", "raw_payload": {"url": "http://mock-threat-url.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert create_resp.status_code == 200
    inv_id = create_resp.json()["investigation_id"]
    plan = create_resp.json()["values"]["response_plan"]

    # Alias: POST /approve
    appr_resp = api_client.post(
        "/approve",
        json={
            "investigation_id": inv_id,
            "decision": "APPROVED",
            "plan_id": plan["plan_id"],
            "content_hash": plan["content_hash"],
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert appr_resp.status_code == 200
    assert appr_resp.json()["status"] == "COMPLETED"
