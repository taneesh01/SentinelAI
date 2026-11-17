"""
Tests for Phase 14.3.5: Admission Control & Queue Backpressure.

Scenarios:
1. Initial capacity.
2. Four active investigations.
3. Eight queued investigations.
4. Thirteenth request rejected.
5. HTTP 429 and Retry-After header.
6. Capacity released after success.
7. Capacity released after failure.
8. Capacity released after inconclusive completion.
9. Cancellation does not leak capacity.
10. Duplicate admission does not double-count.
11. Existing investigation resume does not consume another slot.
12. FIFO ordering.
13. Concurrent admission race conditions.
14. Graceful shutdown.
15. Single-inference constraint remains intact.
16. Saturation does not bypass policy or approval checks.

Deterministic synchronization, mocked LLM and workers. No live Ollama inference.
"""
from __future__ import annotations

import asyncio
import json
import threading
import time
from typing import Any
import pytest
from starlette.testclient import TestClient

from backend.app.audit.store import create_audit_connection
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import create_session, create_user, init_auth_db
from backend.app.core.config import get_settings
from backend.app.execution.admission import (
    MAX_ACTIVE_INVESTIGATIONS,
    MAX_ADMITTED_INVESTIGATIONS,
    MAX_QUEUED_INVESTIGATIONS,
    RETRY_AFTER_SECONDS,
    SYSTEM_SATURATED_DETAIL,
    DuplicateAdmissionError,
    InvestigationAdmissionController,
    InvestigationSaturationError,
    get_admission_controller,
    reset_admission_controller,
)
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import (
    clear_execution_ownership_state,
    get_investigation_lock,
    is_shutting_down,
    set_shutting_down,
)
from backend.app.graph.service import reset_shared_graph
from backend.app.llm.queue import get_inference_gate
from backend.app.main import app
from backend.app.registry.store import init_registry_db


@pytest.fixture(autouse=True)
def clean_admission_state():
    """Ensure clean admission controller and ownership state before and after each test."""
    clear_execution_ownership_state()
    reset_admission_controller()
    yield
    clear_execution_ownership_state()
    reset_admission_controller()


@pytest.fixture
def auth_api_client(tmp_path, monkeypatch):
    """Provide authenticated TestClient with mocked planner."""
    test_db = str(tmp_path / "test_admission_api.db")
    lock_file = str(tmp_path / ".adm_server.lock")
    ensure_consumption_table(test_db)
    init_auth_db(test_db)

    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", lock_file)
    monkeypatch.setattr("backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH", test_db)
    monkeypatch.setattr("backend.app.audit.store.DEFAULT_AUDIT_DB_PATH", test_db)

    conn = create_audit_connection(test_db)
    init_registry_db(conn)
    admin_user = create_user(conn, "admin_user", "AdminPass12345!", UserRole.ADMINISTRATOR)
    admin_token = create_session(conn, admin_user.user_id, expire_seconds=3600)
    analyst_user = create_user(conn, "analyst_user", "AnalystPass12345!", UserRole.SECURITY_ANALYST)
    analyst_token = create_session(conn, analyst_user.user_id, expire_seconds=3600)
    approver_user = create_user(conn, "approver_user", "ApproverPass12345!", UserRole.SECURITY_APPROVER)
    approver_token = create_session(conn, approver_user.user_id, expire_seconds=3600)
    conn.commit()
    conn.close()

    def _mock_chat(messages, **kwargs):
        return {
            "message": {
                "role": "assistant",
                "content": json.dumps({
                    "investigation_id": "test-inv",
                    "actions": [
                        {
                            "action_type": "notify_analyst",
                            "target_namespace": "ROLE",
                            "targets": ["soc_analyst"],
                            "rationale": "Notify team",
                            "priority": "low",
                        }
                    ],
                }),
            },
            "done": True,
        }

    monkeypatch.setattr("backend.app.graph.nodes.response_planner.call_ollama_chat", _mock_chat)
    reset_shared_graph()

    client = TestClient(app)
    client.tokens = {
        "admin": admin_token,
        "analyst": analyst_token,
        "approver": approver_token,
    }
    return client


# ---------------------------------------------------------------------------
# Scenario 1: Initial capacity
# ---------------------------------------------------------------------------
def test_01_initial_capacity():
    controller = InvestigationAdmissionController()
    assert controller.active_count == 0
    assert controller.queued_count == 0
    assert controller.admitted_count == 0
    assert controller.is_saturated is False
    assert controller.can_admit("inv-1") is True
    assert controller.max_active == 4
    assert controller.max_queued == 8
    assert controller.max_admitted == 12

    stats = controller.get_stats()
    assert stats["active_count"] == 0
    assert stats["queued_count"] == 0
    assert stats["admitted_count"] == 0
    assert stats["is_saturated"] is False
    assert stats["is_shutting_down"] is False


# ---------------------------------------------------------------------------
# Scenario 2: Four active investigations
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_02_four_active_investigations():
    controller = InvestigationAdmissionController()
    entered_events = [asyncio.Event() for _ in range(4)]
    release_events = [asyncio.Event() for _ in range(4)]

    async def worker(idx: int):
        async with controller.admit(f"inv-{idx}"):
            entered_events[idx].set()
            await release_events[idx].wait()

    tasks = [asyncio.create_task(worker(i)) for i in range(4)]

    for ev in entered_events:
        await ev.wait()

    assert controller.active_count == 4
    assert controller.queued_count == 0
    assert controller.admitted_count == 4
    assert controller.is_saturated is False
    assert controller.can_admit("inv-5") is True

    for ev in release_events:
        ev.set()
    await asyncio.gather(*tasks)

    assert controller.active_count == 0
    assert controller.admitted_count == 0


# ---------------------------------------------------------------------------
# Scenario 3: Eight queued investigations
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_03_eight_queued_investigations():
    controller = InvestigationAdmissionController()
    active_entered = [asyncio.Event() for _ in range(4)]
    active_release = [asyncio.Event() for _ in range(4)]
    queued_entered = [asyncio.Event() for _ in range(8)]
    queued_release = [asyncio.Event() for _ in range(8)]

    async def active_worker(idx: int):
        async with controller.admit(f"inv-act-{idx}"):
            active_entered[idx].set()
            await active_release[idx].wait()

    async def queued_worker(idx: int):
        async with controller.admit(f"inv-que-{idx}"):
            queued_entered[idx].set()
            await queued_release[idx].wait()

    active_tasks = [asyncio.create_task(active_worker(i)) for i in range(4)]
    for ev in active_entered:
        await ev.wait()

    # Now launch 8 queued workers
    queued_tasks = [asyncio.create_task(queued_worker(i)) for i in range(8)]
    # Give event loop a cycle to schedule and queue them
    await asyncio.sleep(0.05)

    assert controller.active_count == 4
    assert controller.queued_count == 8
    assert controller.admitted_count == 12
    assert controller.is_saturated is True
    assert controller.can_admit("inv-new") is False

    # Release all
    for ev in active_release:
        ev.set()
    for ev in queued_release:
        ev.set()
    await asyncio.gather(*active_tasks, *queued_tasks)

    assert controller.active_count == 0
    assert controller.queued_count == 0
    assert controller.admitted_count == 0


# ---------------------------------------------------------------------------
# Scenario 4: Thirteenth request rejected
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_04_thirteenth_request_rejected():
    controller = InvestigationAdmissionController()
    active_entered = [asyncio.Event() for _ in range(4)]
    active_release = asyncio.Event()

    async def active_worker(idx: int):
        async with controller.admit(f"inv-act-{idx}"):
            active_entered[idx].set()
            await active_release.wait()

    async def queued_worker(idx: int):
        async with controller.admit(f"inv-que-{idx}"):
            pass

    active_tasks = [asyncio.create_task(active_worker(i)) for i in range(4)]
    for ev in active_entered:
        await ev.wait()

    queued_tasks = [asyncio.create_task(queued_worker(i)) for i in range(8)]
    await asyncio.sleep(0.05)

    assert controller.admitted_count == 12

    # Attempt 13th admission
    with pytest.raises(InvestigationSaturationError) as exc_info:
        async with controller.admit("inv-13"):
            pass

    assert exc_info.value.status_code == 429
    assert exc_info.value.headers.get("Retry-After") == "30"
    assert exc_info.value.detail == SYSTEM_SATURATED_DETAIL

    # Verify counts did not change
    assert controller.active_count == 4
    assert controller.queued_count == 8
    assert controller.admitted_count == 12

    active_release.set()
    await asyncio.gather(*active_tasks, *queued_tasks)


# ---------------------------------------------------------------------------
# Scenario 5: HTTP 429 and Retry-After header
# ---------------------------------------------------------------------------
def test_05_http_429_and_retry_after_header(auth_api_client):
    controller = get_admission_controller()
    headers = {"Authorization": f"Bearer {auth_api_client.tokens['analyst']}"}

    # Artificially occupy capacity
    with controller._lock:
        for i in range(4):
            controller._active.add(f"mock-act-{i}")
            controller._admitted.add(f"mock-act-{i}")
        for i in range(8):
            ev = asyncio.Event()
            controller._queued.append((f"mock-que-{i}", ev, None))
            controller._admitted.add(f"mock-que-{i}")

    assert controller.is_saturated is True

    # 1. Test POST /investigations
    resp1 = auth_api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://evil.com"}},
        headers=headers,
    )
    assert resp1.status_code == 429
    assert resp1.headers.get("Retry-After") == "30"
    assert resp1.json()["detail"] == SYSTEM_SATURATED_DETAIL

    # 2. Test POST /ingest/dispatch
    resp2 = auth_api_client.post(
        "/ingest/dispatch",
        json={
            "category": "phishing",
            "evidence_source": "pasted_text",
            "observables": {"indicators": ["http://evil.com"], "urls": ["http://evil.com"]},
            "context": {},
        },
        headers=headers,
    )
    assert resp2.status_code == 429
    assert resp2.headers.get("Retry-After") == "30"
    assert resp2.json()["detail"] == SYSTEM_SATURATED_DETAIL


# ---------------------------------------------------------------------------
# Scenario 6: Capacity released after success
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_06_capacity_released_after_success():
    controller = InvestigationAdmissionController()
    release_active_0 = asyncio.Event()
    active_entered = [asyncio.Event() for _ in range(4)]
    queued_promoted = asyncio.Event()
    release_promoted = asyncio.Event()

    async def worker_act(idx: int):
        async with controller.admit(f"inv-act-{idx}"):
            active_entered[idx].set()
            if idx == 0:
                await release_active_0.wait()
            else:
                await asyncio.sleep(0.5)

    async def worker_que():
        async with controller.admit("inv-promoted"):
            queued_promoted.set()
            await release_promoted.wait()

    tasks = [asyncio.create_task(worker_act(i)) for i in range(4)]
    for ev in active_entered:
        await ev.wait()

    q_task = asyncio.create_task(worker_que())
    await asyncio.sleep(0.02)
    assert controller.queued_count == 1
    assert controller.admitted_count == 5

    # Release worker 0 successfully
    release_active_0.set()
    await queued_promoted.wait()

    assert controller.is_admitted("inv-promoted") is True
    assert controller.queued_count == 0

    release_promoted.set()
    await asyncio.gather(*tasks, q_task)
    assert controller.admitted_count == 0


# ---------------------------------------------------------------------------
# Scenario 7: Capacity released after failure
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_07_capacity_released_after_failure():
    controller = InvestigationAdmissionController()
    fail_event = asyncio.Event()
    active_entered = [asyncio.Event() for _ in range(4)]
    queued_promoted = asyncio.Event()

    async def failing_worker():
        async with controller.admit("inv-fail"):
            active_entered[0].set()
            await fail_event.wait()
            raise RuntimeError("CRASH_IN_WORKER")

    async def normal_worker(idx: int):
        async with controller.admit(f"inv-act-{idx}"):
            active_entered[idx].set()
            await asyncio.sleep(0.5)

    async def queued_worker():
        async with controller.admit("inv-queued-promoted"):
            queued_promoted.set()

    tasks = [
        asyncio.create_task(failing_worker()),
        asyncio.create_task(normal_worker(1)),
        asyncio.create_task(normal_worker(2)),
        asyncio.create_task(normal_worker(3)),
    ]
    for ev in active_entered:
        await ev.wait()

    q_task = asyncio.create_task(queued_worker())
    await asyncio.sleep(0.02)
    assert controller.queued_count == 1

    # Trigger failure
    fail_event.set()
    with pytest.raises(RuntimeError, match="CRASH_IN_WORKER"):
        await tasks[0]

    # Queued worker should be promoted despite failure in previous worker
    await queued_promoted.wait()
    assert controller.queued_count == 0

    await asyncio.gather(*tasks[1:], q_task)
    assert controller.admitted_count == 0


# ---------------------------------------------------------------------------
# Scenario 8: Capacity released after inconclusive completion
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_08_capacity_released_after_inconclusive():
    controller = InvestigationAdmissionController()
    finish_event = asyncio.Event()
    entered_event = asyncio.Event()

    async def inconclusive_worker():
        async with controller.admit("inv-inconclusive"):
            entered_event.set()
            await finish_event.wait()
            # Simulation of inconclusive outcome
            return {"status": "inconclusive", "risk_level": "unassessed"}

    task = asyncio.create_task(inconclusive_worker())
    await entered_event.wait()
    assert controller.active_count == 1

    finish_event.set()
    res = await task
    assert res["status"] == "inconclusive"

    assert controller.active_count == 0
    assert controller.admitted_count == 0


# ---------------------------------------------------------------------------
# Scenario 9: Cancellation does not leak capacity
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_09_cancellation_does_not_leak_capacity():
    controller = InvestigationAdmissionController()
    active_entered = [asyncio.Event() for _ in range(4)]
    active_release = asyncio.Event()

    async def active_worker(idx: int):
        async with controller.admit(f"inv-act-{idx}"):
            active_entered[idx].set()
            await active_release.wait()

    active_tasks = [asyncio.create_task(active_worker(i)) for i in range(4)]
    for ev in active_entered:
        await ev.wait()

    # Create a queued worker that will be cancelled while waiting
    async def queued_worker():
        async with controller.admit("inv-will-cancel"):
            pass

    q_task = asyncio.create_task(queued_worker())
    await asyncio.sleep(0.02)

    assert controller.queued_count == 1
    assert controller.admitted_count == 5

    # Cancel the queued task
    q_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await q_task

    # Verify cancellation cleanly removed it without leaking
    assert controller.queued_count == 0
    assert controller.admitted_count == 4
    assert controller.is_admitted("inv-will-cancel") is False

    active_release.set()
    await asyncio.gather(*active_tasks)
    assert controller.admitted_count == 0


# ---------------------------------------------------------------------------
# Scenario 10: Duplicate admission does not double-count
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_10_duplicate_admission_does_not_double_count():
    controller = InvestigationAdmissionController()
    entered = asyncio.Event()
    release = asyncio.Event()

    async def initial_worker():
        async with controller.admit("inv-dup"):
            entered.set()
            await release.wait()

    task = asyncio.create_task(initial_worker())
    await entered.wait()

    assert controller.admitted_count == 1

    # Attempt duplicate admission with exact same ID
    with pytest.raises(DuplicateAdmissionError):
        async with controller.admit("inv-dup"):
            pass

    # Total admitted count MUST remain 1, not double-counted to 2
    assert controller.admitted_count == 1

    release.set()
    await task
    assert controller.admitted_count == 0


# ---------------------------------------------------------------------------
# Scenario 11: Existing investigation resume does not consume another slot
# ---------------------------------------------------------------------------
def test_11_existing_investigation_resume_does_not_consume_slot(auth_api_client, monkeypatch):
    controller = get_admission_controller()
    headers_analyst = {"Authorization": f"Bearer {auth_api_client.tokens['analyst']}"}
    headers_approver = {"Authorization": f"Bearer {auth_api_client.tokens['approver']}"}

    # Artificially saturate admission controller
    with controller._lock:
        for i in range(4):
            controller._active.add(f"sat-act-{i}")
            controller._admitted.add(f"sat-act-{i}")
        for i in range(8):
            ev = asyncio.Event()
            controller._queued.append((f"sat-que-{i}", ev, None))
            controller._admitted.add(f"sat-que-{i}")

    assert controller.is_saturated is True

    # 1. Verify read endpoint GET /investigations is NOT blocked
    resp_list = auth_api_client.get("/investigations", headers=headers_analyst)
    assert resp_list.status_code == 200

    # 2. Mock resume worker to verify POST /investigations/{id}/approve is NOT blocked
    def _mock_sync_resume(inv_id, approval_input, db_path):
        from backend.app.execution.ownership import register_worker_done
        try:
            return {
                "investigation_id": inv_id,
                "status": "COMPLETED",
                "decision": approval_input.decision,
                "approval_id": "appr-123",
                "execution_result": {"status": "SUCCESS"},
            }
        finally:
            register_worker_done(inv_id)

    monkeypatch.setattr("backend.app.api.approvals._sync_resume_graph_worker", _mock_sync_resume)

    resp_appr = auth_api_client.post(
        "/investigations/inv-paused-1/approve",
        json={
            "decision": "APPROVED",
            "plan_id": "plan-1",
            "content_hash": "hash-1",
            "reviewer_comment": "Proceeding under saturation test",
        },
        headers=headers_approver,
    )
    # Resume should succeed and NOT be rejected with 429
    assert resp_appr.status_code == 200
    assert resp_appr.json()["status"] == "COMPLETED"

    # Admission count should remain exactly 12 (not incremented)
    assert controller.admitted_count == 12


# ---------------------------------------------------------------------------
# Scenario 12: FIFO ordering
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_12_fifo_ordering():
    controller = InvestigationAdmissionController()
    active_entered = [asyncio.Event() for _ in range(4)]
    active_release = [asyncio.Event() for _ in range(4)]
    activation_order: list[str] = []

    q_names = ["inv-first", "inv-second", "inv-third"]
    q_releases: dict[str, asyncio.Event] = {name: asyncio.Event() for name in q_names}

    async def active_worker(idx: int):
        async with controller.admit(f"inv-act-{idx}"):
            active_entered[idx].set()
            await active_release[idx].wait()

    async def queued_worker(name: str):
        async with controller.admit(name):
            activation_order.append(name)
            await q_releases[name].wait()

    active_tasks = [asyncio.create_task(active_worker(i)) for i in range(4)]
    for ev in active_entered:
        await ev.wait()

    # Queue 3 investigations in exact sequence
    q_tasks = [asyncio.create_task(queued_worker(name)) for name in q_names]
    await asyncio.sleep(0.05)

    assert controller.queued_count == 3

    # Release active worker 0: only inv-first should be promoted
    active_release[0].set()
    await asyncio.sleep(0.05)
    assert activation_order == ["inv-first"]

    # Release inv-first: inv-second should now be promoted
    q_releases["inv-first"].set()
    await asyncio.sleep(0.05)
    assert activation_order == ["inv-first", "inv-second"]

    # Release inv-second: inv-third should now be promoted
    q_releases["inv-second"].set()
    await asyncio.sleep(0.05)
    assert activation_order == ["inv-first", "inv-second", "inv-third"]

    # Release remaining active workers and inv-third
    q_releases["inv-third"].set()
    for i in range(1, 4):
        active_release[i].set()

    await asyncio.gather(*active_tasks, *q_tasks)
    assert controller.admitted_count == 0


# ---------------------------------------------------------------------------
# Scenario 13: Concurrent admission race conditions
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_13_concurrent_admission_race_conditions():
    controller = InvestigationAdmissionController()
    admitted_results: list[str] = []
    rejected_results: list[Exception] = []
    release_all = asyncio.Event()

    async def attempt_admission(idx: int):
        try:
            async with controller.admit(f"inv-race-{idx}"):
                admitted_results.append(f"inv-race-{idx}")
                await release_all.wait()
        except Exception as e:
            rejected_results.append(e)

    # Launch 30 concurrent admission attempts simultaneously
    tasks = [asyncio.create_task(attempt_admission(i)) for i in range(30)]
    await asyncio.sleep(0.1)

    # Total admitted must strictly cap at 12
    assert controller.admitted_count == 12
    assert controller.active_count == 4
    assert controller.queued_count == 8

    # Exactly 18 must have been rejected
    assert len(rejected_results) == 18
    for exc in rejected_results:
        assert isinstance(exc, InvestigationSaturationError)
        assert exc.status_code == 429

    release_all.set()
    await asyncio.gather(*tasks)
    assert controller.admitted_count == 0


# ---------------------------------------------------------------------------
# Scenario 14: Graceful shutdown
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_14_graceful_shutdown():
    controller = InvestigationAdmissionController()
    active_entered = [asyncio.Event() for _ in range(4)]
    active_release = asyncio.Event()
    queued_errors: list[Exception] = []

    async def active_worker(idx: int):
        async with controller.admit(f"inv-act-{idx}"):
            active_entered[idx].set()
            await active_release.wait()

    async def queued_worker(idx: int):
        try:
            async with controller.admit(f"inv-que-{idx}"):
                pass
        except Exception as e:
            queued_errors.append(e)

    active_tasks = [asyncio.create_task(active_worker(i)) for i in range(4)]
    for ev in active_entered:
        await ev.wait()

    queued_tasks = [asyncio.create_task(queued_worker(i)) for i in range(4)]
    await asyncio.sleep(0.05)
    assert controller.queued_count == 4

    # Trigger shutdown on admission controller
    controller.shutdown()
    await asyncio.gather(*queued_tasks)

    # All queued investigations should have been unblocked with 503
    assert len(queued_errors) == 4
    for exc in queued_errors:
        assert exc.status_code == 503
        assert "SERVER_SHUTTING_DOWN" in exc.detail

    # New attempts during shutdown must be rejected with 503
    with pytest.raises(Exception) as exc_info:
        async with controller.admit("inv-new-after-shutdown"):
            pass
    assert exc_info.value.status_code == 503

    # Active investigations drain cleanly
    active_release.set()
    await asyncio.gather(*active_tasks)
    assert controller.admitted_count == 0


# ---------------------------------------------------------------------------
# Scenario 15: Single-inference constraint remains intact
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_15_single_inference_constraint_remains_intact():
    controller = InvestigationAdmissionController()
    gate = get_inference_gate()

    concurrent_inference_count = 0
    max_observed_concurrency = 0
    concurrency_lock = threading.Lock()

    def mock_ollama_inference(duration: float = 0.05):
        nonlocal concurrent_inference_count, max_observed_concurrency
        with gate.acquire(caller="test_inference"):
            with concurrency_lock:
                concurrent_inference_count += 1
                if concurrent_inference_count > max_observed_concurrency:
                    max_observed_concurrency = concurrent_inference_count

            time.sleep(duration)

            with concurrency_lock:
                concurrent_inference_count -= 1

    async def investigation_worker(idx: int):
        async with controller.admit(f"inv-inf-{idx}"):
            # Each active investigation runs 2 sequential inference calls
            await asyncio.to_thread(mock_ollama_inference, 0.04)
            await asyncio.to_thread(mock_ollama_inference, 0.04)

    # 4 active investigations running simultaneously
    tasks = [asyncio.create_task(investigation_worker(i)) for i in range(4)]
    await asyncio.gather(*tasks)

    # Concurrency must strictly never have exceeded 1
    assert max_observed_concurrency == 1
    assert concurrent_inference_count == 0


# ---------------------------------------------------------------------------
# Scenario 16: Saturation does not bypass policy or approval checks
# ---------------------------------------------------------------------------
def test_16_saturation_does_not_bypass_policy_or_approval_checks(auth_api_client):
    controller = get_admission_controller()
    headers_analyst = {"Authorization": f"Bearer {auth_api_client.tokens['analyst']}"}

    # 1. Unauthenticated request must still be rejected with 401, not 429 or bypass
    resp_unauth = auth_api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {}},
    )
    assert resp_unauth.status_code == 401

    # 2. Saturate system
    with controller._lock:
        for i in range(4):
            controller._active.add(f"sat-{i}")
            controller._admitted.add(f"sat-{i}")
        for i in range(8):
            ev = asyncio.Event()
            controller._queued.append((f"sat-q-{i}", ev, None))
            controller._admitted.add(f"sat-q-{i}")

    # 3. Saturated request fails closed with 429
    resp_sat = auth_api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {}},
        headers=headers_analyst,
    )
    assert resp_sat.status_code == 429
    assert resp_sat.headers.get("Retry-After") == "30"

    # 4. Verify unauthorized role (e.g. approver cannot create investigation) gets 403, not bypass
    headers_approver = {"Authorization": f"Bearer {auth_api_client.tokens['approver']}"}
    resp_forbidden = auth_api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {}},
        headers=headers_approver,
    )
    assert resp_forbidden.status_code == 403
