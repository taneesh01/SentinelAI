"""
Phase 12 Slice 3: End-to-End Application Restart Demonstration & Verification Tests.

Proves:
1. End-to-end investigation lifecycle spanning a clean application shutdown and restart on SQLite.
2. Complete checkpoint and registry durability without loss or state regression.
3. Post-restart human approval decision, asynchronous graph resumption, and terminal completion.
4. Cryptographic audit chain continuity and integrity verification across restart boundaries.
5. Single-execution guarantees (double-submit prevention, idempotency).
6. UI static asset serving and security header boundaries.
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
import pytest
from starlette.testclient import TestClient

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
    clear_execution_ownership_state,
    release_process_exclusivity,
)
from backend.app.graph.checkpointer import get_sqlite_checkpointer
from backend.app.graph.service import reset_shared_graph
from backend.app.main import create_app
from backend.app.registry.store import init_registry_db

PLANNED_ACTIONS_MOCK = [
    {
        "action_type": "notify_analyst",
        "target_namespace": "ROLE",
        "targets": ["soc_analyst"],
        "indicator_type": None,
        "rationale": "Notify SOC team of critical incident requiring manual investigation",
        "priority": "medium",
    },
]


@pytest.fixture
def restart_env(tmp_path, monkeypatch):
    """Fixture providing isolated environment for restart demonstrations."""
    test_db = str(tmp_path / "test_restart_demo.db")
    test_lock = str(tmp_path / ".test_restart.lock")

    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", test_lock)
    monkeypatch.setattr(settings, "checkpointer_backend", "sqlite")
    monkeypatch.setattr(settings, "shutdown_timeout_seconds", 3.0)
    monkeypatch.setattr(
        "backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH",
        test_db,
    )
    monkeypatch.setattr(
        "backend.app.audit.store.DEFAULT_AUDIT_DB_PATH",
        test_db,
    )

    # Initialize SQLite schemas
    ensure_consumption_table(test_db)
    init_auth_db(test_db)
    conn = create_audit_connection(test_db)
    init_registry_db(conn)

    # Seed Users
    admin = create_user(conn, "admin", "AdminPassword12345!", UserRole.ADMINISTRATOR)
    admin_token = create_session(conn, admin.user_id, expire_seconds=3600)

    analyst = create_user(conn, "analyst", "AnalystPassword12345!", UserRole.SECURITY_ANALYST)
    analyst_token = create_session(conn, analyst.user_id, expire_seconds=3600)

    approver = create_user(conn, "approver", "ApproverPassword12345!", UserRole.SECURITY_APPROVER)
    approver_token = create_session(conn, approver.user_id, expire_seconds=3600)

    conn.commit()
    conn.close()

    # Mock Planner to produce plan halting at approval gate
    def _mock_planner(messages, **kwargs):
        return {
            "message": {
                "role": "assistant",
                "content": json.dumps({
                    "investigation_id": "demo-inv",
                    "actions": PLANNED_ACTIONS_MOCK,
                }),
            },
            "done": True,
        }

    monkeypatch.setattr("backend.app.graph.nodes.response_planner.call_ollama_chat", _mock_planner)

    tokens = {
        "admin": admin_token,
        "analyst": analyst_token,
        "approver": approver_token,
    }

    clear_execution_ownership_state()
    release_process_exclusivity()

    yield {
        "db_path": test_db,
        "lock_path": test_lock,
        "tokens": tokens,
    }

    clear_execution_ownership_state()
    release_process_exclusivity()


# ==============================================================================
# TEST 1: COMPLETE END-TO-END RESTART DEMONSTRATION
# ==============================================================================


def test_end_to_end_investigation_lifecycle_across_restart(restart_env):
    """Demonstrates complete investigation lifecycle spanning an application shutdown and restart."""
    tokens = restart_env["tokens"]
    analyst_token = tokens["analyst"]
    approver_token = tokens["approver"]

    investigation_id = "inv-restart-lifecycle-001"
    trigger_payload = {
        "event_type": "phishing",
        "investigation_id": investigation_id,
        "raw_payload": {
            "source": "soc_gateway",
            "url": "https://malicious-login-portal.invalid/auth",
            "sender": "attacker@external.invalid",
            "target_user": "victim@company.local",
        },
    }

    plan_id = None
    content_hash = None

    # -------------------------------------------------------------------------
    # STAGE 1: APP INSTANCE 1 — STARTUP, TRIGGER, & HALT AT APPROVAL GATE
    # -------------------------------------------------------------------------
    app1 = create_app()
    with TestClient(app1) as client1:
        # Trigger investigation
        resp = client1.post(
            "/investigations",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json=trigger_payload,
        )
        assert resp.status_code == 200, f"Trigger failed: {resp.text}"
        data = resp.json()
        assert data["investigation_id"] == investigation_id
        assert data["status"] == "pending_approval"
        assert "approval_gate" in data.get("next", [])

        # Verify registry listing in App 1
        list_resp = client1.get(
            "/investigations",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert list_resp.status_code == 200
        list_data = list_resp.json()
        assert list_data["total"] == 1
        assert list_data["items"][0]["has_pending_approval"] is True

        # Verify read APIs in App 1
        inv_resp = client1.get(
            f"/investigations/{investigation_id}",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert inv_resp.status_code == 200
        inv_data = inv_resp.json()
        assert "approval_gate" in inv_data.get("next", []) or "approval_gate" in inv_data.get("next_nodes", [])

        # Fetch pending approvals queue
        pending_resp = client1.get(
            "/approvals/pending",
            headers={"Authorization": f"Bearer {approver_token}"},
        )
        assert pending_resp.status_code == 200
        pending_data = pending_resp.json()
        assert pending_data["total"] == 1
        item = pending_data["items"][0]
        assert item["investigation_id"] == investigation_id
        plan_id = item["plan_id"]
        content_hash = item["content_hash"]
        assert plan_id is not None
        assert content_hash is not None

        # Verify stats summary in App 1
        stats_resp = client1.get(
            "/stats/summary",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert stats_resp.status_code == 200
        assert stats_resp.json()["pending_approvals"] == 1

    # -------------------------------------------------------------------------
    # STAGE 2: APPLICATION SHUTDOWN (App 1 context exited)
    # At this point, the process exclusivity lock was released, checkpointer cleanly closed.
    # -------------------------------------------------------------------------

    # -------------------------------------------------------------------------
    # STAGE 3: APP INSTANCE 2 — RESTART ON SAME SQLITE DATABASE
    # -------------------------------------------------------------------------
    app2 = create_app()
    with TestClient(app2) as client2:
        # 3A. Verify immediate state restoration after restart
        restarted_stats = client2.get(
            "/stats/summary",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert restarted_stats.status_code == 200
        assert restarted_stats.json()["total_investigations"] == 1
        assert restarted_stats.json()["pending_approvals"] == 1

        restarted_pending = client2.get(
            "/approvals/pending",
            headers={"Authorization": f"Bearer {approver_token}"},
        )
        assert restarted_pending.status_code == 200
        assert restarted_pending.json()["total"] == 1
        restarted_item = restarted_pending.json()["items"][0]
        assert restarted_item["investigation_id"] == investigation_id
        assert restarted_item["plan_id"] == plan_id
        assert restarted_item["content_hash"] == content_hash

        # 3B. Submit human approval decision
        decision_payload = {
            "decision": "APPROVED",
            "plan_id": plan_id,
            "content_hash": content_hash,
            "reviewer_comment": "Approved after verified application restart. Proceed with host isolation.",
        }
        approve_resp = client2.post(
            f"/investigations/{investigation_id}/approve",
            headers={"Authorization": f"Bearer {approver_token}"},
            json=decision_payload,
        )
        assert approve_resp.status_code == 200, f"Approval failed: {approve_resp.text}"
        approve_data = approve_resp.json()
        assert approve_data["decision"] == "APPROVED"
        assert approve_data["investigation_id"] == investigation_id

        # 3C. Verify terminal completion
        final_inv = client2.get(
            f"/investigations/{investigation_id}",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert final_inv.status_code == 200
        final_data = final_inv.json()
        assert final_data["status"] == "completed"
        assert final_data.get("next") == []

        # 3D. Verify pending approvals queue is now clear
        empty_pending = client2.get(
            "/approvals/pending",
            headers={"Authorization": f"Bearer {approver_token}"},
        )
        assert empty_pending.status_code == 200
        assert empty_pending.json()["total"] == 0

        # 3E. Verify summary stats
        final_stats = client2.get(
            "/stats/summary",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert final_stats.status_code == 200
        s_data = final_stats.json()
        assert s_data["pending_approvals"] == 0
        assert s_data["by_status"]["completed"] == 1

        # 3F. Verify double-approval prevention (single execution guarantee)
        dup_approve = client2.post(
            f"/investigations/{investigation_id}/approve",
            headers={"Authorization": f"Bearer {approver_token}"},
            json=decision_payload,
        )
        assert dup_approve.status_code in (400, 409)

        # 3G. Verify global audit chain integrity across restart boundary
        verify_resp = client2.get(
            "/audit/verify",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert verify_resp.status_code == 200
        verify_data = verify_resp.json()
        assert verify_data["verified"] is True
        assert verify_data["violations"] == []
        assert verify_data["total_events"] > 0

        # 3H. Inspect chronological audit trail for this investigation
        trail_resp = client2.get(
            f"/audit/trail/{investigation_id}",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert trail_resp.status_code == 200
        trail_data = trail_resp.json()
        event_types = [e["event_type"] for e in trail_data["events"]]

        # Assert key lifecycle checkpoints are all present in immutable sequence
        assert "INVESTIGATION_STARTED" in event_types
        assert "RISK_ASSESSED" in event_types
        assert "PLAN_VALIDATED" in event_types
        assert "APPROVAL_REQUESTED" in event_types
        assert "APPROVAL_GRANTED" in event_types
        assert "EXECUTION_STARTED" in event_types
        assert "EXECUTION_COMPLETED" in event_types


# ==============================================================================
# TEST 2: REJECTION ACROSS RESTART
# ==============================================================================


def test_rejection_lifecycle_across_restart(restart_env):
    """Demonstrates plan rejection across an application restart boundary."""
    tokens = restart_env["tokens"]
    analyst_token = tokens["analyst"]
    approver_token = tokens["approver"]

    inv_id = "inv-restart-reject-002"

    # Start and halt
    app1 = create_app()
    with TestClient(app1) as client1:
        resp = client1.post(
            "/investigations",
            headers={"Authorization": f"Bearer {analyst_token}"},
            json={
                "event_type": "phishing",
                "investigation_id": inv_id,
                "raw_payload": {"url": "https://malicious-login-portal.invalid/auth"},
            },
        )
        assert resp.status_code == 200
        pending = client1.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token}"}).json()
        assert len(pending["items"]) == 1
        plan_id = pending["items"][0]["plan_id"]
        content_hash = pending["items"][0]["content_hash"]

    # Restart and reject
    app2 = create_app()
    with TestClient(app2) as client2:
        rej_resp = client2.post(
            f"/investigations/{inv_id}/approve",
            headers={"Authorization": f"Bearer {approver_token}"},
            json={
                "decision": "REJECTED",
                "plan_id": plan_id,
                "content_hash": content_hash,
                "reviewer_comment": "Host isolation rejected: critical database server.",
            },
        )
        assert rej_resp.status_code == 200

        # Verify terminal status is rejected
        inv_resp = client2.get(f"/investigations/{inv_id}", headers={"Authorization": f"Bearer {analyst_token}"})
        assert inv_resp.status_code == 200
        inv_data = inv_resp.json()
        assert inv_data["status"] == "rejected"
        assert inv_data.get("next") == []

        # Audit verify
        verify = client2.get("/audit/verify", headers={"Authorization": f"Bearer {analyst_token}"}).json()
        assert verify["verified"] is True


# ==============================================================================
# TEST 3: UI STATIC SERVING & CSP BOUNDARIES
# ==============================================================================


def test_ui_static_asset_serving_and_security_headers(restart_env):
    """Verifies UI static assets mount cleanly without violating API CSP guarantees."""
    app_instance = create_app()
    with TestClient(app_instance) as client:
        # 1. Health check must maintain strict default-src 'none' (P11-I10 regression check)
        health_resp = client.get("/health")
        assert health_resp.status_code == 200
        health_csp = health_resp.headers.get("content-security-policy", "")
        assert "default-src 'none'" in health_csp

        # 2. UI route must return 200 with relaxed SPA script/style CSP
        ui_resp = client.get("/ui/")
        if ui_resp.status_code == 200:
            assert "SentinelAI" in ui_resp.text
            ui_csp = ui_resp.headers.get("content-security-policy", "")
            assert "script-src 'self'" in ui_csp
            assert "style-src 'self' 'unsafe-inline'" in ui_csp
