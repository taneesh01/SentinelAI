"""
Phase 11 Category 8: Request Bounds & Sanitization Tests (T11-BOUND1..4)
Phase 11 Category 9: Proof Gate PG2 — End-to-End API Security Demonstration (PG2-LIVE-DEMO)
Exact specifications from locked Contract v1.5 §12.8 & §12.9.
"""
from __future__ import annotations

import json
import pytest
from starlette.testclient import TestClient

from backend.app.audit.query import AuditQuery
from backend.app.audit.store import create_audit_connection
from backend.app.auth.rate_limiter import get_rate_limiter
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import (
    create_session,
    create_user,
    init_auth_db,
)
from backend.app.core.config import get_settings
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import release_process_exclusivity
from backend.app.graph.service import reset_shared_graph
from backend.app.main import app, create_app

PLANNED_ACTIONS_MOCK = [
    {
        "action_type": "notify_analyst",
        "target_namespace": "ROLE",
        "targets": ["soc_analyst"],
        "indicator_type": None,
        "rationale": "Notify SOC team of verified event",
        "priority": "medium",
    },
]


@pytest.fixture
def bound_client(tmp_path, monkeypatch):
    test_db = str(tmp_path / "test_bounds.db")
    lock_file = str(tmp_path / ".bounds_server.lock")
    ensure_consumption_table(test_db)
    init_auth_db(test_db)

    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", lock_file)
    monkeypatch.setattr("backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH", test_db)
    monkeypatch.setattr("backend.app.audit.store.DEFAULT_AUDIT_DB_PATH", test_db)

    limiter = get_rate_limiter()
    limiter.clear()

    # Seed Admin, Analyst, Approver, Auditor
    conn = create_audit_connection(test_db)
    admin = create_user(conn, "admin", "AdminPassword12345!", UserRole.ADMINISTRATOR)
    admin_token = create_session(conn, admin.user_id, 3600)

    analyst = create_user(conn, "analyst1", "AnalystPassword12345!", UserRole.SECURITY_ANALYST)
    analyst_token = create_session(conn, analyst.user_id, 3600)

    approver = create_user(conn, "approver1", "ApproverPassword12345!", UserRole.SECURITY_APPROVER)
    approver_token = create_session(conn, approver.user_id, 3600)

    auditor = create_user(conn, "auditor1", "AuditorPassword12345!", UserRole.AUDITOR)
    auditor_token = create_session(conn, auditor.user_id, 3600)

    conn.commit()
    conn.close()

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
        "auditor": auditor_token,
    }
    client.db_path = test_db
    yield client
    release_process_exclusivity()
    limiter.clear()


def test_t11_bound1_max_body_size_limit(bound_client):
    """T11-BOUND1: Request body > 1 MB returns 413 Payload Too Large."""
    # Build payload larger than 1 MB (1,048,576 bytes)
    huge_data = "A" * (1024 * 1024 + 100)
    resp = bound_client.post(
        "/auth/login",
        content=huge_data,
        headers={"Content-Type": "application/json", "Content-Length": str(len(huge_data))},
    )
    assert resp.status_code == 413
    assert "exceeds 1 mb" in resp.json()["detail"].lower()


def test_t11_bound2_investigation_payload_limit(bound_client):
    """T11-BOUND2: raw_payload > 64 KB returns 422 Unprocessable Entity."""
    analyst_token = bound_client.tokens["analyst"]
    # 65 KB string in raw_payload
    large_payload = {"oversized_field": "X" * 66000}
    resp = bound_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": large_payload},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert resp.status_code == 422
    assert "64 kb" in resp.json()["detail"].lower()


def test_t11_bound3_security_headers_present(bound_client):
    """T11-BOUND3: Responses include X-Content-Type-Options, X-Frame-Options, and CSP."""
    resp = bound_client.get("/health")
    assert resp.status_code == 200
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert "default-src 'none'" in resp.headers.get("content-security-policy", "")


def test_t11_bound4_production_docs_disabled(monkeypatch, tmp_path):
    """T11-BOUND4: Setting APP_ENV='production' disables /docs, /redoc, and /openapi.json (404)."""
    settings = get_settings()
    monkeypatch.setattr(settings, "app_env", "production")
    monkeypatch.setattr(settings, "server_lock_path", str(tmp_path / ".prod_server.lock"))

    prod_app = create_app()
    client = TestClient(prod_app)

    docs_resp = client.get("/docs")
    assert docs_resp.status_code == 404

    redoc_resp = client.get("/redoc")
    assert redoc_resp.status_code == 404

    openapi_resp = client.get("/openapi.json")
    assert openapi_resp.status_code == 404

    release_process_exclusivity()


def test_pg2_live_e2e_api_demonstration(bound_client):
    """PG2-LIVE-DEMO: End-to-end API demonstration proving complete Phase 11 control plane."""
    analyst_token = bound_client.tokens["analyst"]
    approver_token = bound_client.tokens["approver"]
    auditor_token = bound_client.tokens["auditor"]
    limiter = get_rate_limiter()
    limiter.clear()

    # Step 1: Unauthenticated request rejected with 401
    r_unauth = bound_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://threat.invalid"}},
    )
    assert r_unauth.status_code == 401
    assert "bearer" in r_unauth.headers.get("www-authenticate", "").lower()

    # Step 2: Role separation enforcement (403)
    # Analyst cannot call /approve
    r_analyst_appr = bound_client.post(
        "/investigations/any-id/approve",
        json={"decision": "APPROVED", "plan_id": "p", "content_hash": "h"},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_analyst_appr.status_code == 403

    # Approver cannot call POST /investigations
    r_approver_inv = bound_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {}},
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert r_approver_inv.status_code == 403

    # Step 3: Rate limit rejection (429)
    # Exceed login rate limit for an IP
    for _ in range(10):
        bound_client.post(
            "/auth/login",
            json={"username": "victim", "password": "WrongPassword12345!"},
        )
    r_ratelimit = bound_client.post(
        "/auth/login",
        json={"username": "victim", "password": "WrongPassword12345!"},
    )
    assert r_ratelimit.status_code == 429
    assert "retry-after" in r_ratelimit.headers

    # Reset limiter for subsequent legitimate workflow
    limiter.clear()

    # Step 4: Authenticated Analyst triggers investigation (200 OK -> pending_approval)
    r_create = bound_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://verified-phish.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_create.status_code == 200
    create_data = r_create.json()
    inv_id = create_data["investigation_id"]
    assert create_data["status"] == "pending_approval"
    assert "approval_gate" in create_data["next"]
    plan = create_data["values"]["response_plan"]

    # Step 5: Authenticated Approver submits approval (200 OK -> COMPLETED)
    # Even if client passes malicious reviewer_id="attacker", server overrides with approver1
    r_approve = bound_client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan["plan_id"],
            "content_hash": plan["content_hash"],
            "reviewer_id": "attacker_impersonator",
            "reviewer_comment": "Verified and approved by Security Approver",
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert r_approve.status_code == 200
    appr_data = r_approve.json()
    assert appr_data["status"] == "COMPLETED"
    assert appr_data["decision"] == "APPROVED"
    assert appr_data["execution_result"] is not None

    # Step 6: Duplicate approval submission rejected with 409 Conflict
    r_dup = bound_client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan["plan_id"],
            "content_hash": plan["content_hash"],
            "reviewer_comment": "Verified and approved by Security Approver",
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert r_dup.status_code == 409
    assert "already decided" in r_dup.json()["detail"].lower()

    # Step 7: Authorized Auditor retrieves audit trail and verifies chain
    r_trail = bound_client.get(
        f"/audit/trail/{inv_id}",
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert r_trail.status_code == 200
    trail_data = r_trail.json()
    assert trail_data["investigation_id"] == inv_id
    assert len(trail_data["events"]) > 0

    # Verify APPROVAL_GRANTED recorded server-bound identity
    approval_event = next(e for e in trail_data["events"] if e["event_type"] == "APPROVAL_GRANTED")
    assert approval_event["actor"] == "approver1"

    # Step 8: Global hash chain verification
    r_verify = bound_client.get(
        "/audit/verify",
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert r_verify.status_code == 200
    verify_data = r_verify.json()
    assert verify_data["verified"] is True
    assert verify_data["total_events"] > 0
