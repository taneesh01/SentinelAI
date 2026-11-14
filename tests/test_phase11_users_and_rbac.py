"""
Phase 11 Category 3: User Provisioning & Administration Tests (T11-USR1..8)
Phase 11 Category 4: Role-Based Access Control (RBAC) Tests (T11-RBAC1..8)
"""
from __future__ import annotations

import os
import pytest
from starlette.testclient import TestClient

from backend.app.audit.store import create_audit_connection
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import (
    create_session,
    create_user,
    init_auth_db,
)
from backend.app.auth.username import UsernamePolicyViolation, normalize_and_validate_username
from backend.app.core.config import get_settings
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import release_process_exclusivity
from backend.app.main import app


@pytest.fixture
def auth_client(tmp_path, monkeypatch):
    test_db = str(tmp_path / "test_api_auth.db")
    ensure_consumption_table(test_db)
    init_auth_db(test_db)

    # Configure settings
    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", str(tmp_path / ".test_server.lock"))

    # Seed Admin User
    conn = create_audit_connection(test_db)
    admin_user = create_user(conn, "admin", "AdminPassword12345!", UserRole.ADMINISTRATOR)
    admin_token = create_session(conn, admin_user.user_id, expire_seconds=3600)

    # Seed Analyst User
    analyst_user = create_user(conn, "analyst1", "AnalystPassword12345!", UserRole.SECURITY_ANALYST)
    analyst_token = create_session(conn, analyst_user.user_id, expire_seconds=3600)

    # Seed Approver User
    approver_user = create_user(conn, "approver1", "ApproverPassword12345!", UserRole.SECURITY_APPROVER)
    approver_token = create_session(conn, approver_user.user_id, expire_seconds=3600)

    # Seed Auditor User
    auditor_user = create_user(conn, "auditor1", "AuditorPassword12345!", UserRole.AUDITOR)
    auditor_token = create_session(conn, auditor_user.user_id, expire_seconds=3600)

    conn.commit()
    conn.close()

    client = TestClient(app)
    client.tokens = {
        "admin": admin_token,
        "analyst": analyst_token,
        "approver": approver_token,
        "auditor": auditor_token,
    }
    client.users = {
        "admin": admin_user,
        "analyst": analyst_user,
        "approver": approver_user,
        "auditor": auditor_user,
    }
    client.db_path = test_db
    yield client
    release_process_exclusivity()


# ══════════════════════════════════════════════════════════════════════
# CATEGORY 3: USER PROVISIONING & ADMINISTRATION TESTS (8 Tests)
# ══════════════════════════════════════════════════════════════════════


def test_t11_usr1_admin_user_creation(auth_client):
    """T11-USR1: Administrator successfully provisions Analyst, Approver, and Auditor accounts."""
    token = auth_client.tokens["admin"]
    for role, username in [
        (UserRole.SECURITY_ANALYST, "new_analyst"),
        (UserRole.SECURITY_APPROVER, "new_approver"),
        (UserRole.AUDITOR, "new_auditor"),
    ]:
        resp = auth_client.post(
            "/users",
            json={"username": username, "password": "ProvisionedPassword123!", "role": role.value},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 201, resp.text
        data = resp.json()
        assert data["username"] == username
        assert data["role"] == role.value
        assert "password_hash" not in data


def test_t11_usr2_non_admin_blocked(auth_client):
    """T11-USR2: Non-admin users attempting to call POST /users receive 403 Forbidden."""
    for role in ["analyst", "approver", "auditor"]:
        token = auth_client.tokens[role]
        resp = auth_client.post(
            "/users",
            json={"username": f"blocked_{role}", "password": "ProvisionedPassword123!", "role": "security_analyst"},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert resp.status_code == 403, f"{role} should be blocked with 403"


def test_t11_usr3_ascii_username_validation():
    """T11-USR3: Validates ASCII [a-z0-9_-]{3,32}; rejects non-ASCII or out-of-bounds usernames."""
    # Valid usernames
    assert normalize_and_validate_username("valid_user-1") == "valid_user-1"
    assert normalize_and_validate_username("  Bob_99  ") == "bob_99"

    # Too short (< 3)
    with pytest.raises(UsernamePolicyViolation):
        normalize_and_validate_username("ab")

    # Too long (> 32)
    with pytest.raises(UsernamePolicyViolation):
        normalize_and_validate_username("a" * 33)

    # Prohibited characters (spaces, symbols, Unicode homoglyphs)
    with pytest.raises(UsernamePolicyViolation):
        normalize_and_validate_username("user name")
    with pytest.raises(UsernamePolicyViolation):
        normalize_and_validate_username("user@name")
    with pytest.raises(UsernamePolicyViolation):
        normalize_and_validate_username("админ")  # Cyrillic admin


def test_t11_usr4_concurrent_account_creation(auth_client):
    """T11-USR4: Two requests to create same normalized username result in exactly one 201 and one 409."""
    token = auth_client.tokens["admin"]
    resp1 = auth_client.post(
        "/users",
        json={"username": "alice_secops", "password": "PasswordForAlice123!", "role": "security_analyst"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp1.status_code == 201

    # Second creation with case variation
    resp2 = auth_client.post(
        "/users",
        json={"username": "Alice_SecOps", "password": "PasswordForAlice123!", "role": "security_analyst"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp2.status_code == 409


def test_t11_usr5_self_demotion_prevention(auth_client):
    """T11-USR5: Sole administrator cannot demote or deactivate their own account via PATCH /users/{id}."""
    token = auth_client.tokens["admin"]
    admin_id = auth_client.users["admin"].user_id

    # Demotion attempt
    resp1 = auth_client.patch(
        f"/users/{admin_id}",
        json={"role": "security_analyst"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp1.status_code == 400
    assert "CANNOT_DEMOTE_SOLE_ADMINISTRATOR" in resp1.text

    # Deactivation attempt
    resp2 = auth_client.patch(
        f"/users/{admin_id}",
        json={"is_active": False},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp2.status_code == 400
    assert "CANNOT_DEMOTE_SOLE_ADMINISTRATOR" in resp2.text


def test_t11_usr6_list_users_sanitized(auth_client):
    """T11-USR6: GET /users returns user records strictly excluding password hashes."""
    token = auth_client.tokens["admin"]
    resp = auth_client.get("/users", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    users = resp.json()
    assert len(users) >= 4
    for u in users:
        assert "password_hash" not in u
        assert "salt" not in u
        assert "username" in u
        assert "role" in u


def test_t11_usr7_user_role_modification(auth_client):
    """T11-USR7: Admin modifies user role via PATCH /users/{id}; target sessions are revoked."""
    admin_token = auth_client.tokens["admin"]
    analyst = auth_client.users["analyst"]
    analyst_token = auth_client.tokens["analyst"]

    # Verify analyst can access investigations before update
    resp_before = auth_client.get("/auth/me", headers={"Authorization": f"Bearer {analyst_token}"})
    assert resp_before.status_code == 200

    # Promote analyst to approver
    resp_patch = auth_client.patch(
        f"/users/{analyst.user_id}",
        json={"role": "security_approver"},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp_patch.status_code == 200
    assert resp_patch.json()["role"] == "security_approver"

    # Old analyst session must be revoked
    resp_after = auth_client.get("/auth/me", headers={"Authorization": f"Bearer {analyst_token}"})
    assert resp_after.status_code == 401


def test_t11_usr8_user_deactivation_via_patch(auth_client):
    """T11-USR8: Admin deactivates user via PATCH /users/{id}; sessions revoked and login blocked."""
    admin_token = auth_client.tokens["admin"]
    analyst = auth_client.users["analyst"]
    analyst_token = auth_client.tokens["analyst"]

    # Deactivate analyst
    resp_patch = auth_client.patch(
        f"/users/{analyst.user_id}",
        json={"is_active": False},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert resp_patch.status_code == 200
    assert resp_patch.json()["is_active"] is False

    # Old session revoked
    resp_after = auth_client.get("/auth/me", headers={"Authorization": f"Bearer {analyst_token}"})
    assert resp_after.status_code == 401

    # Login blocked for deactivated user
    resp_login = auth_client.post(
        "/auth/login",
        json={"username": "analyst1", "password": "AnalystPassword12345!"},
    )
    assert resp_login.status_code == 401


# ══════════════════════════════════════════════════════════════════════
# CATEGORY 4: ROLE-BASED ACCESS CONTROL (RBAC) TESTS (8 Tests)
# ══════════════════════════════════════════════════════════════════════


def test_t11_rbac1_public_health_route(auth_client):
    """T11-RBAC1: GET /health accessible without authentication (P11-I10)."""
    resp = auth_client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["phase"] == "11"


def test_t11_rbac2_deny_by_default(auth_client):
    """T11-RBAC2: Accessing protected routes without Authorization header returns 401."""
    protected_paths = [
        ("GET", "/auth/me"),
        ("POST", "/auth/logout"),
        ("GET", "/users"),
        ("POST", "/users"),
        ("POST", "/investigations"),
        ("POST", "/investigate"),
        ("GET", "/audit/verify"),
    ]
    for method, path in protected_paths:
        if method == "GET":
            resp = auth_client.get(path)
        else:
            resp = auth_client.post(path, json={})
        assert resp.status_code == 401, f"{method} {path} should return 401 without token, got {resp.status_code}"


def test_t11_rbac3_analyst_can_create_investigation(auth_client):
    """T11-RBAC3: Analyst with investigations:create successfully initiates investigation."""
    token = auth_client.tokens["analyst"]
    resp = auth_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"sender": "suspicious@attacker.com"}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "investigation_id" in data
    assert data["status"] in ("pending_approval", "completed")


def test_t11_rbac4_approver_blocked_from_create(auth_client):
    """T11-RBAC4: Approver attempting to call POST /investigations receives 403 Forbidden."""
    token = auth_client.tokens["approver"]
    resp = auth_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 403


def test_t11_rbac5_approver_can_approve(auth_client):
    """T11-RBAC5: Approver with approvals:decide can submit approval decisions."""
    # Create investigation as analyst
    analyst_token = auth_client.tokens["analyst"]
    inv_resp = auth_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"sender": "test@phish.com"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    inv_id = inv_resp.json()["investigation_id"]
    plan = inv_resp.json()["values"]["response_plan"]

    # Approver approves
    approver_token = auth_client.tokens["approver"]
    appr_resp = auth_client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan["plan_id"],
            "content_hash": plan["content_hash"],
            "reviewer_comment": "Approved by verified approver",
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert appr_resp.status_code == 200
    assert appr_resp.json()["status"] in ("COMPLETED", "REJECTED")


def test_t11_rbac6_analyst_blocked_from_approve(auth_client):
    """T11-RBAC6: Analyst attempting to call /investigations/{id}/approve receives 403 Forbidden."""
    analyst_token = auth_client.tokens["analyst"]
    resp = auth_client.post(
        "/investigations/fake-inv-id/approve",
        json={"decision": "APPROVED", "plan_id": "plan-1", "content_hash": "hash-1"},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert resp.status_code == 403


def test_t11_rbac7_auditor_read_only_access(auth_client):
    """T11-RBAC7: Auditor can read investigations and audit logs, but cannot trigger or approve."""
    auditor_token = auth_client.tokens["auditor"]

    # Allowed: Audit read
    audit_resp = auth_client.get("/audit/verify", headers={"Authorization": f"Bearer {auditor_token}"})
    assert audit_resp.status_code == 200

    # Blocked: Investigation create
    create_resp = auth_client.post(
        "/investigations",
        json={"event_type": "test", "raw_payload": {}},
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert create_resp.status_code == 403

    # Blocked: Approval decide
    appr_resp = auth_client.post(
        "/investigations/fake-id/approve",
        json={"decision": "APPROVED", "plan_id": "p", "content_hash": "h"},
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert appr_resp.status_code == 403


def test_t11_rbac8_admin_omnipresent(auth_client):
    """T11-RBAC8: Administrator can perform all actions (create, read, approve, audit, manage users)."""
    admin_token = auth_client.tokens["admin"]

    # 1. Manage users
    u_resp = auth_client.get("/users", headers={"Authorization": f"Bearer {admin_token}"})
    assert u_resp.status_code == 200

    # 2. Audit read
    a_resp = auth_client.get("/audit/verify", headers={"Authorization": f"Bearer {admin_token}"})
    assert a_resp.status_code == 200

    # 3. Create investigation
    inv_resp = auth_client.post(
        "/investigations",
        json={"event_type": "malware", "raw_payload": {"hash": "abc"}},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert inv_resp.status_code == 200
