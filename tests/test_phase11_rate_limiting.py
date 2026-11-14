"""
Phase 11 Category 5: Rate Limiting & Abuse Defense Tests (T11-RATE1..9)
Exact specifications from locked Contract v1.5 §12.5.
"""
from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from backend.app.audit.store import create_audit_connection
from backend.app.auth.rate_limiter import (
    get_rate_limiter,
    resolve_client_ip,
)
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import (
    create_session,
    create_user,
    init_auth_db,
)
from backend.app.core.config import get_settings
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import release_process_exclusivity
from backend.app.main import app


@pytest.fixture
def rate_client(tmp_path, monkeypatch):
    test_db = str(tmp_path / "test_rate.db")
    ensure_consumption_table(test_db)
    init_auth_db(test_db)

    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", str(tmp_path / ".rate_server.lock"))
    monkeypatch.setattr(settings, "trusted_proxies", ["10.0.0.0/8", "127.0.0.1"])

    limiter = get_rate_limiter()
    limiter.clear()

    # Seed Users
    conn = create_audit_connection(test_db)
    admin_user = create_user(conn, "admin", "AdminPassword12345!", UserRole.ADMINISTRATOR)
    admin_token = create_session(conn, admin_user.user_id, expire_seconds=3600)

    analyst_user = create_user(conn, "analyst1", "AnalystPassword12345!", UserRole.SECURITY_ANALYST)
    analyst_token = create_session(conn, analyst_user.user_id, expire_seconds=3600)

    approver_user = create_user(conn, "approver1", "ApproverPassword12345!", UserRole.SECURITY_APPROVER)
    approver_token = create_session(conn, approver_user.user_id, expire_seconds=3600)

    conn.commit()
    conn.close()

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
    yield client
    release_process_exclusivity()
    limiter.clear()


def test_t11_rate1_login_ip_rate_limit_exceeded(rate_client):
    """T11-RATE1: 11th login attempt from same IP within 60s returns 429 Too Many Requests."""
    for i in range(10):
        resp = rate_client.post(
            "/auth/login",
            json={"username": f"user_{i}", "password": "WrongPassword12345!"},
        )
        assert resp.status_code == 401

    # 11th attempt from same IP must be rejected with 429
    resp = rate_client.post(
        "/auth/login",
        json={"username": "user_11", "password": "WrongPassword12345!"},
    )
    assert resp.status_code == 429
    assert "Retry-After" in resp.headers
    assert "too many login attempts from this ip" in resp.json()["detail"].lower()


def test_t11_rate2_login_ip_user_pair_exceeded(rate_client):
    """T11-RATE2: 6th login attempt for same IP+username returns 429 Too Many Requests."""
    limiter = get_rate_limiter()
    limiter.clear()

    # 5 failed attempts for "target_user"
    for _ in range(5):
        resp = rate_client.post(
            "/auth/login",
            json={"username": "target_user", "password": "WrongPassword12345!"},
        )
        assert resp.status_code == 401

    # 6th attempt for "target_user" from same client triggers IP-user pair limit
    resp = rate_client.post(
        "/auth/login",
        json={"username": "target_user", "password": "WrongPassword12345!"},
    )
    assert resp.status_code == 429
    assert "too many login attempts for this user" in resp.json()["detail"].lower()


def test_t11_rate3_no_cross_ip_account_lockout(rate_client):
    """T11-RATE3: Failed login attempts on 'admin' from IP A do not block login for 'admin' from IP B."""
    limiter = get_rate_limiter()
    limiter.clear()

    # Simulate 5 attempts for admin from IP A (192.168.1.10)
    for _ in range(5):
        limiter.check_and_record(
            key="rate_limit:ip_user:192.168.1.10:admin",
            max_requests=5,
            window_seconds=60.0,
        )

    # 6th attempt from IP A is locked out
    allowed_a, _, _ = limiter.check_and_record(
        key="rate_limit:ip_user:192.168.1.10:admin",
        max_requests=5,
        window_seconds=60.0,
    )
    assert not allowed_a

    # IP B (192.168.1.20) attempting to log in as admin is NOT locked out
    allowed_b, _, _ = limiter.check_and_record(
        key="rate_limit:ip_user:192.168.1.20:admin",
        max_requests=5,
        window_seconds=60.0,
    )
    assert allowed_b


def test_t11_rate4_untrusted_proxy_ignored(monkeypatch):
    """T11-RATE4: Spoofed X-Forwarded-For from untrusted client is ignored; throttles real socket IP."""
    settings = get_settings()
    monkeypatch.setattr(settings, "trusted_proxies", [])  # No trusted proxies

    class MockRequest:
        client = type("Client", (), {"host": "203.0.113.50"})()
        headers = {"x-forwarded-for": "198.51.100.99, 10.0.0.1"}

    resolved = resolve_client_ip(MockRequest())
    assert resolved == "203.0.113.50"


def test_t11_rate5_trusted_proxy_cidr_parsed(monkeypatch):
    """T11-RATE5: X-Forwarded-For from CIDR range in TRUSTED_PROXIES extracts verified client IP (right-to-left)."""
    settings = get_settings()
    monkeypatch.setattr(settings, "trusted_proxies", ["10.0.0.0/8", "172.16.0.0/12"])

    class MockRequest:
        client = type("Client", (), {"host": "10.0.0.2"})()
        headers = {"x-forwarded-for": "198.51.100.42, 172.16.5.9"}

    # Walking right-to-left:
    # 10.0.0.2 is in 10.0.0.0/8 (trusted)
    # 172.16.5.9 is in 172.16.0.0/12 (trusted)
    # 198.51.100.42 is untrusted -> verified client IP
    resolved = resolve_client_ip(MockRequest())
    assert resolved == "198.51.100.42"


def test_t11_rate6_investigation_rate_limit(rate_client):
    """T11-RATE6: 21st investigation trigger within 60s for authenticated user returns 429 Too Many Requests."""
    limiter = get_rate_limiter()
    limiter.clear()

    # Pre-fill 20 attempts for analyst1
    for _ in range(20):
        limiter.check_and_record(
            key="rate_limit:investigation_user:analyst1",
            max_requests=20,
            window_seconds=60.0,
        )

    analyst_token = rate_client.tokens["analyst"]
    resp = rate_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert resp.status_code == 429
    assert "investigation creation quota exceeded" in resp.json()["detail"].lower()


def test_t11_rate7_identical_approval_quota(rate_client):
    """T11-RATE7: /approve and /investigations/{id}/approve share identical 10 req/min rate limit."""
    limiter = get_rate_limiter()
    limiter.clear()

    # Approver makes 10 requests split between canonical and alias
    for _ in range(10):
        limiter.check_and_record(
            key="rate_limit:approver:approver1",
            max_requests=10,
            window_seconds=60.0,
        )

    approver_token = rate_client.tokens["approver"]

    # 11th request on /approve alias must return 429
    resp_alias = rate_client.post(
        "/approve",
        json={"investigation_id": "inv-123", "decision": "APPROVED", "plan_id": "p", "content_hash": "h"},
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert resp_alias.status_code == 429

    # 12th request on canonical /investigations/{id}/approve must also return 429
    resp_canon = rate_client.post(
        "/investigations/inv-123/approve",
        json={"decision": "APPROVED", "plan_id": "p", "content_hash": "h"},
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert resp_canon.status_code == 429


def test_t11_rate8_bounded_memory_gc():
    """T11-RATE8: Rate limiter sweeps expired deques, preventing memory leakage beyond active callers."""
    limiter = get_rate_limiter()
    limiter.clear()

    # Add 500 distinct client keys at t=100.0
    for i in range(500):
        limiter.check_and_record(
            key=f"rate_limit:test_ip:{i}",
            max_requests=10,
            window_seconds=60.0,
            now=100.0,
        )
    assert len(limiter._buckets) == 500

    # At t=161.0 (>60s window), prune expired timestamps
    with limiter._lock:
        swept = limiter._sweep_inactive_buckets_locked(now=161.0)
    assert swept == 500
    assert len(limiter._buckets) == 0


def test_t11_rate9_inactive_bucket_sweeping():
    """T11-RATE9: Background cleaner prunes expired timestamps in idle buckets and removes empty keys."""
    limiter = get_rate_limiter()
    limiter.clear()

    # Active key at t=150.0
    limiter.check_and_record(
        key="rate_limit:active_user",
        max_requests=10,
        window_seconds=60.0,
        now=150.0,
    )
    # Idle key at t=50.0
    limiter.check_and_record(
        key="rate_limit:idle_user",
        max_requests=10,
        window_seconds=60.0,
        now=50.0,
    )
    assert len(limiter._buckets) == 2

    # Run sweep at t=160.0: idle_user (50.0 < 100.0) pruned and deleted; active_user (150.0 > 100.0) retained
    swept = limiter.sweep_inactive_buckets(now=160.0)
    assert swept == 1
    assert "rate_limit:idle_user" not in limiter._buckets
    assert "rate_limit:active_user" in limiter._buckets
