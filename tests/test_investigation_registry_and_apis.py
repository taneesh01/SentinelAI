"""
Phase 12 Slice 2: Investigation Registry & Enhanced Read APIs Tests.

Verifies:
- GET /investigations: Paginated investigation listing, filters (status, risk, dates), bounds, ordering.
- GET /approvals/pending: Authoritative pending approvals, review packets, RBAC, non-mutating read-only.
- GET /stats/summary: Operational counts, internal consistency, status transitions, restart persistence.
- Regressions: Single investigation snapshot, Phase 10 audit, Phase 11 RBAC, Phase 12 Slice 1 checkpointer.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone, timedelta
import json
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
from backend.app.main import app
from backend.app.registry.store import (
    init_registry_db,
    record_investigation_start,
    update_investigation_status,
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


@pytest.fixture
def api_client(tmp_path, monkeypatch):
    test_db = str(tmp_path / "test_registry_api.db")
    test_lock = str(tmp_path / ".test_server.lock")

    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", test_lock)
    monkeypatch.setattr(
        "backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH",
        test_db,
    )
    monkeypatch.setattr(
        "backend.app.audit.store.DEFAULT_AUDIT_DB_PATH",
        test_db,
    )

    ensure_consumption_table(test_db)
    init_auth_db(test_db)

    conn = create_audit_connection(test_db)
    init_registry_db(conn)

    # Seed Admin User
    admin = create_user(conn, "admin", "AdminPassword12345!", UserRole.ADMINISTRATOR)
    admin_token = create_session(conn, admin.user_id, expire_seconds=3600)

    # Seed Analyst User
    analyst = create_user(conn, "analyst", "AnalystPassword12345!", UserRole.SECURITY_ANALYST)
    analyst_token = create_session(conn, analyst.user_id, expire_seconds=3600)

    # Seed Approver User
    approver = create_user(conn, "approver", "ApproverPassword12345!", UserRole.SECURITY_APPROVER)
    approver_token = create_session(conn, approver.user_id, expire_seconds=3600)

    # Seed Auditor User
    auditor = create_user(conn, "auditor", "AuditorPassword12345!", UserRole.AUDITOR)
    auditor_token = create_session(conn, auditor.user_id, expire_seconds=3600)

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

    # Shared checkpointer and graph wired to test_db
    saver = get_sqlite_checkpointer(db_path=test_db)
    reset_shared_graph(checkpointer=saver)
    clear_execution_ownership_state()

    client = TestClient(app)
    client.tokens = {
        "admin": admin_token,
        "analyst": analyst_token,
        "approver": approver_token,
        "auditor": auditor_token,
    }
    client.db_path = test_db

    yield client

    clear_execution_ownership_state()
    release_process_exclusivity()


# ==============================================================================
# SECTION 1: INVESTIGATION LISTING (GET /investigations)
# ==============================================================================


def test_1_listing_empty_registry(api_client):
    """GET /investigations returns 200 with total=0 and items=[] on an empty registry."""
    analyst_token = api_client.tokens["analyst"]
    resp = api_client.get("/investigations", headers={"Authorization": f"Bearer {analyst_token}"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 0
    assert data["limit"] == 20
    assert data["offset"] == 0
    assert data["items"] == []


def test_2_listing_pagination_bounds_and_pages(api_client):
    """GET /investigations supports limit/offset pagination with exact totals and page items."""
    analyst_token = api_client.tokens["analyst"]
    conn = create_audit_connection(api_client.db_path)
    now = datetime.now(timezone.utc)

    # Seed 5 investigations with staggered created_at
    for i in range(1, 6):
        created_iso = (now - timedelta(minutes=10 - i)).isoformat()
        record_investigation_start(
            conn=conn,
            investigation_id=f"inv-{i:03d}",
            event_type="phishing",
            status="pending_approval" if i % 2 == 1 else "completed",
            risk_level="high",
            risk_score=75.0,
            created_at=created_iso,
        )
    conn.commit()
    conn.close()

    # Page 1: limit=2, offset=0
    r1 = api_client.get(
        "/investigations?limit=2&offset=0",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["total"] == 5
    assert len(d1["items"]) == 2
    assert d1["items"][0]["investigation_id"] == "inv-005"
    assert d1["items"][1]["investigation_id"] == "inv-004"

    # Page 2: limit=2, offset=2
    r2 = api_client.get(
        "/investigations?limit=2&offset=2",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["total"] == 5
    assert len(d2["items"]) == 2
    assert d2["items"][0]["investigation_id"] == "inv-003"
    assert d2["items"][1]["investigation_id"] == "inv-002"

    # Page 3: limit=2, offset=4
    r3 = api_client.get(
        "/investigations?limit=2&offset=4",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r3.status_code == 200
    d3 = r3.json()
    assert d3["total"] == 5
    assert len(d3["items"]) == 1
    assert d3["items"][0]["investigation_id"] == "inv-001"

    # Offset beyond total
    r4 = api_client.get(
        "/investigations?limit=2&offset=10",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r4.status_code == 200
    d4 = r4.json()
    assert d4["total"] == 5
    assert len(d4["items"]) == 0


def test_3_listing_invalid_pagination_parameters(api_client):
    """GET /investigations rejects invalid limit/offset values with 422 Unprocessable Content."""
    analyst_token = api_client.tokens["analyst"]

    for query in ["limit=0", "limit=-1", "limit=101", "offset=-1", "limit=abc"]:
        r = api_client.get(
            f"/investigations?{query}",
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert r.status_code == 422


def test_4_listing_status_filter(api_client):
    """GET /investigations filters by lifecycle status correctly and rejects invalid statuses."""
    analyst_token = api_client.tokens["analyst"]
    conn = create_audit_connection(api_client.db_path)

    record_investigation_start(conn, "inv-pend", "phishing", "pending_approval", "high", 80.0)
    record_investigation_start(conn, "inv-comp", "phishing", "completed", "low", 20.0)
    record_investigation_start(conn, "inv-rej", "malware", "rejected", "critical", 95.0)
    conn.commit()
    conn.close()

    # Filter pending_approval
    r_pend = api_client.get(
        "/investigations?status=pending_approval",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_pend.status_code == 200
    d_pend = r_pend.json()
    assert d_pend["total"] == 1
    assert d_pend["items"][0]["investigation_id"] == "inv-pend"

    # Case-insensitive filtering
    r_comp = api_client.get(
        "/investigations?status=COMPLETED",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_comp.status_code == 200
    assert r_comp.json()["total"] == 1
    assert r_comp.json()["items"][0]["investigation_id"] == "inv-comp"

    # Invalid status -> 422
    r_inv = api_client.get(
        "/investigations?status=not_a_real_status",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_inv.status_code == 422


def test_5_listing_risk_level_filter(api_client):
    """GET /investigations filters by risk_level or severity alias and rejects unknown levels."""
    analyst_token = api_client.tokens["analyst"]
    conn = create_audit_connection(api_client.db_path)

    record_investigation_start(conn, "inv-c", "ransomware", "pending_approval", "critical", 99.0)
    record_investigation_start(conn, "inv-h", "phishing", "completed", "high", 75.0)
    record_investigation_start(conn, "inv-m", "brute_force", "completed", "medium", 50.0)
    record_investigation_start(conn, "inv-l", "port_scan", "completed", "low", 15.0)
    conn.commit()
    conn.close()

    # Filter via risk_level
    r_crit = api_client.get(
        "/investigations?risk_level=critical",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_crit.status_code == 200
    assert r_crit.json()["total"] == 1
    assert r_crit.json()["items"][0]["investigation_id"] == "inv-c"

    # Filter via severity alias
    r_high = api_client.get(
        "/investigations?severity=high",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_high.status_code == 200
    assert r_high.json()["total"] == 1
    assert r_high.json()["items"][0]["investigation_id"] == "inv-h"

    # Invalid risk level -> 422
    r_bad = api_client.get(
        "/investigations?risk_level=extreme",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_bad.status_code == 422


def test_6_listing_date_range_filters(api_client):
    """GET /investigations filters by created_after and created_before ISO 8601 timestamps."""
    analyst_token = api_client.tokens["analyst"]
    conn = create_audit_connection(api_client.db_path)

    t1 = "2026-11-01T10:00:00+00:00"
    t2 = "2026-11-05T10:00:00+00:00"
    t3 = "2026-11-10T10:00:00+00:00"

    record_investigation_start(conn, "inv-old", "phishing", "completed", "low", 10.0, created_at=t1)
    record_investigation_start(conn, "inv-mid", "phishing", "completed", "medium", 45.0, created_at=t2)
    record_investigation_start(conn, "inv-new", "phishing", "pending_approval", "high", 80.0, created_at=t3)
    conn.commit()
    conn.close()

    # Filter created_after Nov 04
    r_after = api_client.get(
        "/investigations?created_after=2026-11-04T00:00:00Z",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_after.status_code == 200
    d_after = r_after.json()
    assert d_after["total"] == 2
    assert {i["investigation_id"] for i in d_after["items"]} == {"inv-mid", "inv-new"}

    # Filter created_before Nov 06
    r_before = api_client.get(
        "/investigations?created_before=2026-11-06T00:00:00Z",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_before.status_code == 200
    d_before = r_before.json()
    assert d_before["total"] == 2
    assert {i["investigation_id"] for i in d_before["items"]} == {"inv-old", "inv-mid"}

    # Bounded range [Nov 03, Nov 07]
    r_range = api_client.get(
        "/investigations?created_after=2026-11-03T00:00:00Z&created_before=2026-11-07T00:00:00Z",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_range.status_code == 200
    assert r_range.json()["total"] == 1
    assert r_range.json()["items"][0]["investigation_id"] == "inv-mid"

    # Malformed datetime -> 422
    r_err = api_client.get(
        "/investigations?created_after=not_a_valid_date",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_err.status_code == 422


def test_7_listing_stable_deterministic_ordering_tiebreaker(api_client):
    """GET /investigations orders by created_at DESC with investigation_id ASC as a tie-breaker."""
    analyst_token = api_client.tokens["analyst"]
    conn = create_audit_connection(api_client.db_path)

    # Identical timestamp for 3 investigations
    same_time = "2026-11-14T12:00:00+00:00"
    record_investigation_start(conn, "inv-charlie", "phishing", "completed", "low", 10.0, created_at=same_time)
    record_investigation_start(conn, "inv-alpha", "phishing", "completed", "low", 10.0, created_at=same_time)
    record_investigation_start(conn, "inv-bravo", "phishing", "completed", "low", 10.0, created_at=same_time)
    conn.commit()
    conn.close()

    resp = api_client.get("/investigations", headers={"Authorization": f"Bearer {analyst_token}"})
    assert resp.status_code == 200
    items = resp.json()["items"]
    # Same timestamp -> sorted alphabetically by investigation_id ASC
    ids = [i["investigation_id"] for i in items]
    assert ids == ["inv-alpha", "inv-bravo", "inv-charlie"]


def test_8_listing_restart_persistence(api_client):
    """Investigation registry records survive process/client restarts and reload from SQLite."""
    analyst_token = api_client.tokens["analyst"]

    # Trigger investigation via API
    resp = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://threat.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert resp.status_code == 200
    inv_id = resp.json()["investigation_id"]

    # Create fresh TestClient pointing to same database
    fresh_client = TestClient(app)
    r_fresh = fresh_client.get(
        "/investigations",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert r_fresh.status_code == 200
    d_fresh = r_fresh.json()
    assert d_fresh["total"] >= 1
    found = next((i for i in d_fresh["items"] if i["investigation_id"] == inv_id), None)
    assert found is not None
    assert found["status"] == "pending_approval"
    assert found["has_pending_approval"] is True


# ==============================================================================
# SECTION 2: PENDING APPROVALS (GET /approvals/pending)
# ==============================================================================


def test_9_pending_approvals_returned_with_full_review_packet(api_client):
    """GET /approvals/pending returns the complete review packet needed by an approver."""
    analyst_token = api_client.tokens["analyst"]
    approver_token = api_client.tokens["approver"]

    # Trigger investigation
    create_resp = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://threat-actor.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert create_resp.status_code == 200
    inv_id = create_resp.json()["investigation_id"]
    plan = create_resp.json()["values"]["response_plan"]

    # Approver queries pending approvals
    resp = api_client.get(
        "/approvals/pending",
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 1
    item = data["items"][0]

    assert item["investigation_id"] == inv_id
    assert item["plan_id"] == plan["plan_id"]
    assert item["content_hash"] == plan["content_hash"]
    assert item["risk_score"] == plan["risk_score"]
    assert item["risk_level"] == plan["risk_level"]
    assert item["valid_until"] == plan["valid_until"]
    assert len(item["actions_summary"]) > 0


def test_10_pending_approvals_excludes_approved_and_rejected(api_client):
    """GET /approvals/pending immediately excludes approvals that have been decided."""
    analyst_token = api_client.tokens["analyst"]
    approver_token = api_client.tokens["approver"]

    # Create 2 investigations
    c1 = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://threat-1.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    inv1 = c1.json()["investigation_id"]
    plan1 = c1.json()["values"]["response_plan"]

    c2 = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://threat-2.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    inv2 = c2.json()["investigation_id"]
    plan2 = c2.json()["values"]["response_plan"]

    # 2 pending
    r_init = api_client.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token}"})
    assert r_init.json()["total"] == 2

    # Approve inv1
    api_client.post(
        f"/investigations/{inv1}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan1["plan_id"],
            "content_hash": plan1["content_hash"],
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )

    # 1 remaining pending (inv2)
    r_after1 = api_client.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token}"})
    assert r_after1.json()["total"] == 1
    assert r_after1.json()["items"][0]["investigation_id"] == inv2

    # Reject inv2
    api_client.post(
        f"/investigations/{inv2}/approve",
        json={
            "decision": "REJECTED",
            "plan_id": plan2["plan_id"],
            "content_hash": plan2["content_hash"],
            "reviewer_comment": "Declined by SOC Lead",
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )

    # 0 remaining pending
    r_empty = api_client.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token}"})
    assert r_empty.json()["total"] == 0
    assert r_empty.json()["items"] == []


def test_11_pending_approvals_rbac_unauthorized_roles_rejected(api_client):
    """GET /approvals/pending enforces APPROVALS_DECIDE permission (Analyst/Auditor get 403, unauthenticated 401)."""
    analyst_token = api_client.tokens["analyst"]
    auditor_token = api_client.tokens["auditor"]
    approver_token = api_client.tokens["approver"]
    admin_token = api_client.tokens["admin"]

    # Unauthenticated -> 401
    assert api_client.get("/approvals/pending").status_code == 401

    # Security Analyst -> 403 Forbidden
    assert api_client.get(
        "/approvals/pending", headers={"Authorization": f"Bearer {analyst_token}"}
    ).status_code == 403

    # Auditor -> 403 Forbidden
    assert api_client.get(
        "/approvals/pending", headers={"Authorization": f"Bearer {auditor_token}"}
    ).status_code == 403

    # Security Approver -> 200 OK
    assert api_client.get(
        "/approvals/pending", headers={"Authorization": f"Bearer {approver_token}"}
    ).status_code == 200

    # Administrator -> 200 OK
    assert api_client.get(
        "/approvals/pending", headers={"Authorization": f"Bearer {admin_token}"}
    ).status_code == 200


def test_12_pending_approvals_read_only_does_not_mutate_state(api_client):
    """GET /approvals/pending is strictly read-only and never consumes or modifies an approval."""
    analyst_token = api_client.tokens["analyst"]
    approver_token = api_client.tokens["approver"]

    api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://threat-safe.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )

    # Call pending approvals endpoint multiple times
    for _ in range(3):
        r = api_client.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token}"})
        assert r.status_code == 200
        assert r.json()["total"] == 1

    # Verify SQLite consumption table remains completely empty
    conn = create_audit_connection(api_client.db_path)
    consumed_count = conn.execute("SELECT COUNT(*) FROM approval_consumption;").fetchone()[0]
    conn.close()
    assert consumed_count == 0


# ==============================================================================
# SECTION 3: OPERATIONAL SUMMARY STATISTICS (GET /stats/summary)
# ==============================================================================


def test_13_summary_stats_empty_database(api_client):
    """GET /stats/summary returns all zero counts when registry is empty."""
    analyst_token = api_client.tokens["analyst"]
    resp = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_investigations"] == 0
    assert data["pending_approvals"] == 0
    assert data["by_status"] == {
        "pending_approval": 0,
        "completed": 0,
        "rejected": 0,
        "failed": 0,
        "indeterminate": 0,
        "inconclusive": 0,
    }
    assert data["by_risk_level"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "unassessed": 0,
        "unassigned": 0,
    }


def test_14_summary_stats_accurate_counts_and_internal_consistency(api_client):
    """GET /stats/summary counts match authoritative data and maintain sum invariants."""
    analyst_token = api_client.tokens["analyst"]
    conn = create_audit_connection(api_client.db_path)

    # 1 critical pending, 1 high completed, 1 medium rejected, 1 low failed, 1 unassigned indeterminate
    record_investigation_start(conn, "inv-1", "ransomware", "pending_approval", "critical", 98.0)
    record_investigation_start(conn, "inv-2", "phishing", "completed", "high", 72.0)
    record_investigation_start(conn, "inv-3", "brute_force", "rejected", "medium", 55.0)
    record_investigation_start(conn, "inv-4", "port_scan", "failed", "low", 15.0)
    record_investigation_start(conn, "inv-5", "unknown_alert", "indeterminate", None, None)
    conn.commit()
    conn.close()

    resp = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"})
    assert resp.status_code == 200
    data = resp.json()

    assert data["total_investigations"] == 5
    assert data["pending_approvals"] == 1

    # Verify by_status counts
    assert data["by_status"]["pending_approval"] == 1
    assert data["by_status"]["completed"] == 1
    assert data["by_status"]["rejected"] == 1
    assert data["by_status"]["failed"] == 1
    assert data["by_status"]["indeterminate"] == 1

    # Verify by_risk_level counts
    assert data["by_risk_level"]["critical"] == 1
    assert data["by_risk_level"]["high"] == 1
    assert data["by_risk_level"]["medium"] == 1
    assert data["by_risk_level"]["low"] == 1
    assert data["by_risk_level"]["unassigned"] == 1

    # Mathematical consistency invariants
    assert sum(data["by_status"].values()) == data["total_investigations"]
    assert sum(data["by_risk_level"].values()) == data["total_investigations"]
    assert data["pending_approvals"] == data["by_status"]["pending_approval"]


def test_15_summary_stats_status_transition_consistency(api_client):
    """Approval execution updates summary stats atomically, maintaining total count invariance."""
    analyst_token = api_client.tokens["analyst"]
    approver_token = api_client.tokens["approver"]

    # Create investigation
    create_resp = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://threat-transition.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    inv_id = create_resp.json()["investigation_id"]
    plan = create_resp.json()["values"]["response_plan"]

    # Initial stats: 1 total, 1 pending_approval
    s1 = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert s1["total_investigations"] == 1
    assert s1["pending_approvals"] == 1
    assert s1["by_status"]["pending_approval"] == 1
    assert s1["by_status"]["completed"] == 0

    # Approve
    api_client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan["plan_id"],
            "content_hash": plan["content_hash"],
        },
        headers={"Authorization": f"Bearer {approver_token}"},
    )

    # Post-approval stats: 1 total, 0 pending_approval, 1 completed
    s2 = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert s2["total_investigations"] == 1
    assert s2["pending_approvals"] == 0
    assert s2["by_status"]["pending_approval"] == 0
    assert s2["by_status"]["completed"] == 1


def test_16_summary_stats_indeterminate_handling(api_client):
    """Crash-reconciled indeterminate investigations are counted in stats under indeterminate."""
    analyst_token = api_client.tokens["analyst"]
    conn = create_audit_connection(api_client.db_path)

    # Seed an indeterminate record
    record_investigation_start(
        conn=conn,
        investigation_id="inv-orphaned",
        event_type="phishing",
        status="indeterminate",
        risk_level="high",
        risk_score=75.0,
    )
    conn.commit()
    conn.close()

    s = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert s["total_investigations"] == 1
    assert s["pending_approvals"] == 0
    assert s["by_status"]["indeterminate"] == 1
    assert s["by_status"]["pending_approval"] == 0


def test_17_summary_stats_restart_persistence(api_client):
    """Summary statistics persist across new TestClient instances reading from SQLite."""
    analyst_token = api_client.tokens["analyst"]

    api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://threat-persist.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )

    fresh_client = TestClient(app)
    s = fresh_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert s["total_investigations"] == 1
    assert s["pending_approvals"] == 1
    assert s["by_status"]["pending_approval"] == 1


# ==============================================================================
# SECTION 4: REGRESSION TESTS
# ==============================================================================


def test_18_regression_single_investigation_snapshot(api_client):
    """Existing GET /investigations/{id} snapshot API remains preserved and accurate."""
    analyst_token = api_client.tokens["analyst"]

    create_resp = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {"url": "http://threat-snap.invalid"}},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    inv_id = create_resp.json()["investigation_id"]

    query_resp = api_client.get(
        f"/investigations/{inv_id}",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert query_resp.status_code == 200
    data = query_resp.json()
    assert data["investigation_id"] == inv_id
    assert data["status"] == "pending_approval"
    assert "approval_gate" in data["next"]
    assert "response_plan" in data["values"]

    # Unknown ID returns 404
    not_found = api_client.get(
        "/investigations/non-existent-id",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert not_found.status_code == 404


def test_19_regression_phase10_audit_and_consumption_guarantees(api_client):
    """Phase 10 append-only audit trigger prevents UPDATE on audit_events."""
    conn = create_audit_connection(api_client.db_path)
    from backend.app.audit.schemas import AuditEventType, InvestigationStartedPayload
    from backend.app.audit.store import AuditStore
    store = AuditStore(api_client.db_path)
    store.record_event_in_transaction(
        conn=conn,
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T12:00:00+00:00",
        investigation_id="test-inv-trigger",
        component="test",
        actor="test",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=InvestigationStartedPayload(
            trigger_type="phishing",
            selected_specialists=["url_analysis"],
            priority="medium",
        ),
        idempotency_key="test-key-trigger",
    )
    conn.commit()

    import sqlite3
    with pytest.raises((sqlite3.IntegrityError, sqlite3.OperationalError), match="append-only: UPDATE prohibited"):
        conn.execute("UPDATE audit_events SET component = 'tampered' WHERE investigation_id = 'test-inv-trigger';")
    conn.close()


def test_20_regression_phase11_rbac_auditor_cannot_trigger(api_client):
    """Auditor role cannot create investigations (403 Forbidden)."""
    auditor_token = api_client.tokens["auditor"]
    resp = api_client.post(
        "/investigations",
        json={"event_type": "phishing", "raw_payload": {}},
        headers={"Authorization": f"Bearer {auditor_token}"},
    )
    assert resp.status_code == 403


# ── Phase 12 Slice 2 Remediation Tests (§F12-S2-01 to F12-S2-05) ─────────────────────


def test_21_crash_reconstruction_interrupted_pre_checkpoint(api_client):
    """F12-S2-01: Crash after INVESTIGATION_STARTED reconstructs as indeterminate, never completed."""
    from backend.app.audit.recorder import AuditRecorder
    from backend.app.audit.schemas import AuditEventType, InvestigationStartedPayload
    from backend.app.audit.store import AuditStore
    from backend.app.registry.store import sync_registry_from_authoritative_sources

    recorder = AuditRecorder(AuditStore(api_client.db_path))
    recorder.emit(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T10:00:00+00:00",
        investigation_id="crash-inv-1",
        component="supervisor",
        actor="supervisor",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=InvestigationStartedPayload(
            trigger_type="malware",
            selected_specialists=["reverse_engineering"],
            priority="high",
        ),
        idempotency_key="key-crash-1",
    )

    conn = create_audit_connection(api_client.db_path)
    # Sync from authoritative sources
    synced = sync_registry_from_authoritative_sources(conn)
    assert synced >= 1

    row = conn.execute("SELECT * FROM investigation_registry WHERE investigation_id = 'crash-inv-1';").fetchone()
    conn.close()

    assert row is not None
    d = dict(row)
    assert d["status"] == "indeterminate"
    assert d["outcome_summary"] == "INTERRUPTED_PRE_CHECKPOINT"
    assert d["completed_at"] is None


def test_22_crash_reconstruction_genuinely_completed(api_client):
    """F12-S2-01: Crash reconstruction with EXECUTION_COMPLETED assigns completed status."""
    from backend.app.audit.recorder import AuditRecorder
    from backend.app.audit.schemas import (
        AuditEventType,
        ExecutionCompletedPayload,
        InvestigationStartedPayload,
    )
    from backend.app.audit.store import AuditStore
    from backend.app.registry.store import sync_registry_from_authoritative_sources

    recorder = AuditRecorder(AuditStore(api_client.db_path))
    recorder.emit(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T10:10:00+00:00",
        investigation_id="comp-inv-1",
        component="supervisor",
        actor="supervisor",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=InvestigationStartedPayload(
            trigger_type="phishing",
            selected_specialists=["url_analysis"],
            priority="medium",
        ),
        idempotency_key="key-comp-start-1",
    )
    recorder.emit(
        event_type=AuditEventType.EXECUTION_COMPLETED,
        timestamp="2026-11-14T10:11:00+00:00",
        investigation_id="comp-inv-1",
        component="execution_engine",
        actor="execution_engine",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=ExecutionCompletedPayload(
            execution_id="exec-123",
            authorization_id="auth-123",
            decision="APPROVED",
            verified_count=1,
            total_actions=1,
            execution_hash="hash-123",
        ),
        idempotency_key="key-comp-exec-1",
    )

    conn = create_audit_connection(api_client.db_path)
    synced = sync_registry_from_authoritative_sources(conn)
    assert synced >= 1

    row = conn.execute("SELECT * FROM investigation_registry WHERE investigation_id = 'comp-inv-1';").fetchone()
    conn.close()

    assert row is not None
    d = dict(row)
    assert d["status"] == "completed"
    assert "EXECUTION_COMPLETED:" in (d["outcome_summary"] or "")
    assert d["completed_at"] == "2026-11-14T10:11:00+00:00"


def test_23_crash_reconstruction_approval_and_execution_skipped(api_client):
    """F12-S2-01: Auto-skipped investigations with EXECUTION_SKIPPED reconstruct as completed."""
    from backend.app.audit.recorder import AuditRecorder
    from backend.app.audit.schemas import (
        ApprovalSkippedPayload,
        AuditEventType,
        ExecutionSkippedPayload,
        InvestigationStartedPayload,
    )
    from backend.app.audit.store import AuditStore
    from backend.app.registry.store import sync_registry_from_authoritative_sources

    recorder = AuditRecorder(AuditStore(api_client.db_path))
    recorder.emit(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T10:20:00+00:00",
        investigation_id="skip-inv-1",
        component="supervisor",
        actor="supervisor",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=InvestigationStartedPayload(
            trigger_type="benign_scan",
            selected_specialists=["network"],
            priority="low",
        ),
        idempotency_key="key-skip-start-1",
    )
    recorder.emit(
        event_type=AuditEventType.APPROVAL_SKIPPED,
        timestamp="2026-11-14T10:20:30+00:00",
        investigation_id="skip-inv-1",
        component="approval_gate",
        actor="approval_gate",
        actor_type="system_component",
        outcome="SKIPPED",
        payload=ApprovalSkippedPayload(
            plan_id="plan-skip-1",
            skip_reason="SKIPPED_NO_ACTIONS",
        ),
        idempotency_key="key-skip-appr-1",
    )
    recorder.emit(
        event_type=AuditEventType.EXECUTION_SKIPPED,
        timestamp="2026-11-14T10:20:45+00:00",
        investigation_id="skip-inv-1",
        component="execution_engine",
        actor="execution_engine",
        actor_type="system_component",
        outcome="SKIPPED",
        payload=ExecutionSkippedPayload(
            plan_id="plan-skip-1",
            skip_reason="EMPTY_PLAN_NO_ACTIONS",
        ),
        idempotency_key="key-skip-exec-1",
    )

    conn = create_audit_connection(api_client.db_path)
    synced = sync_registry_from_authoritative_sources(conn)
    assert synced >= 1

    row = conn.execute("SELECT * FROM investigation_registry WHERE investigation_id = 'skip-inv-1';").fetchone()
    conn.close()

    assert row is not None
    d = dict(row)
    assert d["status"] == "completed"
    assert "EXECUTION_SKIPPED: EMPTY_PLAN_NO_ACTIONS" in (d["outcome_summary"] or "")


def test_24_crash_reconstruction_plan_blocked_or_denied(api_client):
    """F12-S2-01: Blocked/denied plans reconstruct as rejected."""
    from backend.app.audit.recorder import AuditRecorder
    from backend.app.audit.schemas import (
        AuditEventType,
        InvestigationStartedPayload,
        PlanBlockedPayload,
    )
    from backend.app.audit.store import AuditStore
    from backend.app.registry.store import sync_registry_from_authoritative_sources

    recorder = AuditRecorder(AuditStore(api_client.db_path))
    recorder.emit(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T10:30:00+00:00",
        investigation_id="blocked-inv-1",
        component="supervisor",
        actor="supervisor",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=InvestigationStartedPayload(
            trigger_type="suspicious_login",
            selected_specialists=["auth"],
            priority="high",
        ),
        idempotency_key="key-block-start-1",
    )
    recorder.emit(
        event_type=AuditEventType.PLAN_BLOCKED,
        timestamp="2026-11-14T10:30:30+00:00",
        investigation_id="blocked-inv-1",
        component="response_planner",
        actor="response_planner",
        actor_type="system_component",
        outcome="DENIED",
        payload=PlanBlockedPayload(
            plan_id="plan-block-1",
            blocking_rules=["R_CRITICAL_ASSET_SHUTDOWN_DISALLOWED"],
            action_count=1,
        ),
        idempotency_key="key-block-plan-1",
    )

    conn = create_audit_connection(api_client.db_path)
    synced = sync_registry_from_authoritative_sources(conn)
    assert synced >= 1

    row = conn.execute("SELECT * FROM investigation_registry WHERE investigation_id = 'blocked-inv-1';").fetchone()
    conn.close()

    assert row is not None
    d = dict(row)
    assert d["status"] == "rejected"
    assert "PLAN_BLOCKED:" in (d["outcome_summary"] or "")


def test_25_atomic_dual_table_updates_rollback_on_fault(api_client, monkeypatch):
    """F12-S2-03: Fault during terminal write rolls back both tables atomically."""
    import sqlite3
    from backend.app.api import approvals
    from backend.app.approval.schemas import ApprovalDecision, ApprovalInput
    from backend.app.execution.schemas import ExecutionResult

    conn = create_audit_connection(api_client.db_path)
    # Seed claim
    conn.execute(
        """
        INSERT INTO investigation_approvals
        (investigation_id, plan_id, content_hash, decision, approver_username, status, claimed_at)
        VALUES ('inv-atomic-fault', 'p1', 'h1', 'APPROVED', 'approver', 'CLAIMED', '2026-11-14T12:00:00Z');
        """
    )
    record_investigation_start(conn, "inv-atomic-fault", "phishing", "pending_approval")
    conn.commit()
    conn.close()

    # Mock graph resume to return success values
    def _mock_sync_resume(inv_id, appr_input):
        return {
            "values": {
                "approval_decision": ApprovalDecision(
                    approval_id="appr-1",
                    investigation_id=inv_id,
                    plan_id="p1",
                    content_hash="h1",
                    decision="APPROVED",
                    timestamp="2026-11-14T12:01:00Z",
                    reviewer_id="approver",
                ),
                "execution_result": ExecutionResult(
                    execution_id="exec-1",
                    authorization_id="auth-1",
                    decision="APPROVED",
                    verified_count=1,
                    total_actions=1,
                    action_results=[],
                    execution_hash="h-exec-1",
                ),
            }
        }
    monkeypatch.setattr(approvals, "_sync_resume_graph", _mock_sync_resume)

    # Injected fault in update_investigation_status during the transaction
    def _faulty_update(*args, **kwargs):
        raise sqlite3.OperationalError("SIMULATED_DISK_IO_FAILURE")
    monkeypatch.setattr(approvals, "update_investigation_status", _faulty_update)

    input_data = ApprovalInput(
        decision="APPROVED",
        plan_id="p1",
        content_hash="h1",
        reviewer_id="approver",
        reviewer_comment="ok",
    )

    with pytest.raises(sqlite3.OperationalError, match="SIMULATED_DISK_IO_FAILURE"):
        approvals._sync_resume_graph_worker("inv-atomic-fault", input_data, api_client.db_path)

    # Verify atomic rollback: neither table was updated to COMPLETED; both writes rolled back cleanly!
    conn = create_audit_connection(api_client.db_path)
    appr_row = dict(conn.execute("SELECT * FROM investigation_approvals WHERE investigation_id = 'inv-atomic-fault';").fetchone())
    reg_row = dict(conn.execute("SELECT * FROM investigation_registry WHERE investigation_id = 'inv-atomic-fault';").fetchone())
    conn.close()

    assert appr_row["status"] == "CLAIMED"
    assert reg_row["status"] == "pending_approval"
    assert appr_row["completed_at"] is None


def test_26_active_approval_claimed_and_resumed_consistency(api_client):
    """Corrected F12-S2-02: Truthful lifecycle semantics for PENDING, CLAIMED, RESUMED, and COMPLETED.

    Verifies:
    1. PENDING: status='pending_approval', has_pending_approval=True, queue=1, completed=0.
    2. CLAIMED: status='pending_approval' (NOT completed!), has_pending_approval=False, queue=0, completed_at=None.
    3. RESUMED: status='pending_approval' (NOT completed!), has_pending_approval=False, queue=0, completed=0.
    4. COMPLETED: transitions to 'completed' only after worker commits terminal evidence; completed_at populated.
    5. No second approval can be dispatched during CLAIMED or RESUMED (HTTP 409 Conflict).
    6. Crash during RESUMED reconciles conservatively to INDETERMINATE.
    7. REJECTED, FAILED, and INDETERMINATE states are represented truthfully with has_pending_approval=False.
    """
    analyst_token = api_client.tokens["analyst"]
    approver_token = api_client.tokens["approver"]

    conn = create_audit_connection(api_client.db_path)
    record_investigation_start(conn, "inv-active-align", "phishing", "pending_approval", "high", 75.0, plan_id="p1", content_hash="h1")
    conn.commit()
    conn.close()

    # --------------------------------------------------------------------------
    # 1. PENDING: human decision required
    # --------------------------------------------------------------------------
    invs_pending = api_client.get("/investigations", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert invs_pending["total"] == 1
    assert invs_pending["items"][0]["status"] == "pending_approval"
    assert invs_pending["items"][0]["has_pending_approval"] is True
    assert invs_pending["items"][0]["completed_at"] is None
    assert invs_pending["items"][0]["outcome_summary"] is None

    pnd_pending = api_client.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token}"}).json()
    assert pnd_pending["total"] == 1
    assert pnd_pending["items"][0]["investigation_id"] == "inv-active-align"

    stats_pending = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert stats_pending["pending_approvals"] == 1
    assert stats_pending["by_status"]["pending_approval"] == 1
    assert stats_pending["by_status"]["completed"] == 0
    assert sum(stats_pending["by_status"].values()) == stats_pending["total_investigations"]

    # --------------------------------------------------------------------------
    # 2. CLAIMED: decision accepted, worker starting (NOT completed!)
    # --------------------------------------------------------------------------
    conn = create_audit_connection(api_client.db_path)
    conn.execute(
        """
        INSERT INTO investigation_approvals
        (investigation_id, plan_id, content_hash, decision, approver_username, status, claimed_at)
        VALUES ('inv-active-align', 'p1', 'h1', 'APPROVED', 'approver', 'CLAIMED', '2026-11-14T12:00:00Z');
        """
    )
    conn.commit()
    conn.close()

    invs_claimed = api_client.get("/investigations", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert invs_claimed["total"] == 1
    # Truthful status: still in pending_approval stage, NOT completed before worker executes!
    assert invs_claimed["items"][0]["status"] == "pending_approval"
    assert invs_claimed["items"][0]["status"] != "completed"
    assert invs_claimed["items"][0]["has_pending_approval"] is False
    assert invs_claimed["items"][0]["completed_at"] is None
    assert invs_claimed["items"][0]["outcome_summary"] is None

    # Excluded from pending approvals review queue
    pnd_claimed = api_client.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token}"}).json()
    assert pnd_claimed["total"] == 0
    assert pnd_claimed["items"] == []

    # Summary statistics: pending_approvals drops to 0, by_status.pending_approval remains 1, completed remains 0
    stats_claimed = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert stats_claimed["pending_approvals"] == 0
    assert stats_claimed["by_status"]["pending_approval"] == 1
    assert stats_claimed["by_status"]["completed"] == 0
    assert sum(stats_claimed["by_status"].values()) == stats_claimed["total_investigations"]

    # Redispatch protection during CLAIMED: second approval attempt rejected
    redispatch_claimed = api_client.post(
        "/investigations/inv-active-align/approve",
        json={"decision": "APPROVED", "plan_id": "p1", "content_hash": "h1"},
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert redispatch_claimed.status_code == 409
    assert "INVESTIGATION_EXECUTION_IN_PROGRESS" in redispatch_claimed.json()["detail"]

    # --------------------------------------------------------------------------
    # 3. RESUMED: synchronous worker actively executing (NOT completed!)
    # --------------------------------------------------------------------------
    conn = create_audit_connection(api_client.db_path)
    conn.execute("UPDATE investigation_approvals SET status = 'RESUMED' WHERE investigation_id = 'inv-active-align';")
    conn.commit()
    conn.close()

    invs_resumed = api_client.get("/investigations", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    # Critical guarantee: must NOT report completed while execution worker is running
    assert invs_resumed["items"][0]["status"] == "pending_approval"
    assert invs_resumed["items"][0]["status"] != "completed"
    assert invs_resumed["items"][0]["has_pending_approval"] is False
    assert invs_resumed["items"][0]["completed_at"] is None
    assert invs_resumed["items"][0]["outcome_summary"] is None

    pnd_resumed = api_client.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token}"}).json()
    assert pnd_resumed["total"] == 0

    stats_resumed = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert stats_resumed["pending_approvals"] == 0
    assert stats_resumed["by_status"]["pending_approval"] == 1
    assert stats_resumed["by_status"]["completed"] == 0
    assert sum(stats_resumed["by_status"].values()) == stats_resumed["total_investigations"]

    # Redispatch protection during RESUMED: second approval attempt rejected
    redispatch_resumed = api_client.post(
        "/investigations/inv-active-align/approve",
        json={"decision": "APPROVED", "plan_id": "p1", "content_hash": "h1"},
        headers={"Authorization": f"Bearer {approver_token}"},
    )
    assert redispatch_resumed.status_code == 409
    assert "INVESTIGATION_EXECUTION_IN_PROGRESS" in redispatch_resumed.json()["detail"]

    # --------------------------------------------------------------------------
    # 4. COMPLETED: terminal status committed by worker
    # --------------------------------------------------------------------------
    term_time = "2026-11-14T12:00:05Z"
    term_summary = "decision=APPROVED; verified_count=1"
    conn = create_audit_connection(api_client.db_path)
    conn.execute(
        """
        UPDATE investigation_approvals
        SET status = 'COMPLETED', completed_at = ?, outcome_summary = ?
        WHERE investigation_id = 'inv-active-align';
        """,
        (term_time, term_summary),
    )
    update_investigation_status(
        conn,
        "inv-active-align",
        status="completed",
        outcome_summary=term_summary,
        completed_at=term_time,
    )
    conn.commit()
    conn.close()

    invs_completed = api_client.get("/investigations", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert invs_completed["items"][0]["status"] == "completed"
    assert invs_completed["items"][0]["has_pending_approval"] is False
    assert invs_completed["items"][0]["completed_at"] == term_time
    assert invs_completed["items"][0]["outcome_summary"] == term_summary

    stats_completed = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert stats_completed["pending_approvals"] == 0
    assert stats_completed["by_status"]["pending_approval"] == 0
    assert stats_completed["by_status"]["completed"] == 1
    assert sum(stats_completed["by_status"].values()) == stats_completed["total_investigations"]

    # --------------------------------------------------------------------------
    # 5. REJECTED, FAILED, and INDETERMINATE representation
    # --------------------------------------------------------------------------
    conn = create_audit_connection(api_client.db_path)
    record_investigation_start(conn, "inv-term-rej", "brute_force", "rejected", "medium", 50.0)
    record_investigation_start(conn, "inv-term-fail", "port_scan", "failed", "low", 20.0)
    record_investigation_start(conn, "inv-term-indet", "unknown_alert", "indeterminate", None, None)
    conn.commit()
    conn.close()

    stats_all = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert stats_all["total_investigations"] == 4
    assert stats_all["by_status"]["completed"] == 1
    assert stats_all["by_status"]["rejected"] == 1
    assert stats_all["by_status"]["failed"] == 1
    assert stats_all["by_status"]["indeterminate"] == 1
    assert stats_all["pending_approvals"] == 0
    assert sum(stats_all["by_status"].values()) == stats_all["total_investigations"]

    # --------------------------------------------------------------------------
    # 6. Crash during RESUMED reconciles conservatively to INDETERMINATE
    # --------------------------------------------------------------------------
    from backend.app.audit.recorder import AuditRecorder
    from backend.app.audit.schemas import AuditEventType, InvestigationStartedPayload
    from backend.app.audit.store import AuditStore
    from backend.app.registry.store import sync_registry_from_authoritative_sources

    recorder = AuditRecorder(AuditStore(api_client.db_path))
    recorder.emit(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T12:30:00+00:00",
        investigation_id="inv-crash-mid-resume",
        component="supervisor",
        actor="supervisor",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=InvestigationStartedPayload(
            trigger_type="phishing",
            selected_specialists=["network"],
            priority="high",
        ),
        idempotency_key="key-crash-resume-start",
    )

    conn = create_audit_connection(api_client.db_path)
    conn.execute(
        """
        INSERT INTO investigation_approvals (investigation_id, plan_id, content_hash, decision, approver_username, status, claimed_at, resumed_at)
        VALUES ('inv-crash-mid-resume', 'p-crash', 'h-crash', 'APPROVED', 'approver', 'RESUMED', '2026-11-14T12:30:10Z', '2026-11-14T12:30:11Z');
        """
    )
    # Registry sync runs on startup or reconciliation
    sync_registry_from_authoritative_sources(conn)
    conn.commit()

    crash_row = dict(conn.execute("SELECT * FROM investigation_registry WHERE investigation_id = 'inv-crash-mid-resume';").fetchone())
    conn.close()

    assert crash_row["status"] == "indeterminate"
    assert "INTERRUPTED_UNRECONCILED_RESUMED" in crash_row["outcome_summary"]


def test_27_initial_execution_failure_recorded_in_registry(api_client, monkeypatch):
    """F12-S2-05: Initial synchronous execution failure records status='failed' in registry."""
    analyst_token = api_client.tokens["analyst"]
    from backend.app.api import investigations

    def _mock_failing_sync(*args, **kwargs):
        raise RuntimeError("LLM_ORCHESTRATION_TIMEOUT: Connection refused")

    monkeypatch.setattr(investigations, "_run_initial_investigation_sync", _mock_failing_sync)

    with pytest.raises(RuntimeError, match="LLM_ORCHESTRATION_TIMEOUT"):
        api_client.post(
            "/investigations",
            json={"event_type": "phishing", "investigation_id": "failed-init-inv", "raw_payload": {}},
            headers={"Authorization": f"Bearer {analyst_token}"},
        )

    # Verify that the failed investigation was recorded in investigation_registry
    invs_resp = api_client.get("/investigations", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    failed_item = next((i for i in invs_resp["items"] if i["investigation_id"] == "failed-init-inv"), None)
    assert failed_item is not None
    assert failed_item["status"] == "failed"
    assert "LLM_ORCHESTRATION_TIMEOUT" in (failed_item["outcome_summary"] or "")

    # Verify summary stats records it as failed
    stats_resp = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"}).json()
    assert stats_resp["by_status"]["failed"] >= 1


def test_28_read_apis_do_not_reinitialize_database(api_client, monkeypatch):
    """F12-S2-04: Read endpoints (GET) do not call init_registry_db."""
    analyst_token = api_client.tokens["analyst"]
    approver_token = api_client.tokens["approver"]
    from backend.app.registry import store

    def _forbidden_init(*args, **kwargs):
        raise AssertionError("FORBIDDEN_INIT_CALLED_ON_READ_PATH")

    monkeypatch.setattr(store, "init_registry_db", _forbidden_init)

    # GET /investigations
    resp1 = api_client.get("/investigations", headers={"Authorization": f"Bearer {analyst_token}"})
    assert resp1.status_code == 200

    # GET /approvals/pending
    resp2 = api_client.get("/approvals/pending", headers={"Authorization": f"Bearer {approver_token}"})
    assert resp2.status_code == 200

    # GET /stats/summary
    resp3 = api_client.get("/stats/summary", headers={"Authorization": f"Bearer {analyst_token}"})
    assert resp3.status_code == 200
