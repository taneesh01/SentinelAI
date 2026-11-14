"""
Phase 12 Operational Statistics API Endpoints.

Locked Contract:
- GET /stats/summary: Aggregate operational counts by status, severity/risk, and pending approvals.
- Grounded in persistent, authoritative investigation registry data.
- Enforces deny-by-default RBAC via INVESTIGATIONS_READ permission.
- Strictly read-only, non-mutating, zero secrets or credentials exposed.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.app.audit.store import DEFAULT_AUDIT_DB_PATH, create_audit_connection
from backend.app.auth.dependencies import require_permission
from backend.app.auth.schemas import Permission, UserRecord
from backend.app.core.config import get_settings
from backend.app.registry.schemas import SummaryStatsResponse
from backend.app.registry.store import query_summary_stats

router = APIRouter(tags=["Statistics"])


@router.get("/stats/summary", response_model=SummaryStatsResponse)
async def get_summary_statistics(
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_READ)),
) -> SummaryStatsResponse:
    """Retrieve operational summary statistics across all recorded investigations.

    Requires INVESTIGATIONS_READ permission (accessible to all authenticated roles).
    """
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH
    conn = create_audit_connection(db_path)
    try:
        return query_summary_stats(conn)
    finally:
        conn.close()
