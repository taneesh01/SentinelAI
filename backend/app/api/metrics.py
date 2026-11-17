"""
Prometheus Metrics API Endpoint.

Phase 14.4:
- Exposes Prometheus-compatible text format at GET /metrics.
- Protected by deny-by-default RBAC requiring INVESTIGATIONS_READ permission.
- Dynamic gauge sampling prior to text exposition.
- Strictly bounded cardinality; zero secrets, tokens, or evidence content exposed.
"""
from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, Response

from backend.app.audit.store import DEFAULT_AUDIT_DB_PATH, create_audit_connection
from backend.app.auth.dependencies import require_permission
from backend.app.auth.schemas import Permission, UserRecord
from backend.app.core.config import get_settings
from backend.app.execution.admission import get_admission_controller
from backend.app.execution.ownership import active_worker_count
from backend.app.llm.circuit_breaker import CircuitState, get_circuit_breaker
from backend.app.observability.metrics import (
    ADMISSION_CAPACITY_UTILIZATION,
    APP_READINESS,
    BUFFER_ITEMS,
    CIRCUIT_BREAKER_STATE,
    DB_CONNECTED,
    INVESTIGATIONS_ACTIVE,
    INVESTIGATIONS_QUEUED,
    WORKERS_ACTIVE,
    get_metrics_registry,
)

router = APIRouter(tags=["Observability"])

# Bounded status label vocabulary matching ingestion_buffer CHECK constraint
BUFFER_STATUS_LABELS: tuple[str, ...] = (
    "queued",
    "processing",
    "completed",
    "failed",
    "corrupted",
    "indeterminate",
)


def _refresh_dynamic_gauges() -> None:
    """Sample live system state to update Prometheus gauges prior to text generation."""
    settings = get_settings()
    db_path = settings.audit_db_path or DEFAULT_AUDIT_DB_PATH

    # 1. Database connectivity & bounded ingestion buffer counts
    db_ok = 0.0
    buffer_counts: dict[str, float] = {st: 0.0 for st in BUFFER_STATUS_LABELS}
    try:
        conn = create_audit_connection(db_path)
        try:
            conn.execute("SELECT 1;").fetchone()
            db_ok = 1.0
            # Sample current counts across all bounded buffer statuses (resetting 0-row labels)
            try:
                cur = conn.execute(
                    "SELECT status, COUNT(*) FROM ingestion_buffer GROUP BY status;"
                )
                for row in cur.fetchall():
                    st = str(row[0]).lower()
                    if st in buffer_counts:
                        buffer_counts[st] = float(row[1])
            except sqlite3.OperationalError:
                # ingestion_buffer table not yet initialized; keep all bounded counts at 0.0
                pass
        finally:
            conn.close()
    except Exception:
        db_ok = 0.0
    DB_CONNECTED.set(db_ok)
    if db_ok == 1.0:
        for st, cnt in buffer_counts.items():
            BUFFER_ITEMS.set(cnt, labels={"status": st})

    # 2. Worker concurrency
    WORKERS_ACTIVE.set(float(active_worker_count()))

    # 3. Admission controller capacity & queues
    adm = get_admission_controller()
    adm_stats = adm.snapshot_metrics()
    INVESTIGATIONS_ACTIVE.set(float(adm_stats["active"]))
    INVESTIGATIONS_QUEUED.set(float(adm_stats["queued"]))
    ADMISSION_CAPACITY_UTILIZATION.set(float(adm_stats["capacity_utilization"]))

    # 4. Circuit breaker state
    cb = get_circuit_breaker()
    curr_state = cb.state
    CIRCUIT_BREAKER_STATE.set(1.0 if curr_state == CircuitState.CLOSED else 0.0, labels={"circuit_state": "closed"})
    CIRCUIT_BREAKER_STATE.set(1.0 if curr_state == CircuitState.OPEN else 0.0, labels={"circuit_state": "open"})
    CIRCUIT_BREAKER_STATE.set(1.0 if curr_state == CircuitState.HALF_OPEN else 0.0, labels={"circuit_state": "half_open"})

    # 5. Overall App Readiness
    is_ready = (
        db_ok == 1.0
        and not adm_stats["is_shutting_down"]
        and adm_stats["admitted"] < adm_stats["max_admitted"]
    )
    APP_READINESS.set(1.0 if is_ready else 0.0)


@router.get("/metrics")
async def get_prometheus_metrics(
    current_user: UserRecord = Depends(require_permission(Permission.INVESTIGATIONS_READ)),
) -> Response:
    """Export Prometheus text-formatted operational metrics.

    Requires INVESTIGATIONS_READ permission (accessible to all authenticated roles).
    Excludes sensitive inputs, secrets, and raw evidence payloads.
    """
    _refresh_dynamic_gauges()
    registry = get_metrics_registry()
    content = registry.generate_prometheus_text()
    return Response(
        content=content,
        media_type="text/plain; version=0.0.4; charset=utf-8",
        headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
    )
