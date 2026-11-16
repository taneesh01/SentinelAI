"""
Phase 12 Investigation Registry SQLite Persistence Store.

Locked Contract:
- Dedicated investigation_registry table in the unified SQLite audit database.
- Bounded, indexed read queries for paginated listing, pending approvals, and operational statistics.
- Strict transactional consistency with investigation_approvals and audit_events.
- Zero private credentials, zero internal LLM reasoning, zero prompt exposure.
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any, Sequence

from backend.app.registry.schemas import (
    InvestigationRiskLevel,
    InvestigationStatus,
    InvestigationSummary,
    PendingApprovalItem,
    SummaryStatsResponse,
)

_CREATE_REGISTRY_TABLE_SQL = """\
CREATE TABLE IF NOT EXISTS investigation_registry (
    investigation_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending_approval', 'completed', 'rejected', 'failed', 'indeterminate', 'inconclusive')),
    risk_level TEXT CHECK(risk_level IS NULL OR risk_level IN ('low', 'medium', 'high', 'critical', 'unassessed')),
    risk_score REAL CHECK(risk_score IS NULL OR (risk_score >= 0.0 AND risk_score <= 100.0)),
    plan_id TEXT,
    content_hash TEXT,
    actions_summary TEXT,
    valid_until TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    outcome_summary TEXT,
    is_test INTEGER NOT NULL DEFAULT 0 CHECK(is_test IN (0, 1))
);
"""

_CREATE_REGISTRY_INDEXES_SQL = """\
CREATE INDEX IF NOT EXISTS idx_inv_reg_status ON investigation_registry(status);
CREATE INDEX IF NOT EXISTS idx_inv_reg_risk_level ON investigation_registry(risk_level);
CREATE INDEX IF NOT EXISTS idx_inv_reg_created_at ON investigation_registry(created_at);
CREATE INDEX IF NOT EXISTS idx_inv_reg_status_created ON investigation_registry(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_inv_reg_is_test ON investigation_registry(is_test);
"""

TEST_INVESTIGATION_PREFIXES: tuple[str, ...] = (
    "test-",
    "demo-",
    "debug-",
    "mock-",
    "inv-mock-",
    "inv-test-",
    "inv-pg1-",
    "inv-tu1-",
    "inv-proc-demo-",
    "inv-e2e-",
    "inv-mem-",
    "inv-pause-",
    "inv-resume-",
    "inv-secops-",
    "inv-fresh-",
    "inv-url-",
    "inv-email-",
    "inv-mixed-",
    "inv-unclass-",
    "inv-full-",
    "inv-inv-",
)

EXPLICIT_TEST_INVESTIGATION_IDS: frozenset[str] = frozenset([
    "inv-1",
    "unknown",
    "4222c5ac-45f7-4db5-99a8-9ca3204e1534",
])


def is_test_investigation_id(investigation_id: str) -> bool:
    """Determine whether an investigation identifier originated from test fixtures,
    startup seed scripts, or demo runs."""
    inv_lower = investigation_id.lower().strip()
    if inv_lower in EXPLICIT_TEST_INVESTIGATION_IDS:
        return True
    return any(inv_lower.startswith(prefix) for prefix in TEST_INVESTIGATION_PREFIXES)


def ensure_registry_table(conn: sqlite3.Connection) -> None:
    """Ensure investigation_registry table and indexes exist without executing backfill."""
    # Check if table already exists with outdated CHECK constraint
    table_row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='investigation_registry';"
    ).fetchone()
    if table_row and table_row[0] and ("inconclusive" not in table_row[0] or "unassessed" not in table_row[0]):
        # Perform atomic table migration to update CHECK constraint
        conn.execute("ALTER TABLE investigation_registry RENAME TO _investigation_registry_old;")
        conn.execute(_CREATE_REGISTRY_TABLE_SQL)
        old_cols = [r[1] for r in conn.execute("PRAGMA table_info(_investigation_registry_old);").fetchall()]
        is_test_expr = "is_test" if "is_test" in old_cols else "0 AS is_test"
        conn.execute(f"""
            INSERT INTO investigation_registry (
                investigation_id, event_type, status, risk_level, risk_score,
                plan_id, content_hash, actions_summary, valid_until,
                created_at, updated_at, completed_at, outcome_summary, is_test
            )
            SELECT
                investigation_id, event_type, status, risk_level, risk_score,
                plan_id, content_hash, actions_summary, valid_until,
                created_at, updated_at, completed_at, outcome_summary, {is_test_expr}
            FROM _investigation_registry_old;
        """)
        conn.execute("DROP TABLE _investigation_registry_old;")
        conn.executescript(_CREATE_REGISTRY_INDEXES_SQL)
        return

    conn.execute(_CREATE_REGISTRY_TABLE_SQL)
    # Check if is_test column exists for existing tables created before migration
    cur = conn.execute("PRAGMA table_info(investigation_registry);")
    cols = [r[1] for r in cur.fetchall()]
    if "is_test" not in cols:
        conn.execute("ALTER TABLE investigation_registry ADD COLUMN is_test INTEGER NOT NULL DEFAULT 0;")
    conn.executescript(_CREATE_REGISTRY_INDEXES_SQL)


def init_registry_db(conn: sqlite3.Connection) -> None:
    """Initialize investigation_registry table, indexes, and sync with existing authoritative data."""
    ensure_registry_table(conn)
    sync_registry_from_authoritative_sources(conn)
    # Re-classify existing known test and demonstration records
    classify_cursor = conn.execute("SELECT investigation_id FROM investigation_registry WHERE is_test = 0;")
    for row in classify_cursor.fetchall():
        inv_id = row[0]
        if is_test_investigation_id(inv_id):
            conn.execute("UPDATE investigation_registry SET is_test = 1 WHERE investigation_id = ?;", (inv_id,))
    conn.commit()


def record_investigation_start(
    conn: sqlite3.Connection,
    investigation_id: str,
    event_type: str,
    status: InvestigationStatus,
    risk_level: InvestigationRiskLevel | None = None,
    risk_score: float | None = None,
    plan_id: str | None = None,
    content_hash: str | None = None,
    actions_summary: Sequence[dict[str, Any]] | None = None,
    valid_until: str | None = None,
    created_at: str | None = None,
    is_test: bool | None = None,
    outcome_summary: str | None = None,
    completed_at: str | None = None,
) -> None:
    """Insert or update investigation in the registry."""
    ensure_registry_table(conn)
    now_str = created_at or datetime.now(timezone.utc).isoformat()
    actions_json = json.dumps(list(actions_summary)) if actions_summary is not None else "[]"
    is_test_val = 1 if (is_test if is_test is not None else is_test_investigation_id(investigation_id)) else 0

    conn.execute(
        """
        INSERT INTO investigation_registry (
            investigation_id, event_type, status, risk_level, risk_score,
            plan_id, content_hash, actions_summary, valid_until,
            created_at, updated_at, completed_at, outcome_summary, is_test
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(investigation_id) DO UPDATE SET
            event_type = excluded.event_type,
            status = excluded.status,
            risk_level = excluded.risk_level,
            risk_score = excluded.risk_score,
            plan_id = excluded.plan_id,
            content_hash = excluded.content_hash,
            actions_summary = excluded.actions_summary,
            valid_until = excluded.valid_until,
            updated_at = excluded.updated_at,
            completed_at = COALESCE(excluded.completed_at, investigation_registry.completed_at),
            outcome_summary = COALESCE(excluded.outcome_summary, investigation_registry.outcome_summary),
            is_test = excluded.is_test;
        """,
        (
            investigation_id,
            event_type,
            status,
            risk_level,
            risk_score,
            plan_id,
            content_hash,
            actions_json,
            valid_until,
            now_str,
            now_str,
            completed_at,
            outcome_summary,
            is_test_val,
        ),
    )


def update_investigation_status(
    conn: sqlite3.Connection,
    investigation_id: str,
    status: InvestigationStatus,
    outcome_summary: str | None = None,
    completed_at: str | None = None,
) -> None:
    """Update lifecycle status and outcome in the registry."""
    ensure_registry_table(conn)
    now_str = datetime.now(timezone.utc).isoformat()
    term_at = completed_at or now_str

    conn.execute(
        """
        UPDATE investigation_registry
        SET status = ?,
            outcome_summary = COALESCE(?, outcome_summary),
            completed_at = ?,
            updated_at = ?
        WHERE investigation_id = ?;
        """,
        (status, outcome_summary, term_at, now_str, investigation_id),
    )


def query_investigations(
    conn: sqlite3.Connection,
    limit: int = 20,
    offset: int = 0,
    status: str | None = None,
    risk_level: str | None = None,
    created_after: str | None = None,
    created_before: str | None = None,
    is_test: bool | None = None,
    include_test: bool = True,
) -> tuple[int, list[InvestigationSummary]]:
    """Query paginated investigation summaries with optional filtering and deterministic ordering."""
    conditions: list[str] = []
    params: list[Any] = []

    if is_test is not None:
        conditions.append("r.is_test = ?")
        params.append(1 if is_test else 0)
    elif not include_test:
        conditions.append("r.is_test = 0")

    if status is not None:
        conditions.append("LOWER(r.status) = LOWER(?)")
        params.append(status.strip())

    if risk_level is not None:
        conditions.append("LOWER(r.risk_level) = LOWER(?)")
        params.append(risk_level.strip())

    if created_after is not None:
        conditions.append("r.created_at >= ?")
        params.append(created_after.strip())

    if created_before is not None:
        conditions.append("r.created_at <= ?")
        params.append(created_before.strip())

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

    from_clause = """\
        FROM investigation_registry r
        LEFT JOIN investigation_approvals a ON r.investigation_id = a.investigation_id\
    """

    # Count total matching rows
    count_sql = f"SELECT COUNT(*) {from_clause} {where_clause};"
    total = conn.execute(count_sql, params).fetchone()[0]

    # Query page items with deterministic tie-breaker
    items_sql = f"""
        SELECT
            r.investigation_id,
            r.event_type,
            r.status,
            r.risk_level,
            r.risk_score,
            r.plan_id,
            r.content_hash,
            r.actions_summary,
            r.valid_until,
            r.created_at,
            r.updated_at,
            r.completed_at,
            r.outcome_summary,
            COALESCE(r.is_test, 0) AS is_test,
            CASE
                WHEN r.status = 'pending_approval' AND (
                    a.status IS NULL OR a.status NOT IN (
                        'CLAIMED', 'RESUMED', 'COMPLETED', 'REJECTED', 'FAILED', 'INDETERMINATE', 'INTERRUPTED_CHECKPOINT_LOST'
                    )
                ) THEN 1
                ELSE 0
            END AS is_pending_approval
        {from_clause}
        {where_clause}
        ORDER BY r.created_at DESC, r.investigation_id ASC
        LIMIT ? OFFSET ?;
    """
    page_params = params + [limit, offset]
    cursor = conn.execute(items_sql, page_params)
    rows = cursor.fetchall()

    items = []
    for r in rows:
        d = dict(r)
        items.append(
            InvestigationSummary(
                investigation_id=d["investigation_id"],
                event_type=d["event_type"],
                status=d["status"],
                risk_level=d["risk_level"],
                risk_score=d["risk_score"],
                plan_id=d["plan_id"],
                content_hash=d["content_hash"],
                has_pending_approval=bool(d["is_pending_approval"]),
                created_at=d["created_at"],
                updated_at=d["updated_at"],
                completed_at=d["completed_at"],
                outcome_summary=d["outcome_summary"],
                is_test=bool(d.get("is_test", 0)),
            )
        )

    return total, items


def query_pending_approvals(
    conn: sqlite3.Connection,
    limit: int = 20,
    offset: int = 0,
) -> tuple[int, list[PendingApprovalItem]]:
    """Query paginated pending approvals awaiting human decision."""
    from_where_clause = """
        FROM investigation_registry r
        LEFT JOIN investigation_approvals a ON r.investigation_id = a.investigation_id
        WHERE r.status = 'pending_approval'
          AND (
              a.status IS NULL OR a.status NOT IN (
                  'CLAIMED', 'RESUMED', 'COMPLETED', 'REJECTED', 'FAILED', 'INDETERMINATE', 'INTERRUPTED_CHECKPOINT_LOST'
              )
          )
    """
    count_sql = f"SELECT COUNT(*) {from_where_clause};"
    total = conn.execute(count_sql).fetchone()[0]

    items_sql = f"""
        SELECT r.*
        {from_where_clause}
        ORDER BY r.created_at DESC, r.investigation_id ASC
        LIMIT ? OFFSET ?;
    """
    cursor = conn.execute(items_sql, (limit, offset))
    rows = cursor.fetchall()

    items = []
    for r in rows:
        d = dict(r)
        raw_actions = d["actions_summary"]
        actions_list = json.loads(raw_actions) if raw_actions else []
        items.append(
            PendingApprovalItem(
                investigation_id=d["investigation_id"],
                plan_id=d["plan_id"] or "",
                content_hash=d["content_hash"] or "",
                risk_score=d["risk_score"] or 0.0,
                risk_level=d["risk_level"] or "unknown",
                actions_summary=actions_list,
                valid_until=d["valid_until"] or "",
                created_at=d["created_at"],
            )
        )

    return total, items


def query_summary_stats(
    conn: sqlite3.Connection,
    is_test: bool | None = None,
    include_test: bool = True,
) -> SummaryStatsResponse:
    """Compute aggregate operational statistics from persistent authoritative registry data."""
    ensure_registry_table(conn)

    # Count total test/demo investigations in registry
    test_count_row = conn.execute("SELECT COUNT(*) FROM investigation_registry WHERE is_test = 1;").fetchone()
    total_test_investigations = test_count_row[0] if test_count_row else 0

    where_filter = ""
    params: list[Any] = []
    if is_test is not None:
        where_filter = "WHERE is_test = ?"
        params.append(1 if is_test else 0)
    elif not include_test:
        where_filter = "WHERE is_test = 0"

    total_sql = f"SELECT COUNT(*) FROM investigation_registry {where_filter};"
    total = conn.execute(total_sql, params).fetchone()[0]

    by_status: dict[str, int] = {
        "pending_approval": 0,
        "completed": 0,
        "rejected": 0,
        "failed": 0,
        "indeterminate": 0,
        "inconclusive": 0,
    }
    status_sql = f"""
        SELECT status, COUNT(*)
        FROM investigation_registry
        {where_filter}
        GROUP BY status;
    """
    status_cursor = conn.execute(status_sql, params)
    for row in status_cursor.fetchall():
        st = row[0]
        cnt = row[1]
        if st in by_status:
            by_status[st] = cnt

    by_risk_level: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "unassessed": 0,
        "unassigned": 0,
    }
    risk_sql = f"SELECT risk_level, COUNT(*) FROM investigation_registry {where_filter} GROUP BY risk_level;"
    risk_cursor = conn.execute(risk_sql, params)
    for row in risk_cursor.fetchall():
        rl = row[0]
        cnt = row[1]
        if rl in by_risk_level:
            by_risk_level[rl] = cnt
        elif rl is None:
            by_risk_level["unassigned"] = cnt
        else:
            by_risk_level[rl] = cnt

    pending_where = "WHERE r.status = 'pending_approval' AND (a.status IS NULL OR a.status NOT IN ('CLAIMED', 'RESUMED', 'COMPLETED', 'REJECTED', 'FAILED', 'INDETERMINATE', 'INTERRUPTED_CHECKPOINT_LOST'))"
    if is_test is not None:
        pending_where += f" AND r.is_test = {1 if is_test else 0}"
    elif not include_test:
        pending_where += " AND r.is_test = 0"

    pending_sql = f"""
        SELECT COUNT(*)
        FROM investigation_registry r
        LEFT JOIN investigation_approvals a ON r.investigation_id = a.investigation_id
        {pending_where};
    """
    pending_count = conn.execute(pending_sql).fetchone()[0]

    return SummaryStatsResponse(
        total_investigations=total,
        pending_approvals=pending_count,
        by_status=by_status,
        by_risk_level=by_risk_level,
        total_test_investigations=total_test_investigations,
    )


def sync_registry_from_authoritative_sources(conn: sqlite3.Connection) -> int:
    """Backfill missing investigation_registry entries from authoritative audit and approval tables."""
    has_audit = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_events';"
    ).fetchone()
    if not has_audit:
        return 0

    cursor = conn.execute("""
        SELECT DISTINCT a.investigation_id, a.timestamp, a.payload
        FROM audit_events a
        WHERE a.event_type = 'INVESTIGATION_STARTED'
          AND a.investigation_id NOT IN (SELECT investigation_id FROM investigation_registry);
    """)
    unregistered = cursor.fetchall()
    count = 0
    for row in unregistered:
        inv_id = row[0]
        created_at = row[1]
        payload = json.loads(row[2]) if isinstance(row[2], str) else (row[2] or {})
        event_type = payload.get("event_type", "unknown")

        appr = conn.execute(
            "SELECT * FROM investigation_approvals WHERE investigation_id = ?;", (inv_id,)
        ).fetchone()

        status: InvestigationStatus = "indeterminate"
        outcome_summary: str | None = None
        completed_at: str | None = None
        plan_id: str | None = None
        content_hash: str | None = None

        if appr:
            appr_d = dict(appr)
            plan_id = appr_d.get("plan_id")
            content_hash = appr_d.get("content_hash")
            completed_at = appr_d.get("completed_at")
            outcome_summary = appr_d.get("outcome_summary")
            st = appr_d.get("status", "")
            if st == "COMPLETED":
                status = "completed"
            elif st == "REJECTED":
                status = "rejected"
            elif st == "FAILED":
                status = "failed"
            elif st in ("INDETERMINATE", "INTERRUPTED_CHECKPOINT_LOST"):
                status = "indeterminate"
            elif st in ("CLAIMED", "RESUMED"):
                # Interrupted mid-claim before reconciliation
                status = "indeterminate"
                outcome_summary = outcome_summary or f"INTERRUPTED_UNRECONCILED_{st}"
        else:
            # Check for terminal execution events in audit_events (§F12-S2-01)
            exec_completed = conn.execute(
                "SELECT timestamp, payload FROM audit_events WHERE investigation_id = ? AND event_type = 'EXECUTION_COMPLETED' ORDER BY sequence_number DESC LIMIT 1;",
                (inv_id,),
            ).fetchone()

            exec_skipped = conn.execute(
                "SELECT timestamp, payload FROM audit_events WHERE investigation_id = ? AND event_type = 'EXECUTION_SKIPPED' ORDER BY sequence_number DESC LIMIT 1;",
                (inv_id,),
            ).fetchone()

            exec_denied = conn.execute(
                "SELECT timestamp, payload FROM audit_events WHERE investigation_id = ? AND event_type = 'EXECUTION_DENIED' ORDER BY sequence_number DESC LIMIT 1;",
                (inv_id,),
            ).fetchone()

            appr_denied = conn.execute(
                "SELECT timestamp, payload FROM audit_events WHERE investigation_id = ? AND event_type = 'APPROVAL_DENIED' ORDER BY sequence_number DESC LIMIT 1;",
                (inv_id,),
            ).fetchone()

            plan_blocked = conn.execute(
                "SELECT timestamp, payload FROM audit_events WHERE investigation_id = ? AND event_type = 'PLAN_BLOCKED' ORDER BY sequence_number DESC LIMIT 1;",
                (inv_id,),
            ).fetchone()

            appr_req = conn.execute(
                "SELECT timestamp, payload FROM audit_events WHERE investigation_id = ? AND event_type = 'APPROVAL_REQUESTED' ORDER BY sequence_number DESC LIMIT 1;",
                (inv_id,),
            ).fetchone()

            if exec_completed:
                status = "completed"
                completed_at = exec_completed[0]
                payload_data = json.loads(exec_completed[1]) if isinstance(exec_completed[1], str) else (exec_completed[1] or {})
                dec = payload_data.get("decision", "UNKNOWN")
                ver = payload_data.get("verified_count", 0)
                tot = payload_data.get("total_actions", 0)
                outcome_summary = f"EXECUTION_COMPLETED: decision={dec}, verified={ver}/{tot}"
            elif exec_skipped:
                status = "completed"
                completed_at = exec_skipped[0]
                payload_data = json.loads(exec_skipped[1]) if isinstance(exec_skipped[1], str) else (exec_skipped[1] or {})
                reason = payload_data.get("skip_reason", "NO_ACTIONS_REQUIRED")
                outcome_summary = f"EXECUTION_SKIPPED: {reason}"
            elif exec_denied:
                status = "rejected"
                completed_at = exec_denied[0]
                payload_data = json.loads(exec_denied[1]) if isinstance(exec_denied[1], str) else (exec_denied[1] or {})
                reason = payload_data.get("denial_reason", "EXECUTION_DENIED")
                outcome_summary = f"EXECUTION_DENIED: {reason}"
            elif appr_denied:
                status = "rejected"
                completed_at = appr_denied[0]
                payload_data = json.loads(appr_denied[1]) if isinstance(appr_denied[1], str) else (appr_denied[1] or {})
                reasons = payload_data.get("denial_reasons", ["APPROVAL_DENIED"])
                reason_str = reasons[0] if reasons else "APPROVAL_DENIED"
                outcome_summary = f"APPROVAL_DENIED: {reason_str}"
            elif plan_blocked:
                status = "rejected"
                completed_at = plan_blocked[0]
                payload_data = json.loads(plan_blocked[1]) if isinstance(plan_blocked[1], str) else (plan_blocked[1] or {})
                reason = payload_data.get("block_reason", "POLICY_BLOCKED")
                outcome_summary = f"PLAN_BLOCKED: {reason}"
            elif appr_req:
                status = "pending_approval"
                p_payload = json.loads(appr_req[1]) if isinstance(appr_req[1], str) else (appr_req[1] or {})
                plan_id = p_payload.get("plan_id")
                content_hash = p_payload.get("content_hash")
            else:
                # Interrupted before reaching approval gate or terminal execution
                status = "indeterminate"
                outcome_summary = "INTERRUPTED_PRE_CHECKPOINT"

        if not plan_id or not content_hash:
            plan_val = conn.execute(
                "SELECT payload FROM audit_events WHERE investigation_id = ? AND event_type IN ('PLAN_VALIDATED', 'PLAN_BLOCKED') ORDER BY sequence_number DESC LIMIT 1;",
                (inv_id,),
            ).fetchone()
            if plan_val:
                pv_data = json.loads(plan_val[0]) if isinstance(plan_val[0], str) else (plan_val[0] or {})
                plan_id = plan_id or pv_data.get("plan_id")
                content_hash = content_hash or pv_data.get("content_hash")

        risk_row = conn.execute(
            "SELECT payload FROM audit_events WHERE investigation_id = ? AND event_type = 'RISK_ASSESSED' ORDER BY sequence_number DESC LIMIT 1;",
            (inv_id,),
        ).fetchone()
        risk_score = None
        risk_level = None
        if risk_row:
            r_payload = json.loads(risk_row[0]) if isinstance(risk_row[0], str) else risk_row[0]
            risk_score = r_payload.get("risk_score")
            risk_level = r_payload.get("risk_level")
            if risk_level == "unassessed":
                status = "inconclusive"
                outcome_summary = "INCONCLUSIVE: Specialist analysis failed or timed out; risk unassessed"

        is_test_val = 1 if is_test_investigation_id(inv_id) else 0
        conn.execute(
            """
            INSERT OR IGNORE INTO investigation_registry (
                investigation_id, event_type, status, risk_level, risk_score,
                plan_id, content_hash, actions_summary, valid_until,
                created_at, updated_at, completed_at, outcome_summary, is_test
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                inv_id,
                event_type,
                status,
                risk_level,
                risk_score,
                plan_id,
                content_hash,
                "[]",
                None,
                created_at,
                completed_at or created_at,
                completed_at,
                outcome_summary,
                is_test_val,
            ),
        )
        count += 1
    return count
