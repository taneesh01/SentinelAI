# Phase 12 Slice 2: Investigation Registry & Enhanced Read APIs Specification

This document specifies the persistent investigation registry and enhanced read APIs introduced in Phase 12 Slice 2 of SentinelAI.

---

## 1. Architectural Model & Persistence Strategy

### 1.1 Separation of Authoritative State vs Relational Read Index
- **Authoritative Cryptographic Log (`audit_events`)**: Immutable, append-only SHA-256 hash chain recording every discrete lifecycle event (`INVESTIGATION_STARTED`, `RISK_ASSESSED`, `PLAN_VALIDATED`, `APPROVAL_REQUESTED`, `APPROVAL_GRANTED`, `EXECUTION_STARTED`, `ACTION_VERIFIED`, etc.). Protected by database triggers prohibiting `UPDATE` and `DELETE`.
- **Authoritative At-Most-Once Consumption (`approval_consumption`)**: Primary-key locked SQLite ledger guaranteeing single-dispatch execution.
- **Authoritative Approval Lifecycle (`investigation_approvals`)**: Strongly-typed state machine recording claims, review identity, decisions, and terminal outcomes.
- **Authoritative State Serialization (`checkpoints`, `writes`)**: LangGraph `SqliteSaver` binary MsgPack checkpoints for cross-process graph resumption.
- **Relational Read Projection (`investigation_registry`)**: Structured relational index in the shared SQLite database (`settings.audit_db_path`). Enables $O(\log N)$ indexed range queries, deterministic ordering, paginated filtering, and summary aggregations without deserializing checkpointer BLOBs or performing full table scans over `audit_events`.

### 1.2 DDL Schema: `investigation_registry`
```sql
CREATE TABLE IF NOT EXISTS investigation_registry (
    investigation_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending_approval', 'completed', 'rejected', 'failed', 'indeterminate')),
    risk_level TEXT CHECK(risk_level IS NULL OR risk_level IN ('low', 'medium', 'high', 'critical')),
    risk_score REAL CHECK(risk_score IS NULL OR (risk_score >= 0.0 AND risk_score <= 100.0)),
    plan_id TEXT,
    content_hash TEXT,
    actions_summary TEXT,
    valid_until TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    outcome_summary TEXT
);

CREATE INDEX IF NOT EXISTS idx_inv_reg_status ON investigation_registry(status);
CREATE INDEX IF NOT EXISTS idx_inv_reg_risk_level ON investigation_registry(risk_level);
CREATE INDEX IF NOT EXISTS idx_inv_reg_created_at ON investigation_registry(created_at);
CREATE INDEX IF NOT EXISTS idx_inv_reg_status_created ON investigation_registry(status, created_at DESC);
```

### 1.3 Lifecycle & Crash Recovery Synchronization
- **New Investigation (`POST /investigations`)**: Inserted with `status = 'pending_approval'` (if paused at `approval_gate`) or `status = 'completed'` (if no actions require human approval). Includes canonical `plan_id`, `content_hash`, `risk_score`, `risk_level`, `valid_until`, and projected `actions_summary`. If initial execution raises an exception, the failure is caught and recorded with `status = 'failed'` (§F12-S2-05).
- **Approval Completed / Rejected / Failed**: Transitioned atomically across `investigation_approvals` and `investigation_registry` within a single `BEGIN IMMEDIATE` transaction on the worker thread (§F12-S2-03).
- **Active Approval Lifecycle Semantics (`CLAIMED` / `RESUMED`)**: An investigation whose approval is claimed or resumed by an execution worker remains in persisted registry status `pending_approval` until the worker atomically commits terminal completion. It is **never** presented as `completed` while execution is underway. However, `has_pending_approval` evaluates to `false` because human review is no longer outstanding. It immediately leaves the `GET /approvals/pending` queue and the `pending_approvals` count drops to 0 (§F12-S2-02).
- **Authoritative Crash Reconstruction (`sync_registry_from_authoritative_sources`)**: Never reconstructs success from the mere absence of an approval request. Explicit terminal evidence (`EXECUTION_COMPLETED` or `EXECUTION_SKIPPED`) is strictly required before assigning `completed`. Interrupted executions lacking terminal audit evidence reconstruct as `status = 'indeterminate'` with `outcome_summary = 'INTERRUPTED_PRE_CHECKPOINT'` (§F12-S2-01).
- **Read Path Purity**: GET request handlers (`/investigations`, `/approvals/pending`, `/stats/summary`) are strictly read-only and never execute DDL or backfill sync queries (§F12-S2-04).
- **Startup Crash Reconciliation (`reconcile_startup_claims`)**: Any interrupted claims lingering in `RESUMED` or `CLAIMED` without terminal verification are reconciled into `status = 'indeterminate'`.

---

## 2. API Endpoints Specification

### 2.1 Paginated Investigation Listing

`GET /investigations`

#### Authorization
- **Required Permission**: `Permission.INVESTIGATIONS_READ` (`investigations:read`).
- **Permitted Roles**: `administrator`, `security_analyst`, `security_approver`, `auditor`.
- **Unauthenticated**: `401 Unauthorized`.

#### Query Parameters
| Parameter | Type | Default | Constraints | Description |
|---|---|---|---|---|
| `limit` | integer | `20` | `1 <= limit <= 100` | Maximum page size. |
| `offset` | integer | `0` | `offset >= 0` | Page item offset. |
| `status` | string | `None` | Case-insensitive: `pending_approval`, `completed`, `rejected`, `failed`, `indeterminate` | Lifecycle status filter. |
| `risk_level` | string | `None` | Case-insensitive: `low`, `medium`, `high`, `critical` | Deterministic risk level filter. |
| `severity` | string | `None` | Alias for `risk_level` | Backward-compatible alias. |
| `created_after` | string | `None` | ISO 8601 UTC string (e.g. `2026-11-01T00:00:00Z`) | Filter investigations created on or after timestamp. |
| `created_before` | string | `None` | ISO 8601 UTC string (e.g. `2026-11-30T23:59:59Z`) | Filter investigations created on or before timestamp. |

#### Ordering
- Stable deterministic ordering: `ORDER BY created_at DESC, investigation_id ASC` (tie-breaker guarantees pagination determinism across concurrent updates).

#### Response Schema (`PaginatedInvestigationsResponse`):
```json
{
  "total": 42,
  "limit": 20,
  "offset": 0,
  "items": [
    {
      "investigation_id": "inv-001",
      "event_type": "phishing",
      "status": "pending_approval",
      "risk_level": "high",
      "risk_score": 75.0,
      "plan_id": "plan-xyz",
      "content_hash": "sha256:abc...",
      "has_pending_approval": true,
      "created_at": "2026-11-14T20:00:00+00:00",
      "updated_at": "2026-11-14T20:00:00+00:00",
      "completed_at": null,
      "outcome_summary": null
    }
  ]
}
```

---

### 2.2 Pending Approvals Review List

`GET /approvals/pending`

#### Authorization
- **Required Permission**: `Permission.APPROVALS_DECIDE` (`approvals:decide`).
- **Permitted Roles**: `administrator`, `security_approver`.
- **Forbidden Roles**: `security_analyst` (403), `auditor` (403).
- **Unauthenticated**: `401 Unauthorized`.

#### Characteristics
- **Strictly Read-Only**: Inspecting pending approvals never claims, locks, mutates, or consumes an approval.
- **Secret-Free Projection**: Only returns projected action summaries and verification metadata; never exposes internal prompts, credential material, or LLM reasoning.

#### Query Parameters
| Parameter | Type | Default | Constraints | Description |
|---|---|---|---|---|
| `limit` | integer | `20` | `1 <= limit <= 100` | Maximum page size. |
| `offset` | integer | `0` | `offset >= 0` | Page item offset. |

#### Response Schema (`PaginatedPendingApprovalsResponse`):
```json
{
  "total": 1,
  "limit": 20,
  "offset": 0,
  "items": [
    {
      "investigation_id": "inv-001",
      "plan_id": "plan-xyz",
      "content_hash": "sha256:abc...",
      "risk_score": 75.0,
      "risk_level": "high",
      "actions_summary": [
        {
          "action_index": 0,
          "action_type": "isolate_endpoint",
          "action_class": "containment",
          "target_namespace": "HOST",
          "targets": ["workstation-01"],
          "rationale": "High-risk ransomware beaconing detected",
          "priority": 1,
          "validation_decision": "APPROVED"
        }
      ],
      "valid_until": "2026-11-14T21:00:00+00:00",
      "created_at": "2026-11-14T20:00:00+00:00"
    }
  ]
}
```

---

### 2.3 Operational Summary Statistics

`GET /stats/summary`

#### Authorization
- **Required Permission**: `Permission.INVESTIGATIONS_READ` (`investigations:read`).
- **Permitted Roles**: `administrator`, `security_analyst`, `security_approver`, `auditor`.

#### Mathematical Invariants
- `sum(by_status.values()) == total_investigations`
- `sum(by_risk_level.values()) == total_investigations`
- `by_status` groups investigations by their persisted registry status (`pending_approval`, `completed`, `rejected`, `failed`, `indeterminate`).
- `pending_approvals` counts approvals genuinely awaiting human review (`PENDING`). While an investigation is actively executing (`CLAIMED` or `RESUMED`), `pending_approvals = 0` while `by_status["pending_approval"] = 1` and `by_status["completed"] = 0`. `pending_approvals` is deliberately decoupled from `by_status["pending_approval"]` during active worker execution.
- Disconnected or orphaned interrupted records are cataloged under `"indeterminate"`.

#### Response Schema (`SummaryStatsResponse`):
```json
{
  "total_investigations": 5,
  "pending_approvals": 1,
  "by_status": {
    "pending_approval": 1,
    "completed": 2,
    "rejected": 1,
    "failed": 0,
    "indeterminate": 1
  },
  "by_risk_level": {
    "critical": 1,
    "high": 2,
    "medium": 1,
    "low": 0,
    "unassigned": 1
  }
}
```

---

## 3. Factual Verification & Project Corrections

In accordance with Phase 12 Slice 2 reconnaissance guidelines:
1. **Password Hashing Standard**:
   - Algorithm: **PBKDF2-HMAC-SHA256**
   - Work Factor: **600,000 iterations**
   - Salt Length: **32 bytes** (cryptographically random via `os.urandom`)
   - Pre-hashing: **Unicode NFC normalization**
   - Constant-time verification: **`hmac.compare_digest`**
   - Anti-enumeration: **Pre-computed dummy hash constant-time padding**
   - Standard: Strictly aligned with **NIST SP 800-63B-4** (not Argon2).
2. **Checkpointer Dependency Versions**:
   - `langgraph`: **1.2.11**
   - `langgraph-checkpoint`: **4.3.2**
   - `langgraph-checkpoint-sqlite`: **3.1.3** (declares requirement `langgraph-checkpoint>=4.3.1,<5`).
