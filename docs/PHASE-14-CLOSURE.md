# SENTINELAI — PHASE 14 CLOSURE REPORT
## Adversarial Hardening, Failure Recovery & Observability

---

### Executive Summary

Phase 14 completes the engineering scope for the local **SentinelAI** multi-agent SecOps orchestration platform. Building on the protected Phase 13.4 baseline (`f20dee8373089b882aa405be25c48ac8734f9732` / tag `phase-13.4-demo-stable`), Phase 14 introduces prompt injection containment, strict aggregate planner prompt budgeting, centralized transport retries with investigation-wide deadlines, a thread-safe local Ollama circuit breaker, bounded investigation admission control, crash-durable SQLite ingestion buffering, end-to-end failure recovery verification, and a Prometheus-compatible observability and structured JSON logging subsystem.

This document records the verified local implementation on Apple Silicon hardware. It intentionally distinguishes verified local engineering capabilities from future multi-node production deployment and live external SecOps integrations (see Section 10).

**Verified Automated Test Totals (Authoritative `pytest --collect-only` & `vitest run`):**
- **Phase 14 Regression Suite**: **165 / 165 passed** across **8 test files**.
- **Full Backend Suite**: **989 / 989 passed** across **49 test files** (covering Phases 1–14, including all 165 Phase 14 tests).
- **Frontend Suite**: **36 / 36 passed** across **4 test suites**.
- **Combined Platform Total**: **1,025 / 1,025 passed** across **53 test files**.

---

### 1. Phase 14 Architecture & Completed Capabilities

Phase 14 was delivered incrementally across the following verified slices:

| Slice | Scope | Primary Modules |
| :--- | :--- | :--- |
| **14.2** | Prompt injection defense, untrusted evidence XML boundary isolation, and strict fail-closed response parsing | `backend/app/llm/sanitizer.py`, `backend/app/response/planner.py`, `backend/app/graph/nodes/response_planner.py` |
| **14.3.2** | Aggregate planner prompt budget (`16,000` characters) and defensive specialist reporter sanitization | `backend/app/response/planner.py` |
| **14.3.3** | Centralized bounded transport retries, exponential backoff with jitter, and 180-second investigation deadlines | `backend/app/llm/retry.py`, `backend/app/llm/timeout.py`, `backend/app/graph/nodes/specialists.py`, `backend/app/graph/nodes/response_planner.py` |
| **14.3.4** | Thread-safe in-process Ollama circuit breaker (`CLOSED`, `OPEN`, `HALF_OPEN`) | `backend/app/llm/circuit_breaker.py`, `backend/app/llm/client.py` |
| **14.3.5** | Bounded investigation admission control and HTTP 429 queue backpressure | `backend/app/execution/admission.py`, `backend/app/api/investigations.py`, `backend/app/api/ingest.py` |
| **14.3.6** | Crash-durable SQLite ingestion buffering (`WAL`, `synchronous=FULL`, atomic worker leasing, idempotency) | `backend/app/ingestion/buffer.py`, `backend/app/api/ingest.py` |
| **14.3.7** | Deterministic end-to-end failure recovery verification (`SIGKILL`, lock contention, corruption, `INDETERMINATE`) | `tests/test_phase14_recovery_demonstration.py` |
| **14.4** | Prometheus `/metrics`, structured JSON logging, `X-Correlation-ID` propagation, and `/health` + `/ready` semantics | `backend/app/observability/`, `backend/app/api/metrics.py`, `backend/app/main.py` |

```mermaid
flowchart TD
    subgraph Intake & Durability
        A[HTTP Intake / API + X-Correlation-ID] --> B[CorrelationMiddleware]
        B --> C[Admission Control: 4 Active / 8 Queued / 12 Max]
        C -->|Saturated| C429[HTTP 429 Too Many Requests]
        C --> D[Durable SQLite Buffer: WAL + synchronous=FULL]
        D -->|SHA-256 Quarantine + Atomic Lease| E[Worker Thread via asyncio.to_thread]
    end

    subgraph Investigation & Inference Path
        E -->|Checkpoint Each Node| F[LangGraph SqliteSaver]
        E -->|Combined Prompt <= 16,000 chars| G[Ollama Circuit Breaker]
        G -->|CLOSED / HALF_OPEN Probe| H[InferenceGate: max_concurrent = 1]
        H -->|Bounded Retries + 180s Deadline| I[Local Ollama llama3.2:3b]
        G -->|OPEN Fast-Fail| J[Degraded Fallback -> UNASSESSED]
    end

    subgraph Policy, Approval & Audit
        E --> K[Deterministic Policy Validator]
        K --> L[Human Approval Interrupt Gate]
        L --> M[Execution Engine]
        M -->|Ambiguous / Interrupted| N[Status: INDETERMINATE - No Blind Retry]
        M -->|Verified Outcome| O[Append-Only SHA-256 Audit Ledger]
    end

    subgraph Observability
        P[Prometheus /metrics - RBAC Protected] -.->|Read-Only Scrape| C
        P -.-> D
        P -.-> G
        Q[Structured JSON Logs + Redaction] -.-> B
    end
```

---

### 2. Prompt Injection Defence & Aggregate Prompt Budget

- **Untrusted Evidence Isolation**: All externally observed evidence (summaries, indicators, correlations) is sanitized, wrapped in boundary-hashed `<untrusted_evidence boundary_id="...">...</untrusted_evidence>` delimiters, and separated from trusted Python-generated investigation metrics.
- **Aggregate Planner Prompt Budget (`16,000` characters)**: Enforced in `backend/app/response/planner.py:25` via `MAX_PLANNER_AGGREGATE_CHARS = 16000`. This hard ceiling applies across the **combined system and user prompt**:
  `len(PLANNER_SYSTEM_PROMPT) + len(user_prompt) <= 16000`.
- **Per-Field & Priority Budgeting**: Fixed trusted metrics and structural XML delimiters are reserved upfront (`fixed_chars`). Remaining space (`max_evidence_chars`) is populated from bounded individual caps (`MAX_PLANNER_SUMMARY_CHARS = 2000`, `MAX_PLANNER_INDICATORS = 50`, `MAX_PLANNER_INDICATOR_CHARS = 500`, `MAX_PLANNER_CORRELATIONS = 30`). If assembled evidence exceeds `max_evidence_chars`, deterministic priority pruning drops lower-priority sections in order (single-reporter non-conflict correlations -> synthesis summary -> indicators -> high-priority conflict/corroborated correlations), followed by a fail-safe hard slice clamp guaranteeing the 16,000-character ceiling across all inputs and edge cases.
- **Defensive Reporter Sanitization**: `_sanitize_reporters()` normalizes unexpected, malformed, or hostile specialist names to `[unknown_specialist]` so untrusted strings cannot forge multi-specialist corroboration.
- **Fail-Closed Parsing**: `response_planner_node` parses LLM output strictly via `parse_proposed_plan()` with `extra="forbid"`; unknown or forged authoritative keys (`risk_score`, `risk_level`, `plan_id`, etc.) produce `BLOCKED` with `UNKNOWN_FIELD`.

---

### 3. Bounded Retries, Investigation Deadlines & Circuit Breaker

- **Centralized Transport Retry Policy (`backend/app/llm/retry.py`)**:
  - Covers both specialist inference (`specialists.py`) and response planning (`response_planner.py`).
  - Enforces bounded transport retries: **maximum 2 retries per operation** and **maximum 4 transport retries shared across an entire investigation**.
  - Uses exponential backoff with `±25%` jitter and strict lock discipline: retry backoff **never sleeps while holding the `InferenceGate` lock**.
  - Retries apply only to transient transport errors; schema validation and policy rejections are never retried through transport backoff.
- **Investigation Deadlines (`backend/app/llm/timeout.py`)**:
  - Enforces a **180-second investigation-wide deadline** (`INVESTIGATION_DEADLINE_SECONDS = 180.0`).
  - Original start/deadline timestamps are persisted in LangGraph state so checkpoint resumes and process restarts do not reset the deadline budget.
  - Time spent waiting on the `InferenceGate` queue consumes remaining deadline budget.
- **Ollama Circuit Breaker (`backend/app/llm/circuit_breaker.py`)**:
  - Thread-safe three-state breaker (`CLOSED`, `OPEN`, `HALF_OPEN`) checked in `backend/app/llm/client.py` **before** acquiring `InferenceGate`.
  - Trips to `OPEN` on consecutive transport/connection failures, fast-failing subsequent inference calls so worker threads do not stall during Ollama outages.
  - Serializes single-probe recovery in `HALF_OPEN` before returning to `CLOSED`.

---

### 4. Admission Control & Durable SQLite Ingestion

- **Bounded Investigation Admission (`backend/app/execution/admission.py`)**:
  - Enforces strict concurrency ceilings before spawning tasks or worker threads:
    - `MAX_ACTIVE_INVESTIGATIONS = 4`
    - `MAX_QUEUED_INVESTIGATIONS = 8`
    - `MAX_ADMITTED_INVESTIGATIONS = 12`
  - Rejects excess work deterministically with **HTTP 429 Too Many Requests** (`SYSTEM_SATURATED`, `Retry-After: 30`).
- **Durable SQLite Ingestion Buffer (`backend/app/ingestion/buffer.py`)**:
  - Additive `ingestion_buffer` table stored in the canonical database (`get_settings().audit_db_path`).
  - Configured with `PRAGMA journal_mode = WAL` and verified `PRAGMA synchronous = FULL` for durability-critical writes (raising `RuntimeError` if SQLite fails to enforce `FULL`).
  - Uses `BEGIN IMMEDIATE` transactions, finite backlog and storage-byte limits (returning HTTP 429 when persistent capacity is exhausted), explicit idempotency keys for duplicate suppression, immutable SHA-256 evidence quarantine references, and atomic worker lease claiming across states (`QUEUED`, `PROCESSING`, `COMPLETED`, `FAILED`, `CORRUPTED`, `INDETERMINATE`).

---

### 5. `SIGKILL` Recovery & `INDETERMINATE` Execution Handling

- **Crash & Restart Recovery (`tests/test_phase14_recovery_demonstration.py`)**:
  - Verifies recovery across abrupt termination (`SIGKILL`), expired worker leases, SQLite lock contention, corrupted quarantine files, and Ollama unavailability using real SQLite persistence and real cryptographic hash chains.
  - LangGraph `SqliteSaver` checkpoints preserve completed specialist outputs so resumed investigations do not re-execute completed nodes.
  - Evidence file tampering (SHA-256 mismatch) is detected immediately without overwriting or deleting forensic files in quarantine.
- **Fail-Closed Consequential Execution (`INDETERMINATE`)**:
  - Absence of `EXECUTION_COMPLETED` in the audit ledger after an interruption does not prove an external action did not occur.
  - Interrupted or ambiguous consequential executions reconcile to terminal `INDETERMINATE` in `backend/app/auth/store.py` and `backend/app/ingestion/buffer.py`.
  - `backend/app/execution/engine.py` explicitly rejects automatic re-dispatch of `INDETERMINATE` executions (`INDETERMINATE_DISPATCH_RETRY_PROHIBITED`), requiring human operator verification.

---

### 6. Observability: Prometheus Metrics & Structured JSON Logging

- **Prometheus Metrics Endpoint (`GET /metrics`, `backend/app/api/metrics.py`)**:
  - Zero external collector dependencies; exports standard Prometheus text exposition (`text/plain; version=0.0.4; charset=utf-8`).
  - Protected by deny-by-default RBAC requiring `Permission.INVESTIGATIONS_READ`.
  - Exposes bounded-cardinality `sentinelai_*` metrics covering application health, investigation lifecycle, inference latency/retries/timeouts/queue wait, circuit breaker state and transitions, admission control active/queued/rejected counts, ingestion buffer depth/storage/corruption/recovery, approval decisions, execution outcomes, audit chain integrity failures, and SQLite busy events.
  - Read-only and decoupled from security, risk-scoring, and policy-enforcement logic.
- **Structured JSON Logging & Context Propagation (`backend/app/observability/`)**:
  - Emits single-line JSON logs with automatic redaction of Bearer tokens and credential patterns, bounded message lengths (1,000 chars), clean exception classification, and zero raw prompt or evidence payload dumps.
  - `CorrelationMiddleware` extracts or generates `X-Correlation-ID` and stores it in `contextvars`.
  - Synchronous worker offloading uses `asyncio.to_thread`, which snapshots `contextvars.copy_context()` per call, and LangGraph nodes (`supervisor.py`, `specialists.py`, `response_planner.py`) explicitly bind `investigation_id` from state, preventing cross-investigation context leakage across worker pool threads.
  - Operational logs and Prometheus metrics remain strictly separated from the immutable cryptographic `audit_events` ledger.

---

### 7. Health & Readiness Endpoint Semantics

- **`GET /health` (Public Liveness & Preserved Legacy Contract — `backend/app/main.py:279-326`)**:
  - Accessible without authentication (`P11-I10`, `T11-RBAC1`).
  - **Legacy Compatibility Field**: Intentionally retains `"phase": "11"` as a top-level key for backward compatibility with Phase 11 contract assertions (`tests/test_health.py`, `tests/test_phase11_users_and_rbac.py`).
  - **Live Subsystem Status**: Exposed separately under `"subsystems"` (`database`, `admission`, `circuit_breaker`, `llm`) and `"llm_readiness"` (model, connectivity, warm status, keep-alive).
- **`GET /ready` (Public Readiness Probe — `backend/app/main.py:328-370`)**:
  - Returns **HTTP 503 Service Unavailable** when the SQLite database probe (`SELECT 1;`) fails (`DATABASE_UNAVAILABLE`), the server is draining (`SHUTTING_DOWN`), or admitted investigation capacity is saturated (`QUEUE_SATURATED`).
  - Returns **HTTP 200 OK** with `ready: true` and `llm_status: "degraded"` when the Ollama circuit breaker is `OPEN` or `HALF_OPEN`, allowing SentinelAI to continue durably buffering evidence and completing degraded (`UNASSESSED`) investigations rather than dropping intake during local LLM outages.

---

### 8. Core Architectural Invariants

| # | Invariant | Canonical Code Location | Verification |
| :-: | :--- | :--- | :---: |
| 1 | **Evidence Immutability & Quarantine Integrity** | `backend/app/ingestion/storage.py:100-385`, `backend/app/ingestion/evidence_store.py:265-380` | Read-only `<sha256>.quarantine` files; path-traversal/symlink checks; SHA-256 verification |
| 2 | **Append-Only Cryptographic Audit Ledger** | `backend/app/audit/store.py:129-141` | `trg_audit_events_no_update` and `trg_audit_events_no_delete` SQLite abort triggers + `prev_hash` chain |
| 3 | **Risk Scoring v1.1 (`UNASSESSED` vs `LOW`)** | `backend/app/risk/engine.py:628-641`, `backend/app/risk/schemas.py:15` | Failed/degraded analyses with 0.0 base score escalate to `unassessed`, never false-negative `low` |
| 4 | **`INDETERMINATE` State & No Blind Retry** | `backend/app/execution/engine.py:375-385`, `backend/app/auth/store.py:559-660` | Interrupted consequential executions mark `INDETERMINATE`; retry raises `INDETERMINATE_DISPATCH_RETRY_PROHIBITED` |
| 5 | **Deterministic Policy Validator Authority** | `backend/app/policy/validator.py:1-619` | Pure deterministic `validate_plan()` (no LLM, no I/O, no clock); LLM output remains advisory only |
| 6 | **Human Approval Interrupt Gate** | `backend/app/graph/nodes/approval_gate.py:48-110`, `backend/app/api/approvals.py:197-225` | Pre-interrupt Gates 1–9 + LangGraph `interrupt()` + 11 post-resume checks |
| 7 | **Single-Inference Concurrency Serialization** | `backend/app/llm/queue.py:21-50, 131-135` | Global `InferenceGate` lock (`max_concurrent = 1`) protecting local unified memory |
| 8 | **Local Model Standard** | `backend/app/core/config.py:22` | Canonical default `ollama_model = "llama3.2:3b"` |
| 9 | **Protected Phase 13.4 Baseline** | Git `main` & tag `phase-13.4-demo-stable` | Both resolve identically to `f20dee8373089b882aa405be25c48ac8734f9732` |
| 10 | **SQLite WAL + `synchronous=FULL`** | `backend/app/ingestion/buffer.py:106-120` | Verified dynamically at connection open for durability-critical ingestion commits |
| 11 | **Bounded Admission Control & HTTP 429** | `backend/app/execution/admission.py:27-45` | Hard bounds 4 active / 8 queued / 12 admitted; overflow returns HTTP 429 |
| 12 | **Zero Security Drift in Observability** | `backend/app/api/metrics.py:1-65`, `backend/app/observability/` | RBAC-protected `/metrics`; read-only instrumentation; zero changes to risk or policy decisions |

---

### 9. Final Automated Test Results

All test totals below were independently verified via `pytest --collect-only`, full `pytest` execution, and `vitest run`:

| Suite | Scope | Test Files | Tests Collected & Passed | Failures |
| :--- | :--- | :---: | :---: | :---: |
| **Phase 14 Regression Suite** | `tests/test_phase14_*.py` | 8 | **165** | 0 |
| **Full Backend Suite** | `tests/` (Phases 1–14) | 49 | **989** | 0 |
| **Frontend Suite** | `frontend/tests/` (Vitest) | 4 | **36** | 0 |
| **Combined Platform Total** | **Backend + Frontend** | **53** | **1,025** | **0** |

#### Phase 14 Suite Breakdown (8 files, 165 tests):
- `tests/test_phase14_admission_control.py`: 16
- `tests/test_phase14_aggregate_prompt_budget.py`: 31
- `tests/test_phase14_circuit_breaker.py`: 17
- `tests/test_phase14_ingestion_durability.py`: 24
- `tests/test_phase14_observability.py`: 16
- `tests/test_phase14_prompt_injection_defense.py`: 22
- `tests/test_phase14_recovery_demonstration.py`: 18
- `tests/test_phase14_retry_policy.py`: 21

#### Frontend Suite Breakdown (4 files, 36 tests):
- `frontend/tests/audit_view.test.tsx`: 2
- `frontend/tests/dashboard.test.tsx`: 18
- `frontend/tests/evidence_intake.test.tsx`: 15
- `frontend/tests/investigation_drawer.test.tsx`: 1

---

### 10. Hardware Profile, Known Limitations & Future Production Milestones

#### Validated Hardware & Runtime Profile
- **Hardware**: Apple Silicon M2 with 8GB unified memory.
- **Inference Runtime**: Local Ollama serving `llama3.2:3b` exclusively under single-slot serialization (`InferenceGate`, `max_concurrent = 1`) to prevent memory exhaustion and GPU/CPU thrashing.
- **Persistence**: Single-host local SQLite (`WAL` mode + `synchronous=FULL` on durability-critical ingestion commits) for audit events, checkpoints, approvals, and ingestion buffering.

#### Known Limitations (Local Scope vs. Enterprise Production)
SentinelAI as closed in Phase 14 is a **verified single-host local reference implementation**, not a universally production-ready multi-tenant enterprise service:
- **Mock Action Targets**: Consequential remediation actions execute against local deterministic mock targets (`backend/app/execution/`) rather than live firewalls, EDRs, or identity providers.
- **Single-Process Coordination**: `InferenceGate`, `InvestigationAdmissionController`, and the Ollama circuit breaker are in-process synchronization primitives; they do not coordinate across multiple replicas or hosts.
- **Local SQLite & Disk Storage**: SQLite WAL and local filesystem evidence quarantine are scoped to single-host deployments without distributed replication or object-store durability.
- **Local Authentication & Secrets**: Uses local JWT/RBAC and local demo/bootstrap credentials rather than enterprise SSO/OIDC, KMS-backed key rotation, or mTLS.

#### Future Production Milestones
1. **Live SecOps Connectors**: Replace mock execution adapters with authenticated, idempotent connectors for real SIEM, EDR, firewall, and IAM APIs while preserving Phase 7–9 policy and approval invariants.
2. **Multi-Node Orchestration & Storage**: Migrate persistence to managed PostgreSQL, distributed evidence storage to immutable object storage (e.g., S3 Object Lock / GCS retention policies), and admission/rate-limiting coordination to Redis or an equivalent distributed store.
3. **External Observability Pipeline**: Wire `/metrics` to managed Prometheus/Grafana scraping with alert rules and ship structured JSON logs to a centralized log aggregator.
4. **Dedicated Inference Infrastructure & Containerization**: Containerize services with CI/CD pipelines and support dedicated GPU-backed model serving while retaining degraded-mode fallback guarantees.
