"""
Phase 14.4: Observability, Prometheus Metrics & Structured Logging Test Suite.

Validates:
1. Prometheus exposition and metric types (Counter, Gauge, Histogram, formatting).
2. Counter and gauge correctness (monotonic increments, gauge fluctuating state).
3. Latency histogram observations (bucket distributions, cumulative count, sum).
4. Circuit-breaker metric transitions (closed -> open -> half-open -> closed).
5. Retry and timeout instrumentation (per-specialist transport retries, timeouts).
6. Investigation lifecycle metrics (started, completed outcomes, duration).
7. Admission and backlog metrics (active, queued, rejected, capacity utilization).
8. Ingestion failure metrics (corrupted evidence, failed ingestions, storage bytes).
9. JSON log schema consistency (single-line JSON, ISO UTC, required fields).
10. Correlation ID propagation (X-Correlation-ID header, contextvars, response).
11. Exception redaction (error classification present, raw stack traces suppressed).
12. Secret and evidence-content exclusion (Bearer tokens, credentials redacted).
13. Metric label cardinality restrictions (bounded whitelists, normalization).
14. Health/readiness behaviour during Ollama outage (process alive, ready=true degraded).
15. Metrics endpoint access control (unauthenticated 401, authenticated 200).
16. Audit-ledger independence (operational metrics distinct, audit failures tracked).
"""
from __future__ import annotations

import io
import json
import logging
import sqlite3
import time
import uuid

from fastapi import HTTPException
from fastapi.testclient import TestClient
import pytest

from backend.app.audit.schemas import AuditEventType, InvestigationStartedPayload
from backend.app.audit.store import AuditStore, create_audit_connection
from backend.app.auth.schemas import Permission, UserRecord, UserRole
from backend.app.auth.store import (
    create_session,
    create_user,
    init_auth_db,
    reconcile_startup_claims,
)
from backend.app.core.config import get_settings
from backend.app.execution.admission import (
    InvestigationAdmissionController,
    InvestigationSaturationError,
    get_admission_controller,
    reset_admission_controller,
)
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import (
    clear_execution_ownership_state,
    release_process_exclusivity,
)
from backend.app.ingestion.buffer import (
    EvidenceCorruptionError,
    buffer_submission,
    complete_buffer_item,
    configure_durability_pragmas,
    ensure_ingestion_buffer_table,
    reclaim_expired_buffer_leases,
    reconcile_ingestion_buffer,
    verify_quarantined_file,
)
from backend.app.ingestion.evidence_store import ensure_evidence_table
from backend.app.llm.circuit_breaker import (
    CircuitState,
    OllamaCircuitBreaker,
    get_circuit_breaker,
    reset_circuit_breaker,
)
from backend.app.llm.client import call_ollama_chat
from backend.app.llm.retry import (
    execute_with_retry,
    get_investigation_retry_tracker,
    reset_investigation_retry_trackers,
)
from backend.app.main import create_app
from backend.app.observability.context import (
    CORRELATION_HEADER,
    generate_correlation_id,
    get_correlation_id,
    get_investigation_id,
    sanitize_correlation_id,
    set_correlation_id,
    set_investigation_id,
)
from backend.app.observability.logging import (
    StructuredJsonFormatter,
    log_event,
    redact_sensitive_text,
)
from backend.app.observability.metrics import (
    ADMISSION_CAPACITY_UTILIZATION,
    APP_READINESS,
    APP_STARTUP_TOTAL,
    APPROVAL_REQUESTS_TOTAL,
    AUDIT_CHAIN_VERIFICATION_FAILURES_TOTAL,
    BUFFER_DISPATCH_ATTEMPTS_TOTAL,
    BUFFER_ITEMS,
    BUFFER_RECOVERY_EVENTS_TOTAL,
    BUFFER_STORAGE_BYTES,
    CIRCUIT_BREAKER_STATE,
    CIRCUIT_BREAKER_TRANSITIONS_TOTAL,
    CORRUPTED_EVIDENCE_TOTAL,
    Counter,
    DB_CONNECTED,
    EXECUTIONS_TOTAL,
    Gauge,
    Histogram,
    IDEMPOTENT_DUPLICATE_SUBMISSIONS_TOTAL,
    INFERENCE_DURATION_SECONDS,
    INFERENCE_QUEUE_WAIT_SECONDS,
    INFERENCE_REQUESTS_TOTAL,
    INFERENCE_TIMEOUTS_TOTAL,
    INFERENCE_TRANSPORT_RETRIES_TOTAL,
    INGESTION_TOTAL,
    INVESTIGATION_DURATION_SECONDS,
    INVESTIGATIONS_ACTIVE,
    INVESTIGATIONS_COMPLETED_TOTAL,
    INVESTIGATIONS_QUEUED,
    INVESTIGATIONS_STARTED_TOTAL,
    MetricsRegistry,
    QUEUE_WAIT_DURATION_SECONDS,
    SQLITE_BUSY_ERRORS_TOTAL,
    SUBMISSIONS_REJECTED_TOTAL,
    WORKERS_ACTIVE,
    get_metrics_registry,
)
from backend.app.registry.store import ensure_registry_table


@pytest.fixture(autouse=True)
def clean_observability_state():
    """Reset metrics registry, circuit breaker, retry trackers, and admission controller."""
    get_metrics_registry().reset()
    reset_circuit_breaker()
    reset_investigation_retry_trackers()
    reset_admission_controller()
    clear_execution_ownership_state()
    release_process_exclusivity()
    set_correlation_id("")
    set_investigation_id("")
    yield
    get_metrics_registry().reset()
    reset_circuit_breaker()
    reset_investigation_retry_trackers()
    reset_admission_controller()
    clear_execution_ownership_state()
    release_process_exclusivity()
    set_correlation_id("")
    set_investigation_id("")


@pytest.fixture
def obs_db(tmp_path):
    """Provide an isolated SQLite database initialized for observability testing."""
    db_file = str(tmp_path / "observability_test.db")
    conn = create_audit_connection(db_file)
    configure_durability_pragmas(conn, require_full_sync=True)
    ensure_consumption_table(db_file)
    init_auth_db(db_file)
    ensure_registry_table(conn)
    ensure_evidence_table(conn)
    ensure_ingestion_buffer_table(conn)
    conn.close()
    return db_file


@pytest.fixture
def mock_analyst_user():
    return UserRecord(
        user_id="usr-analyst-obs",
        username="analyst_obs",
        username_normalized="analyst_obs",
        role=UserRole.SECURITY_ANALYST,
        password_hash="dummy-hash",
        is_active=True,
        created_at="2026-11-17T00:00:00Z",
    )


# ===========================================================================
# 1. Prometheus Exposition & Metric Types
# ===========================================================================

def test_01_prometheus_exposition_and_metric_types():
    """Registry correctly formats Counter, Gauge, and Histogram into Prometheus text."""
    reg = MetricsRegistry()
    c = reg.register(Counter("test_counter_total", "Test counter help", labelnames=()))
    g = reg.register(Gauge("test_gauge_value", "Test gauge help", labelnames=()))
    h = reg.register(Histogram("test_histogram_seconds", "Test histogram help", buckets=(1.0, 5.0, float("inf"))))

    c.inc(5.0)
    g.set(42.5)
    h.observe(2.5)

    text = reg.generate_prometheus_text()
    assert "# HELP test_counter_total Test counter help" in text
    assert "# TYPE test_counter_total counter" in text
    assert "test_counter_total 5.0" in text

    assert "# HELP test_gauge_value Test gauge help" in text
    assert "# TYPE test_gauge_value gauge" in text
    assert "test_gauge_value 42.5" in text

    assert "# HELP test_histogram_seconds Test histogram help" in text
    assert "# TYPE test_histogram_seconds histogram" in text
    assert 'test_histogram_seconds_bucket{le="1.0"} 0' in text
    assert 'test_histogram_seconds_bucket{le="5.0"} 1' in text
    assert 'test_histogram_seconds_bucket{le="+Inf"} 1' in text
    assert "test_histogram_seconds_count 1" in text
    assert "test_histogram_seconds_sum 2.5" in text


# ===========================================================================
# 2. Counter and Gauge Correctness
# ===========================================================================

def test_02_counter_and_gauge_correctness():
    """Counters enforce non-negative increments; Gauges handle set, inc, and dec."""
    c = Counter("sentinelai_test_c_total", "test", labelnames=("outcome",))
    c.inc(1.0, labels={"outcome": "success"})
    c.inc(2.5, labels={"outcome": "success"})
    assert c.get(labels={"outcome": "success"}) == 3.5

    with pytest.raises(ValueError, match="non-negative"):
        c.inc(-1.0)

    g = Gauge("sentinelai_test_g", "test", labelnames=())
    g.set(100.0)
    assert g.get() == 100.0
    g.inc(20.0)
    assert g.get() == 120.0
    g.dec(50.0)
    assert g.get() == 70.0


# ===========================================================================
# 3. Latency Histogram Observations
# ===========================================================================

def test_03_latency_histogram_observations():
    """Histogram cumulative buckets, count, and sum correctly track observations."""
    h = Histogram(
        "sentinelai_latency_test",
        "Latency distribution test",
        buckets=(0.1, 0.5, 1.0, 5.0, float("inf")),
    )

    observations = [0.05, 0.2, 0.8, 1.5, 4.0, 10.0]
    for obs in observations:
        h.observe(obs)

    assert h.get_count() == 6
    assert round(h.get_sum(), 2) == round(sum(observations), 2)

    exported = "\n".join(h.export())
    assert 'sentinelai_latency_test_bucket{le="0.1"} 1' in exported
    assert 'sentinelai_latency_test_bucket{le="0.5"} 2' in exported
    assert 'sentinelai_latency_test_bucket{le="1.0"} 3' in exported
    assert 'sentinelai_latency_test_bucket{le="5.0"} 5' in exported
    assert 'sentinelai_latency_test_bucket{le="+Inf"} 6' in exported


# ===========================================================================
# 4. Circuit-Breaker Metric Transitions
# ===========================================================================

def test_04_circuit_breaker_metric_transitions():
    """Circuit breaker state transitions update transition counters and state gauges."""
    cb = get_circuit_breaker()
    assert cb.state == CircuitState.CLOSED

    # Trip breaker by recording 3 connection failures
    for _ in range(3):
        cb.record_connection_failure()

    assert cb.state == CircuitState.OPEN
    assert CIRCUIT_BREAKER_TRANSITIONS_TOTAL.get(labels={"from_state": "closed", "to_state": "open"}) == 1.0
    assert CIRCUIT_BREAKER_STATE.get(labels={"circuit_state": "open"}) == 1.0
    assert CIRCUIT_BREAKER_STATE.get(labels={"circuit_state": "closed"}) == 0.0

    # Advance time beyond cooldown to transition OPEN -> HALF_OPEN
    original_time = cb._time_fn
    sim_time = original_time() + 35.0
    cb._time_fn = lambda: sim_time

    assert cb.state == CircuitState.HALF_OPEN
    assert CIRCUIT_BREAKER_TRANSITIONS_TOTAL.get(labels={"from_state": "open", "to_state": "half_open"}) == 1.0
    assert CIRCUIT_BREAKER_STATE.get(labels={"circuit_state": "half_open"}) == 1.0

    # Successful request resets breaker to CLOSED
    cb.record_success()
    assert cb.state == CircuitState.CLOSED
    assert CIRCUIT_BREAKER_TRANSITIONS_TOTAL.get(labels={"from_state": "half_open", "to_state": "closed"}) == 1.0
    assert CIRCUIT_BREAKER_STATE.get(labels={"circuit_state": "closed"}) == 1.0


# ===========================================================================
# 5. Retry and Timeout Instrumentation
# ===========================================================================

def test_05_retry_and_timeout_instrumentation():
    """execute_with_retry increments transport retries metric per specialist."""
    attempts = 0

    def failing_op(rem: float):
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise TimeoutError("Temporary socket timeout")
        return {"status": "ok"}

    tracker = get_investigation_retry_tracker("inv-obs-retry-01")
    result, records = execute_with_retry(
        operation=failing_op,
        caller="phishing_analyst",
        investigation_id="inv-obs-retry-01",
        retry_tracker=tracker,
        sleep_fn=lambda s: None,
    )

    assert result == {"status": "ok"}
    assert len(records) == 2
    # Verify metric increment
    retries_recorded = INFERENCE_TRANSPORT_RETRIES_TOTAL.get(labels={"specialist": "phishing"})
    assert retries_recorded == 2.0


# ===========================================================================
# 6. Investigation Lifecycle Metrics
# ===========================================================================

def test_06_investigation_lifecycle_metrics():
    """Investigation execution increments started and completed counters and records duration."""
    INVESTIGATIONS_STARTED_TOTAL.inc()
    INVESTIGATIONS_COMPLETED_TOTAL.inc(labels={"outcome": "completed"})
    INVESTIGATIONS_COMPLETED_TOTAL.inc(labels={"outcome": "inconclusive"})
    INVESTIGATION_DURATION_SECONDS.observe(12.5)

    assert INVESTIGATIONS_STARTED_TOTAL.get() == 1.0
    assert INVESTIGATIONS_COMPLETED_TOTAL.get(labels={"outcome": "completed"}) == 1.0
    assert INVESTIGATIONS_COMPLETED_TOTAL.get(labels={"outcome": "inconclusive"}) == 1.0
    assert INVESTIGATION_DURATION_SECONDS.get_count() == 1
    assert INVESTIGATION_DURATION_SECONDS.get_sum() == 12.5


# ===========================================================================
# 7. Admission and Backlog Metrics
# ===========================================================================

@pytest.mark.asyncio
async def test_07_admission_and_backlog_metrics():
    """Admission controller updates active/queued gauges and records rejection metrics."""
    adm = InvestigationAdmissionController(max_active=2, max_queued=2)

    async with adm.admit("inv-adm-01"):
        assert INVESTIGATIONS_ACTIVE.get() == 1.0
        assert INVESTIGATIONS_QUEUED.get() == 0.0
        assert ADMISSION_CAPACITY_UTILIZATION.get() == 0.25

        async with adm.admit("inv-adm-02"):
            assert INVESTIGATIONS_ACTIVE.get() == 2.0
            assert ADMISSION_CAPACITY_UTILIZATION.get() == 0.5

    assert INVESTIGATIONS_ACTIVE.get() == 0.0

    # Fill to capacity (4 total) and verify rejection increment
    adm._admitted.update({"a1", "a2", "a3", "a4"})
    adm._active.update({"a1", "a2"})
    adm._queued = [("a3", None, None), ("a4", None, None)]

    with pytest.raises(InvestigationSaturationError):
        async with adm.admit("inv-adm-overflow"):
            pass

    assert SUBMISSIONS_REJECTED_TOTAL.get(labels={"reason": "capacity"}) == 1.0


# ===========================================================================
# 8. Ingestion Failure & Buffer Metrics
# ===========================================================================

def test_08_ingestion_failure_and_buffer_metrics(tmp_path, obs_db):
    """Quarantine corruption and buffer operations increment metrics correctly."""
    from backend.app.ingestion.evidence_store import record_evidence_submission
    conn = create_audit_connection(obs_db)

    # Record evidence submission first to satisfy foreign key
    sub_record = record_evidence_submission(
        conn=conn,
        investigation_id="inv-obs-01",
        submitted_by="analyst_obs",
        category="phishing",
        evidence_source="pasted_text",
        parsing_status="success",
        parser_version="v1.0",
        observable_summary={"indicators": 1},
        file_size_bytes=512,
    )

    # Buffer valid item
    buf, is_new = buffer_submission(
        conn=conn,
        submission_id=sub_record.submission_id,
        investigation_id="inv-obs-01",
        idempotency_key="idemp-obs-01",
        category="phishing",
        evidence_source="pasted_text",
        raw_payload_json='{"sample": true}',
        evidence_hash="hash-1234",
        file_size_bytes=512,
    )
    assert is_new is True
    assert INGESTION_TOTAL.get(labels={"outcome": "success"}) == 1.0
    assert BUFFER_STORAGE_BYTES.get() == 512.0

    # Duplicate submission
    buf2, is_new2 = buffer_submission(
        conn=conn,
        submission_id="sub-obs-01",
        investigation_id="inv-obs-01",
        idempotency_key="idemp-obs-01",
        category="phishing",
        evidence_source="pasted_text",
        raw_payload_json='{"sample": true}',
        evidence_hash="hash-1234",
    )
    assert is_new2 is False
    assert IDEMPOTENT_DUPLICATE_SUBMISSIONS_TOTAL.get() == 1.0

    # Corrupt evidence file verification
    qfile = tmp_path / "corrupt.quarantine"
    qfile.write_bytes(b"tampered bytes")
    with pytest.raises(EvidenceCorruptionError):
        verify_quarantined_file(str(qfile), expected_sha256="0000000000000000000000000000000000000000000000000000000000000000")

    assert CORRUPTED_EVIDENCE_TOTAL.get() == 1.0
    assert INGESTION_TOTAL.get(labels={"outcome": "failure"}) == 1.0
    conn.close()


# ===========================================================================
# 9. JSON Log Schema Consistency
# ===========================================================================

def test_09_json_log_schema_consistency():
    """StructuredJsonFormatter emits valid single-line JSON with mandatory schema keys."""
    formatter = StructuredJsonFormatter()
    logger = logging.getLogger("sentinelai.test.schema")
    logger.setLevel(logging.INFO)

    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(formatter)
    logger.addHandler(handler)

    try:
        set_correlation_id("corr-test-schema-001")
        set_investigation_id("inv-test-schema-001")

        log_event(
            logger,
            logging.INFO,
            "Specialist inference executed successfully",
            component="specialist",
            operation="inference",
            event_type="SUCCESS",
            outcome="success",
            duration_ms=45.2,
        )

        output = stream.getvalue().strip()
        parsed = json.loads(output)

        assert parsed["level"] == "INFO"
        assert parsed["component"] == "specialist"
        assert parsed["operation"] == "inference"
        assert parsed["event_type"] == "SUCCESS"
        assert parsed["correlation_id"] == "corr-test-schema-001"
        assert parsed["investigation_id"] == "inv-test-schema-001"
        assert parsed["outcome"] == "success"
        assert parsed["duration_ms"] == 45.2
        assert "timestamp" in parsed
        assert "Specialist inference executed successfully" in parsed["message"]
    finally:
        logger.removeHandler(handler)


# ===========================================================================
# 10. Correlation ID Propagation
# ===========================================================================

def test_10_correlation_id_propagation(obs_db):
    """HTTP middleware extracts or generates X-Correlation-ID and propagates it to responses."""
    app = create_app()
    client = TestClient(app)

    # 1. Custom incoming correlation ID preserved
    resp = client.get("/health", headers={CORRELATION_HEADER: "my-custom-trace-id"})
    assert resp.status_code == 200
    assert resp.headers.get(CORRELATION_HEADER) == "my-custom-trace-id"

    # 2. Generated correlation ID when header is omitted
    resp2 = client.get("/health")
    assert resp2.status_code == 200
    gen_id = resp2.headers.get(CORRELATION_HEADER)
    assert gen_id is not None
    assert gen_id.startswith("corr-")


# ===========================================================================
# 11. Exception Redaction
# ===========================================================================

def test_11_exception_redaction():
    """Formatter extracts clean error_type and redacts raw stack traces."""
    formatter = StructuredJsonFormatter()
    record = logging.LogRecord(
        name="sentinelai.test",
        level=logging.ERROR,
        pathname=__file__,
        lineno=10,
        msg="Database query failed",
        args=(),
        exc_info=(sqlite3.OperationalError, sqlite3.OperationalError("database is locked"), None),
    )

    out = formatter.format(record)
    parsed = json.loads(out)

    assert parsed["error_type"] == "OperationalError"
    assert "database is locked" in parsed["error_message"]
    # Traceback should not be duplicated as unparsed text dump
    assert "Traceback (most recent call last)" not in out


# ===========================================================================
# 12. Secret and Evidence-Content Exclusion
# ===========================================================================

def test_12_secret_and_evidence_content_exclusion():
    """Redaction function scrubs bearer tokens, passwords, and truncates oversized payloads."""
    sensitive_msg = (
        'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.dummysecret123 '
        'and "password": "SuperSecretPassword!" in request body.'
    )
    scrubbed = redact_sensitive_text(sensitive_msg)
    assert "Bearer [REDACTED]" in scrubbed
    assert "eyJhbGciOi" not in scrubbed
    assert '"password": "[REDACTED]"' in scrubbed
    assert "SuperSecretPassword!" not in scrubbed

    # Bounded length enforcement
    massive_text = "A" * 2000
    bounded = redact_sensitive_text(massive_text)
    assert len(bounded) <= 1050
    assert "[TRUNCATED]" in bounded


# ===========================================================================
# 13. Metric Label Cardinality Restrictions
# ===========================================================================

def test_13_metric_label_cardinality_restrictions():
    """Labels with untrusted, high-cardinality values are normalized to 'unknown'."""
    c = Counter("sentinelai_cardinality_test", "help", labelnames=("specialist", "outcome"))

    # Attempt to inject arbitrary email or URL into specialist label
    c.inc(1.0, labels={"specialist": "attacker@evil.com", "outcome": "https://malicious.site"})
    exported = "\n".join(c.export())

    # Label values must be normalized to 'unknown'
    assert 'attacker@evil.com' not in exported
    assert 'https://malicious.site' not in exported
    assert 'outcome="unknown"' in exported
    assert 'specialist="unknown"' in exported


# ===========================================================================
# 14. Health and Readiness Behaviour During Ollama Outage
# ===========================================================================

def test_14_health_and_readiness_during_ollama_outage():
    """When circuit breaker is OPEN, application remains alive and ready for ingestion."""
    cb = get_circuit_breaker()
    for _ in range(3):
        cb.record_connection_failure()
    assert cb.state == CircuitState.OPEN

    app = create_app()
    client = TestClient(app)

    # GET /health returns 200 and reflects degraded LLM state
    h_resp = client.get("/health")
    assert h_resp.status_code == 200
    h_data = h_resp.json()
    assert h_data["status"] == "ok"
    assert h_data["subsystems"]["circuit_breaker"]["state"] == "OPEN"
    assert h_data["subsystems"]["circuit_breaker"]["status"] == "degraded"

    # GET /ready returns 200 (not 503) because SentinelAI buffers evidence safely
    r_resp = client.get("/ready")
    assert r_resp.status_code == 200
    r_data = r_resp.json()
    assert r_data["ready"] is True
    assert r_data["llm_status"] == "degraded"
    assert r_data["circuit_breaker"] == "OPEN"


# ===========================================================================
# 15. Metrics Endpoint Access Control
# ===========================================================================

def test_15_metrics_endpoint_access_control(obs_db, monkeypatch):
    """GET /metrics requires authentication; rejects anonymous calls with 401."""
    monkeypatch.setattr(get_settings(), "audit_db_path", obs_db)
    app = create_app()
    client = TestClient(app)

    # 1. Unauthenticated request rejected
    resp = client.get("/metrics")
    assert resp.status_code == 401

    # 2. Authenticated request with INVESTIGATIONS_READ permission succeeds
    conn = create_audit_connection(obs_db)
    admin_user = create_user(
        conn=conn,
        username="admin_obs",
        role=UserRole.ADMINISTRATOR,
        password="ValidPassword123!",
    )
    admin_tok = create_session(conn, admin_user.user_id, expire_seconds=3600)
    conn.close()

    headers = {"Authorization": f"Bearer {admin_tok}"}

    resp_auth = client.get("/metrics", headers=headers)
    assert resp_auth.status_code == 200
    assert "text/plain" in resp_auth.headers.get("content-type", "")
    assert "# HELP sentinelai_app_readiness" in resp_auth.text


# ===========================================================================
# 16. Audit-Ledger Independence
# ===========================================================================

def test_16_audit_ledger_independence(obs_db):
    """Operational metrics are independent of audit store; audit tampering increments failure metric."""
    from datetime import datetime, timezone
    store = AuditStore(obs_db)
    store.init_db()

    # Insert valid audit event
    store.record_event(
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp=datetime.now(timezone.utc).isoformat(),
        investigation_id="inv-obs-ledger-01",
        component="supervisor",
        actor="system",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=InvestigationStartedPayload(
            trigger_type="manual",
            selected_specialists=["phishing_analyst"],
            priority="high",
        ),
        idempotency_key="idemp-obs-aud-01",
    )

    # Initial chain verification passes
    res = store.verify_global_chain()
    assert res.verified is True
    assert AUDIT_CHAIN_VERIFICATION_FAILURES_TOTAL.get() == 0.0

    # Tamper with audit event payload directly in SQLite (simulating adversary database access)
    conn = create_audit_connection(obs_db)
    conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
    conn.execute(
        "UPDATE audit_events SET payload = '{\"tampered\": true}' WHERE sequence_number = 0;"
    )
    conn.commit()
    conn.close()

    # Verification fails closed and increments metric
    res_tampered = store.verify_global_chain()
    assert res_tampered.verified is False
    assert len(res_tampered.violations) > 0
    assert AUDIT_CHAIN_VERIFICATION_FAILURES_TOTAL.get() >= 1.0
