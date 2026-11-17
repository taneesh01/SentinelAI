"""
Phase 14.3.4 Test Suite: Ollama Inference Circuit Breaker.

Verifies all 17 specified circuit breaker scenarios:
1. Initial CLOSED state.
2. Three consecutive connection failures open the breaker.
3. Successful inference resets consecutive failure count.
4. Repeated timeout threshold within the rolling window.
5. Insufficient timeout samples do not open the breaker.
6. OPEN rejects requests before acquiring InferenceGate.
7. Fast-fail raises CircuitBreakerOpenError.
8. Cooldown transition to HALF_OPEN.
9. Successful probe returns CLOSED.
10. Failed probe returns OPEN.
11. Only one concurrent recovery probe is possible.
12. Concurrent requests cannot bypass HALF_OPEN.
13. Schema validation errors do not affect breaker state.
14. Policy errors do not affect breaker state.
15. Retry policy correctly handles CircuitBreakerOpenError.
16. Single-inference concurrency remains exactly one.
17. Recovery after an Ollama outage permits normal inference.
"""
from __future__ import annotations

import errno
import socket
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

from backend.app.graph.nodes.specialists import (
    FALLBACK_LLM_CONNECTION_ERROR,
    FALLBACK_SCHEMA_VALIDATION_EXHAUSTED,
    phishing_analyst_node,
)
from backend.app.llm.circuit_breaker import (
    CONSECUTIVE_CONNECTION_FAILURES_THRESHOLD,
    MIN_SAMPLES_FOR_TIMEOUT_RATIO,
    OPEN_COOLDOWN_SECONDS,
    TIMEOUT_RATIO_THRESHOLD,
    CircuitBreakerOpenError,
    CircuitState,
    OllamaCircuitBreaker,
    get_circuit_breaker,
    reset_circuit_breaker,
)
from backend.app.llm.client import call_ollama_chat
from backend.app.llm.queue import get_inference_gate
from backend.app.llm.retry import execute_with_retry, is_transient_transport_error
from backend.app.policy.schemas import PolicyConfig
from backend.app.policy.validator import validate_plan
from backend.app.response.schemas import ProposedResponsePlan
from backend.app.risk.schemas import CorrelatedEvidence, RiskAssessment
from backend.app.state.schemas import SecOpsInvestigationState


@pytest.fixture(autouse=True)
def clean_circuit_breaker():
    """Reset the global circuit breaker before and after each test."""
    reset_circuit_breaker()
    yield
    reset_circuit_breaker()


# ---------------------------------------------------------------------------
# Scenario 1: Initial CLOSED state
# ---------------------------------------------------------------------------
def test_1_initial_closed_state():
    cb = OllamaCircuitBreaker()
    assert cb.state == CircuitState.CLOSED
    assert cb.consecutive_failures == 0
    assert cb.opened_at is None
    # before_request must not raise when CLOSED
    cb.before_request()


# ---------------------------------------------------------------------------
# Scenario 2: Three consecutive connection failures open the breaker
# ---------------------------------------------------------------------------
def test_2_three_consecutive_connection_failures_open_breaker():
    current_time = 100.0
    cb = OllamaCircuitBreaker(time_fn=lambda: current_time)

    # 1st failure
    cb.record_connection_failure(ConnectionRefusedError("Connection refused"))
    assert cb.state == CircuitState.CLOSED
    assert cb.consecutive_failures == 1

    # 2nd failure
    cb.record_connection_failure(ConnectionRefusedError("Connection refused"))
    assert cb.state == CircuitState.CLOSED
    assert cb.consecutive_failures == 2

    # 3rd failure: trips the breaker to OPEN
    cb.record_connection_failure(ConnectionRefusedError("Connection refused"))
    assert cb.state == CircuitState.OPEN
    assert cb.consecutive_failures == 3
    assert cb.opened_at == 100.0


# ---------------------------------------------------------------------------
# Scenario 3: Successful inference resets consecutive failure count
# ---------------------------------------------------------------------------
def test_3_successful_inference_resets_consecutive_failure_count():
    cb = OllamaCircuitBreaker()
    cb.record_connection_failure()
    cb.record_connection_failure()
    assert cb.consecutive_failures == 2

    # Success resets consecutive count
    cb.record_success()
    assert cb.consecutive_failures == 0
    assert cb.state == CircuitState.CLOSED

    # Next failure is count 1, not count 3
    cb.record_connection_failure()
    assert cb.consecutive_failures == 1
    assert cb.state == CircuitState.CLOSED


# ---------------------------------------------------------------------------
# Scenario 4: Repeated timeout threshold within the rolling window
# ---------------------------------------------------------------------------
def test_4_repeated_timeout_threshold_within_rolling_window():
    current_time = 1000.0
    cb = OllamaCircuitBreaker(
        min_samples_for_timeout=4,
        timeout_ratio_threshold=0.50,
        timeout_window_seconds=60.0,
        time_fn=lambda: current_time,
    )

    # 4 samples: 1 success, 3 timeouts (3/4 = 75% > 50%)
    cb.record_success()
    cb.record_timeout()
    cb.record_timeout()
    assert cb.state == CircuitState.CLOSED  # only 2/3 timeouts so far, total 3 < min 4

    # 4th sample is a timeout -> 3/4 = 75% > 50% threshold with 4 samples
    cb.record_timeout()
    assert cb.state == CircuitState.OPEN
    assert cb.opened_at == 1000.0


# ---------------------------------------------------------------------------
# Scenario 5: Insufficient timeout samples do not open the breaker
# ---------------------------------------------------------------------------
def test_5_insufficient_timeout_samples_do_not_open_breaker():
    cb = OllamaCircuitBreaker(min_samples_for_timeout=4, timeout_ratio_threshold=0.50)
    # 2 timeouts out of 2 samples (100%), but total samples (2) < min_samples (4)
    cb.record_timeout()
    cb.record_timeout()

    assert cb.state == CircuitState.CLOSED


# ---------------------------------------------------------------------------
# Scenario 6: OPEN rejects requests before acquiring InferenceGate
# ---------------------------------------------------------------------------
def test_6_open_rejects_requests_before_acquiring_inference_gate():
    cb = get_circuit_breaker()
    # Trip breaker
    for _ in range(3):
        cb.record_connection_failure()
    assert cb.state == CircuitState.OPEN

    with patch("backend.app.llm.client.acquire_inference_slot") as mock_acquire:
        with pytest.raises(CircuitBreakerOpenError):
            call_ollama_chat(messages=[{"role": "user", "content": "test"}])

        # InferenceGate slot acquisition was NEVER attempted
        mock_acquire.assert_not_called()


# ---------------------------------------------------------------------------
# Scenario 7: Fast-fail raises CircuitBreakerOpenError
# ---------------------------------------------------------------------------
def test_7_fast_fail_raises_circuit_breaker_open_error():
    cb = OllamaCircuitBreaker()
    for _ in range(3):
        cb.record_connection_failure()

    with pytest.raises(CircuitBreakerOpenError) as exc_info:
        cb.before_request()

    assert exc_info.value.state == CircuitState.OPEN
    assert "circuit breaker is OPEN" in str(exc_info.value)


# ---------------------------------------------------------------------------
# Scenario 8: Cooldown transition to HALF_OPEN
# ---------------------------------------------------------------------------
def test_8_cooldown_transition_to_half_open():
    clock = 100.0
    cb = OllamaCircuitBreaker(cooldown_seconds=30.0, time_fn=lambda: clock)

    # Trip breaker at T=100
    for _ in range(3):
        cb.record_connection_failure()
    assert cb.state == CircuitState.OPEN

    # At T=120 (20s into cooldown) -> still OPEN
    clock = 120.0
    assert cb.state == CircuitState.OPEN

    # At T=130 (30s cooldown elapsed) -> transitions to HALF_OPEN
    clock = 130.0
    assert cb.state == CircuitState.HALF_OPEN


# ---------------------------------------------------------------------------
# Scenario 9: Successful probe returns CLOSED
# ---------------------------------------------------------------------------
def test_9_successful_probe_returns_closed():
    clock = 100.0
    cb = OllamaCircuitBreaker(cooldown_seconds=30.0, time_fn=lambda: clock)
    for _ in range(3):
        cb.record_connection_failure()

    # Move past cooldown
    clock = 131.0
    assert cb.state == CircuitState.HALF_OPEN

    # Recovery probe succeeds
    cb.before_request(probe_fn=lambda: True)

    assert cb.state == CircuitState.CLOSED
    assert cb.consecutive_failures == 0
    assert cb.opened_at is None


# ---------------------------------------------------------------------------
# Scenario 10: Failed probe returns OPEN
# ---------------------------------------------------------------------------
def test_10_failed_probe_returns_open():
    clock = 100.0
    cb = OllamaCircuitBreaker(cooldown_seconds=30.0, time_fn=lambda: clock)
    for _ in range(3):
        cb.record_connection_failure()

    # Move past cooldown
    clock = 131.0
    assert cb.state == CircuitState.HALF_OPEN

    # Recovery probe fails
    with pytest.raises(CircuitBreakerOpenError):
        cb.before_request(probe_fn=lambda: False)

    # Returned to OPEN with updated opened_at
    assert cb.state == CircuitState.OPEN
    assert cb.opened_at == 131.0


# ---------------------------------------------------------------------------
# Scenario 11: Only one concurrent recovery probe is possible
# ---------------------------------------------------------------------------
def test_11_only_one_concurrent_recovery_probe_is_possible():
    clock = 100.0
    cb = OllamaCircuitBreaker(cooldown_seconds=30.0, time_fn=lambda: clock)
    for _ in range(3):
        cb.record_connection_failure()

    # Enter HALF_OPEN
    clock = 131.0
    assert cb.state == CircuitState.HALF_OPEN

    probe_started = threading.Event()
    probe_release = threading.Event()
    probe_executed_count = 0
    errors = []

    def slow_probe():
        nonlocal probe_executed_count
        probe_executed_count += 1
        probe_started.set()
        probe_release.wait(timeout=2.0)
        return True

    def caller_1():
        try:
            cb.before_request(probe_fn=slow_probe)
        except Exception as e:
            errors.append(e)

    def caller_2():
        probe_started.wait(timeout=2.0)
        try:
            cb.before_request(probe_fn=slow_probe)
        except Exception as e:
            errors.append(e)

    t1 = threading.Thread(target=caller_1)
    t2 = threading.Thread(target=caller_2)
    t1.start()
    t2.start()

    probe_started.wait(timeout=2.0)
    time.sleep(0.01)  # ensure t2 attempted before release
    probe_release.set()
    t1.join()
    t2.join()

    # Caller 1 ran the probe; Caller 2 received CircuitBreakerOpenError
    assert probe_executed_count == 1
    assert len(errors) == 1
    assert isinstance(errors[0], CircuitBreakerOpenError)
    assert "competing request rejected" in str(errors[0])
    # Breaker is now CLOSED from probe success
    assert cb.state == CircuitState.CLOSED


# ---------------------------------------------------------------------------
# Scenario 12: Concurrent requests cannot bypass HALF_OPEN
# ---------------------------------------------------------------------------
def test_12_concurrent_requests_cannot_bypass_half_open():
    clock = 100.0
    cb = OllamaCircuitBreaker(cooldown_seconds=30.0, time_fn=lambda: clock)
    for _ in range(3):
        cb.record_connection_failure()

    clock = 131.0
    assert cb.state == CircuitState.HALF_OPEN

    # Ensure probe fails
    with pytest.raises(CircuitBreakerOpenError):
        cb.before_request(probe_fn=lambda: False)

    # Immediately verify that any subsequent request is strictly rejected
    with pytest.raises(CircuitBreakerOpenError):
        cb.before_request()


# ---------------------------------------------------------------------------
# Scenario 13: Schema validation errors do not affect breaker state
# ---------------------------------------------------------------------------
def test_13_schema_validation_errors_do_not_affect_breaker_state():
    cb = get_circuit_breaker()
    assert cb.state == CircuitState.CLOSED
    assert cb.consecutive_failures == 0

    state: SecOpsInvestigationState = {
        "investigation_id": "inv-schema-test",
        "event_type": "phishing",
        "raw_payload": {"sender": "test@domain.xyz"},
    }

    # Simulate LLM producing non-JSON text that fails schema validation
    with patch("backend.app.graph.nodes.specialists.call_ollama_chat") as mock_chat:
        mock_chat.return_value = {"message": {"content": "not json"}}
        res = phishing_analyst_node(state)

    finding = res["findings"][0]
    assert finding.details.get("fallback_type") == FALLBACK_SCHEMA_VALIDATION_EXHAUSTED
    # Breaker must NOT record connection failures or timeouts
    assert cb.state == CircuitState.CLOSED
    assert cb.consecutive_failures == 0


# ---------------------------------------------------------------------------
# Scenario 14: Policy errors do not affect breaker state
# ---------------------------------------------------------------------------
def test_14_policy_errors_do_not_affect_breaker_state():
    cb = get_circuit_breaker()
    assert cb.state == CircuitState.CLOSED

    # Execute a policy check that results in BLOCKED
    proposed = ProposedResponsePlan(
        investigation_id="inv-policy-test",
        actions=[],
    )
    risk = RiskAssessment(
        risk_score=50.0,
        risk_level="medium",
        base_score=50.0,
        corroboration_boost=0.0,
        contributing_factors=[],
        conflict_flag=False,
        degraded=False,
    )
    evidence = CorrelatedEvidence(
        total_findings=0,
        active_findings=0,
        fallback_findings=0,
        highest_severity="info",
        correlations=[],
        conflicts=[],
        unique_indicators=[],
    )
    policy = PolicyConfig(
        content_hash="sha256:dummy",
        policy_version="1.0",
        allow_endpoint_isolation=False,
        allow_credential_reset=False,
        allow_indicator_block=False,
        max_actions_per_plan=10,
        max_targets_per_action=25,
        max_total_entities=50,
        protected_indicators=[],
        risk_overrides={},
    )

    verdict = validate_plan(
        proposed=proposed,
        risk_assessment=risk,
        correlated_evidence=evidence,
        policy=policy,
        inventory=None,
        parse_blocking_rules=["PARSING_FAILED"],
    )
    assert verdict.overall_decision == "BLOCKED"
    # Breaker state untouched
    assert cb.state == CircuitState.CLOSED
    assert cb.consecutive_failures == 0


# ---------------------------------------------------------------------------
# Scenario 15: Retry policy correctly handles CircuitBreakerOpenError
# ---------------------------------------------------------------------------
def test_15_retry_policy_correctly_handles_circuit_breaker_open_error():
    err = CircuitBreakerOpenError("Breaker is open")

    # In retry policy, is_transient_transport_error must return False for CircuitBreakerOpenError
    assert is_transient_transport_error(err) is False

    call_count = 0
    slept = []

    def op(timeout: float):
        nonlocal call_count
        call_count += 1
        raise err

    # Must fail fast on attempt 1 without sleeping or retrying
    with pytest.raises(CircuitBreakerOpenError):
        execute_with_retry(
            operation=op,
            caller="test_caller",
            investigation_id="inv-cb-15",
            sleep_fn=slept.append,
        )

    assert call_count == 1
    assert len(slept) == 0


# ---------------------------------------------------------------------------
# Scenario 16: Single-inference concurrency remains exactly one
# ---------------------------------------------------------------------------
def test_16_single_inference_concurrency_remains_exactly_one():
    gate = get_inference_gate()
    cb = get_circuit_breaker()
    active_concurrency = 0
    max_concurrency = 0
    lock = threading.Lock()
    errors = []

    def worker(idx: int):
        nonlocal active_concurrency, max_concurrency
        try:
            cb.before_request()
            with gate.acquire(caller=f"worker_{idx}", timeout=5.0):
                with lock:
                    active_concurrency += 1
                    if active_concurrency > max_concurrency:
                        max_concurrency = active_concurrency
                time.sleep(0.01)
                with lock:
                    active_concurrency -= 1
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(errors) == 0
    assert max_concurrency == 1


# ---------------------------------------------------------------------------
# Scenario 17: Recovery after an Ollama outage permits normal inference
# ---------------------------------------------------------------------------
def test_17_recovery_after_ollama_outage_permits_normal_inference():
    clock = 1000.0
    cb = OllamaCircuitBreaker(cooldown_seconds=30.0, time_fn=lambda: clock)

    # 1. Normal inference succeeds
    cb.before_request()
    cb.record_success()
    assert cb.state == CircuitState.CLOSED

    # 2. Outage: 3 consecutive connection failures occur
    for _ in range(3):
        cb.record_connection_failure(ConnectionRefusedError("Connection refused"))
    assert cb.state == CircuitState.OPEN

    # 3. Subsequent calls fail fast
    with pytest.raises(CircuitBreakerOpenError):
        cb.before_request()

    # 4. Outage resolves, cooldown passes (30s)
    clock = 1035.0
    assert cb.state == CircuitState.HALF_OPEN

    # 5. Recovery probe succeeds (/api/tags health check)
    cb.before_request(probe_fn=lambda: True)
    assert cb.state == CircuitState.CLOSED

    # 6. Normal inference resumes seamlessly
    cb.before_request()
    cb.record_success()
    assert cb.state == CircuitState.CLOSED
