"""
Phase 14.3.3 Test Suite: Bounded Retries, Exponential Backoff & Investigation Deadlines.

Verifies all 18 specified reliability and security scenarios:
1. Successful inference requires no retry.
2. Timeout causes bounded retry.
3. Connection reset follows retry policy.
4. Connection refusal fails fast.
5. Backoff increases exponentially.
6. Maximum backoff is respected (8.0s).
7. Jitter remains within bounds (±25%).
8. Per-operation retry budget is enforced (max 2 retries).
9. Investigation-wide retry budget is enforced across specialists (max 4 retries).
10. Specialist deadline interrupts further attempts.
11. Investigation deadline interrupts nested operations.
12. Queue waiting consumes deadline.
13. Checkpoint resume preserves retry accounting.
14. Restart does not reset original investigation deadline.
15. Existing schema-correction retries remain independent.
16. All-specialist failure produces INCONCLUSIVE / UNASSESSED.
17. Partial specialist success preserves legitimate risk.
18. Inference gate never permits concurrency above one.
"""
from __future__ import annotations

import errno
import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from backend.app.graph.checkpointer import get_sqlite_checkpointer
from backend.app.graph.nodes.response_planner import response_planner_node
from backend.app.graph.nodes.specialists import (
    FALLBACK_DEADLINE_EXCEEDED,
    FALLBACK_LLM_CALL_TIMEOUT,
    FALLBACK_LLM_CONNECTION_ERROR,
    FALLBACK_SCHEMA_VALIDATION_EXHAUSTED,
    _make_fallback_finding,
    _run_specialist,
    phishing_analyst_node,
    threat_intel_node,
)
from backend.app.graph.nodes.synthesizer import synthesizer_node
from backend.app.llm.client import call_ollama_chat
from backend.app.llm.queue import acquire_inference_slot, get_inference_gate
from backend.app.llm.retry import (
    INITIAL_BACKOFF_SECONDS,
    JITTER_RATIO,
    MAX_BACKOFF_SECONDS,
    MAX_TRANSPORT_RETRIES_PER_INVESTIGATION,
    MAX_TRANSPORT_RETRIES_PER_OPERATION,
    InvestigationRetryTracker,
    calculate_backoff,
    execute_with_retry,
    get_investigation_retry_tracker,
    is_transient_transport_error,
    reset_investigation_retry_trackers,
)
from backend.app.llm.timeout import (
    INVESTIGATION_DEADLINE_SECONDS,
    SPECIALIST_DEADLINE_SECONDS,
    DeadlineTracker,
    InvestigationDeadlineTracker,
)
from backend.app.response.schemas import ResponsePlan
from backend.app.risk.schemas import CorrelatedEvidence, RiskAssessment
from backend.app.state.schemas import (
    SecOpsInvestigationState,
    SpecialistFinding,
    SynthesisReport,
)


@pytest.fixture(autouse=True)
def clean_retry_state():
    """Ensure in-process retry trackers are cleared between test runs."""
    reset_investigation_retry_trackers()
    yield
    reset_investigation_retry_trackers()


# ---------------------------------------------------------------------------
# Scenario 1: Successful inference requires no retry
# ---------------------------------------------------------------------------
def test_scenario_1_successful_inference_requires_no_retry():
    call_count = 0
    slept = []

    def op(timeout: float) -> str:
        nonlocal call_count
        call_count += 1
        return "success"

    result, records = execute_with_retry(
        operation=op,
        caller="test_specialist",
        investigation_id="inv-scen-1",
        sleep_fn=slept.append,
    )

    assert result == "success"
    assert call_count == 1
    assert len(records) == 0
    assert len(slept) == 0


# ---------------------------------------------------------------------------
# Scenario 2: Timeout causes bounded retry
# ---------------------------------------------------------------------------
def test_scenario_2_timeout_causes_bounded_retry():
    attempts = 0
    slept = []

    def op(timeout: float) -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise TimeoutError("Socket timeout on inference")
        return "recovered"

    result, records = execute_with_retry(
        operation=op,
        caller="test_specialist",
        investigation_id="inv-scen-2",
        sleep_fn=slept.append,
        jitter=0.0,
    )

    assert result == "recovered"
    assert attempts == 2
    assert len(records) == 1
    assert records[0]["attempt"] == 1
    assert records[0]["error_type"] == "TimeoutError"
    assert records[0]["backoff_seconds"] == 1.0
    assert len(slept) == 1
    assert slept[0] == 1.0


# ---------------------------------------------------------------------------
# Scenario 3: Connection reset follows retry policy
# ---------------------------------------------------------------------------
def test_scenario_3_connection_reset_follows_retry_policy():
    attempts = 0
    slept = []

    def op(timeout: float) -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise ConnectionResetError("Connection reset by peer")
        return "recovered_after_reset"

    result, records = execute_with_retry(
        operation=op,
        caller="test_specialist",
        investigation_id="inv-scen-3",
        sleep_fn=slept.append,
        jitter=0.0,
    )

    assert result == "recovered_after_reset"
    assert attempts == 2
    assert len(records) == 1
    assert records[0]["error_type"] == "ConnectionResetError"
    assert records[0]["backoff_seconds"] == 1.0
    assert len(slept) == 1


# ---------------------------------------------------------------------------
# Scenario 4: Connection refusal fails fast
# ---------------------------------------------------------------------------
def test_scenario_4_connection_refusal_fails_fast():
    attempts = 0
    slept = []

    def op(timeout: float) -> str:
        nonlocal attempts
        attempts += 1
        raise ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused")

    with pytest.raises(ConnectionRefusedError):
        execute_with_retry(
            operation=op,
            caller="test_specialist",
            investigation_id="inv-scen-4",
            sleep_fn=slept.append,
        )

    # Must fail fast on attempt 1 without retrying or sleeping
    assert attempts == 1
    assert len(slept) == 0


# ---------------------------------------------------------------------------
# Scenario 5: Backoff increases exponentially
# ---------------------------------------------------------------------------
def test_scenario_5_backoff_increases_exponentially():
    # Attempt 1: 1.0 * (2^0) = 1.0s
    d1 = calculate_backoff(attempt=1, jitter=0.0)
    # Attempt 2: 1.0 * (2^1) = 2.0s
    d2 = calculate_backoff(attempt=2, jitter=0.0)
    # Attempt 3: 1.0 * (2^2) = 4.0s
    d3 = calculate_backoff(attempt=3, jitter=0.0)
    # Attempt 4: 1.0 * (2^3) = 8.0s
    d4 = calculate_backoff(attempt=4, jitter=0.0)

    assert d1 == 1.0
    assert d2 == 2.0
    assert d3 == 4.0
    assert d4 == 8.0
    assert d2 == d1 * 2
    assert d3 == d2 * 2
    assert d4 == d3 * 2


# ---------------------------------------------------------------------------
# Scenario 6: Maximum backoff is respected (8.0s)
# ---------------------------------------------------------------------------
def test_scenario_6_maximum_backoff_is_respected():
    # Attempts beyond 4 must cap at MAX_BACKOFF_SECONDS (8.0s base)
    d4 = calculate_backoff(attempt=4, jitter=0.0)
    d5 = calculate_backoff(attempt=5, jitter=0.0)
    d10 = calculate_backoff(attempt=10, jitter=0.0)

    assert d4 == 8.0
    assert d5 == 8.0
    assert d10 == 8.0

    # With maximum positive jitter (+25%), max delay cannot exceed 10.0s
    d_max_jitter = calculate_backoff(attempt=10, jitter=0.25)
    assert d_max_jitter == 10.0


# ---------------------------------------------------------------------------
# Scenario 7: Jitter remains within bounds (±25%)
# ---------------------------------------------------------------------------
def test_scenario_7_jitter_remains_within_bounds():
    # Test 500 samples for attempt 1 (base 1.0s, expected bounds: 0.75s to 1.25s)
    delays_1 = [calculate_backoff(attempt=1) for _ in range(500)]
    assert all(0.75 <= d <= 1.25 for d in delays_1)
    avg_1 = sum(delays_1) / len(delays_1)
    assert 0.95 <= avg_1 <= 1.05  # Mean centered around 1.0
    assert len(set(delays_1)) > 100  # True randomness / variance

    # Test 500 samples for attempt 2 (base 2.0s, expected bounds: 1.50s to 2.50s)
    delays_2 = [calculate_backoff(attempt=2) for _ in range(500)]
    assert all(1.50 <= d <= 2.50 for d in delays_2)


# ---------------------------------------------------------------------------
# Scenario 8: Per-operation retry budget is enforced (max 2 retries)
# ---------------------------------------------------------------------------
def test_scenario_8_per_operation_retry_budget_enforced():
    attempts = 0
    slept = []

    def op(timeout: float) -> str:
        nonlocal attempts
        attempts += 1
        raise socket.timeout("Timed out waiting for response")

    with pytest.raises(socket.timeout):
        execute_with_retry(
            operation=op,
            caller="test_specialist",
            investigation_id="inv-scen-8",
            max_operation_retries=MAX_TRANSPORT_RETRIES_PER_OPERATION,  # 2
            sleep_fn=slept.append,
            jitter=0.0,
        )

    # 1 initial attempt + 2 retries = 3 attempts total
    assert attempts == 3
    assert len(slept) == 2
    assert slept[0] == 1.0
    assert slept[1] == 2.0


# ---------------------------------------------------------------------------
# Scenario 9: Investigation-wide retry budget is enforced across specialists (max 4 retries)
# ---------------------------------------------------------------------------
def test_scenario_9_investigation_retry_budget_enforced_across_specialists():
    tracker = get_investigation_retry_tracker("inv-scen-9")
    slept = []

    # Specialist A: encounters 2 transient errors and succeeds on attempt 3 (consumes 2 retries)
    att_a = 0
    def op_a(timeout: float):
        nonlocal att_a
        att_a += 1
        if att_a <= 2:
            raise TimeoutError("Specialist A timeout")
        return "spec_a_done"

    res_a, rec_a = execute_with_retry(
        op_a, caller="specialist_a", investigation_id="inv-scen-9",
        retry_tracker=tracker, sleep_fn=slept.append, jitter=0.0
    )
    assert res_a == "spec_a_done"
    assert att_a == 3
    assert len(rec_a) == 2
    assert tracker.retries_used == 2
    assert tracker.retries_remaining == 2

    # Specialist B: encounters 2 transient errors and succeeds on attempt 3 (consumes remaining 2 retries)
    att_b = 0
    def op_b(timeout: float):
        nonlocal att_b
        att_b += 1
        if att_b <= 2:
            raise TimeoutError("Specialist B timeout")
        return "spec_b_done"

    res_b, rec_b = execute_with_retry(
        op_b, caller="specialist_b", investigation_id="inv-scen-9",
        retry_tracker=tracker, sleep_fn=slept.append, jitter=0.0
    )
    assert res_b == "spec_b_done"
    assert att_b == 3
    assert len(rec_b) == 2
    assert tracker.retries_used == 4
    assert tracker.retries_remaining == 0

    # Specialist C: encounters transient error on attempt 1
    # Investigation budget exhausted (4/4 used) -> must NOT retry, fails fast!
    att_c = 0
    def op_c(timeout: float):
        nonlocal att_c
        att_c += 1
        raise TimeoutError("Specialist C timeout")

    with pytest.raises(TimeoutError):
        execute_with_retry(
            op_c, caller="specialist_c", investigation_id="inv-scen-9",
            retry_tracker=tracker, sleep_fn=slept.append, jitter=0.0
        )

    assert att_c == 1  # Exactly 1 attempt, zero additional retries allowed
    assert tracker.retries_used == 4


# ---------------------------------------------------------------------------
# Scenario 10: Specialist deadline interrupts further attempts
# ---------------------------------------------------------------------------
def test_scenario_10_specialist_deadline_interrupts_further_attempts():
    slept = []
    # Create a deadline tracker that already has 0.2s remaining
    tracker = DeadlineTracker(deadline_seconds=0.2)

    def op(timeout: float):
        raise TimeoutError("Transient timeout")

    # The backoff for attempt 1 is 1.0s. Since remaining (0.2s) < backoff (1.0s),
    # execute_with_retry must abort retry and raise the exception immediately.
    with pytest.raises(TimeoutError):
        execute_with_retry(
            op,
            caller="specialist_timeout",
            investigation_id="inv-scen-10",
            deadline_tracker=tracker,
            sleep_fn=slept.append,
            jitter=0.0,
        )

    assert len(slept) == 0  # Did not sleep past deadline


# ---------------------------------------------------------------------------
# Scenario 11: Investigation deadline interrupts nested operations
# ---------------------------------------------------------------------------
def test_scenario_11_investigation_deadline_interrupts_nested_operations():
    # Investigation started 179.8 seconds ago, only 0.2s remaining
    now = datetime.now(timezone.utc)
    start_utc = (now - timedelta(seconds=179.8)).isoformat()
    deadline_utc = (now + timedelta(seconds=0.2)).isoformat()

    inv_tracker = InvestigationDeadlineTracker(
        start_utc=start_utc,
        deadline_utc=deadline_utc,
        deadline_seconds=INVESTIGATION_DEADLINE_SECONDS,
    )

    # Requested timeout 60s is capped by remaining time (~0.2s)
    op_timeout = inv_tracker.get_operation_timeout(60.0)
    assert 0.0 < op_timeout <= 0.25

    # If already expired, execute_with_retry immediately raises TimeoutError
    expired_start = (now - timedelta(seconds=200.0)).isoformat()
    expired_deadline = (now - timedelta(seconds=20.0)).isoformat()
    expired_tracker = InvestigationDeadlineTracker(
        start_utc=expired_start,
        deadline_utc=expired_deadline,
    )
    assert expired_tracker.expired is True

    slept = []
    with pytest.raises(TimeoutError) as exc_info:
        execute_with_retry(
            lambda t: "ok",
            caller="nested_op",
            investigation_id="inv-scen-11",
            investigation_deadline_tracker=expired_tracker,
            sleep_fn=slept.append,
        )

    assert "Investigation deadline expired" in str(exc_info.value)
    assert len(slept) == 0


# ---------------------------------------------------------------------------
# Scenario 12: Queue waiting consumes deadline
# ---------------------------------------------------------------------------
def test_scenario_12_queue_waiting_consumes_deadline():
    # Simulate acquire_inference_slot taking 15,000ms (15s) in queue
    with patch("backend.app.llm.client.acquire_inference_slot") as mock_slot:
        mock_cm = MagicMock()
        # contextmanager yields queue_wait_ms
        mock_cm.__enter__.return_value = 15000.0
        mock_cm.__exit__.return_value = None
        mock_slot.return_value = mock_cm

        with patch("http.client.HTTPConnection") as mock_conn_cls:
            mock_conn = MagicMock()
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.read.return_value = b'{"message": {"role": "assistant", "content": "ok"}}'
            mock_conn.getresponse.return_value = mock_resp
            mock_conn_cls.return_value = mock_conn

            res = call_ollama_chat(
                messages=[{"role": "user", "content": "hi"}],
                timeout=30.0,
                caller="test_queue_wait",
            )

            # Socket timeout must be 30.0 - (15000 / 1000) = 15.0s
            mock_conn_cls.assert_called_once_with(
                mock_conn_cls.call_args[0][0],
                mock_conn_cls.call_args[0][1],
                timeout=15.0,
            )
            assert res["_queue_wait_ms"] == 15000.0


# ---------------------------------------------------------------------------
# Scenario 13: Checkpoint resume preserves retry accounting
# ---------------------------------------------------------------------------
def test_scenario_13_checkpoint_resume_preserves_retry_accounting(tmp_path):
    db_path = str(tmp_path / "checkpointer_test.db")
    checkpointer = get_sqlite_checkpointer(db_path)

    # Initial state with 2 transport retries recorded
    config = {"configurable": {"thread_id": "inv-scen-13", "checkpoint_ns": ""}}
    state: SecOpsInvestigationState = {
        "investigation_id": "inv-scen-13",
        "event_type": "phishing",
        "transport_retries": [
            {"caller": "phishing_analyst", "attempt": 1, "backoff_seconds": 1.0},
            {"caller": "phishing_analyst", "attempt": 2, "backoff_seconds": 2.0},
        ],
    }

    # Save to checkpoint
    from langgraph.checkpoint.base import empty_checkpoint
    cp = empty_checkpoint()
    cp["channel_values"] = dict(state)
    checkpointer.put(config, cp, {}, {})

    # Restore from checkpoint
    loaded_tuple = checkpointer.get_tuple(config)
    assert loaded_tuple is not None
    restored_state = loaded_tuple.checkpoint["channel_values"]

    assert len(restored_state["transport_retries"]) == 2

    # Initialize tracker from restored state
    tracker = get_investigation_retry_tracker(
        "inv-scen-13",
        initial_retries=len(restored_state["transport_retries"]),
    )
    assert tracker.retries_used == 2
    assert tracker.retries_remaining == 2


# ---------------------------------------------------------------------------
# Scenario 14: Restart does not reset original investigation deadline
# ---------------------------------------------------------------------------
def test_scenario_14_restart_does_not_reset_original_investigation_deadline():
    # Investigation admitted 60s ago with 180s total budget
    now = datetime.now(timezone.utc)
    original_start = (now - timedelta(seconds=60.0)).isoformat()
    original_deadline = (now - timedelta(seconds=60.0) + timedelta(seconds=180.0)).isoformat()

    # Process "restarts" and reconstructs tracker from persisted ISO strings
    restarted_tracker = InvestigationDeadlineTracker(
        start_utc=original_start,
        deadline_utc=original_deadline,
        deadline_seconds=180.0,
    )

    # Remaining time must be ~120s (NOT reset to 180s!)
    rem = restarted_tracker.remaining
    assert 118.0 <= rem <= 122.0
    assert restarted_tracker.elapsed >= 60.0


# ---------------------------------------------------------------------------
# Scenario 15: Existing schema-correction retries remain independent
# ---------------------------------------------------------------------------
def test_scenario_15_schema_correction_retries_remain_independent():
    # Simulate LLM producing invalid JSON twice, triggering schema retries
    state: SecOpsInvestigationState = {
        "investigation_id": "inv-scen-15",
        "event_type": "phishing",
        "raw_payload": {"sender": "test@domain.xyz"},
    }

    with patch("backend.app.graph.nodes.specialists.call_ollama_chat") as mock_chat:
        # Returns invalid string, causing schema validation failure
        mock_chat.return_value = {
            "message": {"content": "This is definitely not json"}
        }

        with patch("backend.app.llm.retry.time.sleep") as mock_sleep:
            result = phishing_analyst_node(state)

    finding = result["findings"][0]
    # Falls back to schema validation exhausted
    assert finding.details.get("fallback_type") == FALLBACK_SCHEMA_VALIDATION_EXHAUSTED
    # Transport retries remain 0 because HTTP transport was successful
    assert len(result.get("transport_retries", [])) == 0
    mock_sleep.assert_not_called()


# ---------------------------------------------------------------------------
# Scenario 16: All-specialist failure produces INCONCLUSIVE / UNASSESSED
# ---------------------------------------------------------------------------
def test_scenario_16_all_specialist_failure_produces_inconclusive_unassessed():
    f1 = _make_fallback_finding(
        specialist_type="phishing_analyst",
        investigation_id="inv-scen-16",
        fallback_type=FALLBACK_DEADLINE_EXCEEDED,
        fallback_reason="Specialist deadline exceeded",
    )
    f2 = _make_fallback_finding(
        specialist_type="threat_intel",
        investigation_id="inv-scen-16",
        fallback_type=FALLBACK_LLM_CALL_TIMEOUT,
        fallback_reason="LLM call timed out",
    )

    state: SecOpsInvestigationState = {
        "investigation_id": "inv-scen-16",
        "event_type": "phishing",
        "raw_payload": {},
        "findings": [f1, f2],
    }

    synth_res = synthesizer_node(state)

    # Core invariant: failure must NEVER default to 'low' risk
    assert synth_res["status"] == "inconclusive"
    synthesis: SynthesisReport = synth_res["synthesis"]
    assert synthesis.overall_status == "inconclusive"
    assert synthesis.risk_level == "unassessed"
    assert synthesis.risk_score == 0.0
    assert synthesis.degraded is True


# ---------------------------------------------------------------------------
# Scenario 17: Partial specialist success preserves legitimate risk
# ---------------------------------------------------------------------------
def test_scenario_17_partial_specialist_success_preserves_legitimate_risk():
    # Specialist 1 succeeded with legitimate high risk finding
    f_active = SpecialistFinding(
        specialist="phishing_analyst",
        finding_id="inv-scen-17-phishing-001",
        severity="high",
        summary="High confidence credential harvesting detected",
        indicators=["https://malicious-portal.xyz/login"],
        confidence=0.95,
    )
    # Specialist 2 timed out and produced fallback finding
    f_fallback = _make_fallback_finding(
        specialist_type="threat_intel",
        investigation_id="inv-scen-17",
        fallback_type=FALLBACK_DEADLINE_EXCEEDED,
        fallback_reason="Investigation deadline exceeded",
    )

    state: SecOpsInvestigationState = {
        "investigation_id": "inv-scen-17",
        "event_type": "phishing",
        "raw_payload": {"url": "https://malicious-portal.xyz/login"},
        "findings": [f_active, f_fallback],
    }

    synth_res = synthesizer_node(state)

    assert synth_res["status"] == "synthesized"
    synthesis: SynthesisReport = synth_res["synthesis"]
    assert synthesis.overall_status == "degraded"
    # Preserves legitimate risk from active findings
    assert synthesis.risk_level == "high"
    assert synthesis.risk_score > 50.0
    assert synthesis.degraded is True


# ---------------------------------------------------------------------------
# Scenario 18: Inference gate never permits concurrency above one
# ---------------------------------------------------------------------------
def test_scenario_18_inference_gate_never_permits_concurrency_above_one():
    gate = get_inference_gate()
    current_concurrency = 0
    max_concurrency_observed = 0
    lock = threading.Lock()
    errors = []

    def worker(worker_id: int):
        nonlocal current_concurrency, max_concurrency_observed
        try:
            with gate.acquire(caller=f"worker_{worker_id}", timeout=10.0):
                with lock:
                    current_concurrency += 1
                    if current_concurrency > max_concurrency_observed:
                        max_concurrency_observed = current_concurrency
                # Hold slot briefly to test contention
                time.sleep(0.01)
                with lock:
                    current_concurrency -= 1
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(errors) == 0
    # Concurrency must strictly never exceed 1
    assert max_concurrency_observed == 1


# ---------------------------------------------------------------------------
# Scenario 19: Response planner receives bounded transport retry
# ---------------------------------------------------------------------------
def test_scenario_19_response_planner_receives_bounded_transport_retry():
    risk = RiskAssessment(
        risk_score=75.0,
        risk_level="high",
        base_score=75.0,
        corroboration_boost=0.0,
        contributing_factors=["Malicious phishing link confirmed"],
        conflict_flag=False,
        degraded=False,
    )
    evidence = CorrelatedEvidence(
        total_findings=1,
        active_findings=1,
        fallback_findings=0,
        highest_severity="high",
        correlations=[],
        conflicts=[],
        unique_indicators=["https://evil-portal.xyz/login"],
    )
    state = {
        "investigation_id": "inv-scen-19",
        "risk_assessment": risk,
        "correlated_evidence": evidence,
        "synthesis": None,
    }

    call_count = 0
    slept = []

    def mock_chat(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise socket.timeout("Planner LLM socket timeout")
        return {
            "message": {
                "content": json.dumps({
                    "investigation_id": "inv-scen-19",
                    "actions": [
                        {
                            "action_type": "recommend_indicator_block",
                            "target_namespace": "INDICATOR",
                            "targets": ["https://evil-portal.xyz/login"],
                            "indicator_type": "URL",
                            "rationale": "Block confirmed phishing URL",
                            "priority": "high",
                        }
                    ],
                })
            }
        }

    import json
    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat", side_effect=mock_chat):
        with patch("backend.app.llm.retry.time.sleep", side_effect=slept.append):
            result = response_planner_node(state)

    assert call_count == 2
    assert len(slept) == 1
    plan: ResponsePlan = result["response_plan"]
    assert plan is not None
    assert plan.overall_decision == "VALIDATED"
    assert len(plan.actions) == 1
    # Transport retries recorded and returned
    retries = result.get("transport_retries", [])
    assert len(retries) == 1
    assert retries[0]["caller"] == "response_planner"
    assert retries[0]["error_type"] in ("TimeoutError", "timeout")


# ---------------------------------------------------------------------------
# Scenario 20: Response planner shares investigation retry budget
# ---------------------------------------------------------------------------
def test_scenario_20_response_planner_shares_investigation_retry_budget():
    tracker = get_investigation_retry_tracker("inv-scen-20", initial_retries=3)
    assert tracker.retries_used == 3
    assert tracker.retries_remaining == 1

    risk = RiskAssessment(
        risk_score=75.0,
        risk_level="high",
        base_score=75.0,
        corroboration_boost=0.0,
        contributing_factors=["Test"],
        conflict_flag=False,
        degraded=False,
    )
    evidence = CorrelatedEvidence(
        total_findings=1,
        active_findings=1,
        fallback_findings=0,
        highest_severity="high",
        correlations=[],
        conflicts=[],
        unique_indicators=["evil.com"],
    )
    state = {
        "investigation_id": "inv-scen-20",
        "risk_assessment": risk,
        "correlated_evidence": evidence,
        "synthesis": None,
        "transport_retries": [
            {"caller": "phishing_analyst", "attempt": 1},
            {"caller": "phishing_analyst", "attempt": 2},
            {"caller": "threat_intel", "attempt": 1},
        ],
    }

    call_count = 0
    slept = []

    def mock_chat(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        # Always fail with transient timeout
        raise TimeoutError("Planner inference timeout")

    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat", side_effect=mock_chat):
        with patch("backend.app.llm.retry.time.sleep", side_effect=slept.append):
            result = response_planner_node(state)

    # Attempt 1 fails, attempt 2 (retry 1) consumes 4th retry.
    # At that point, investigation budget is exhausted (4/4).
    # Cannot retry further, fails fast to safe empty plan.
    assert call_count == 2
    assert tracker.retries_used == 4
    assert tracker.retries_remaining == 0
    plan: ResponsePlan = result["response_plan"]
    assert plan is not None
    assert len(plan.actions) == 0  # Safe empty plan fallback


# ---------------------------------------------------------------------------
# Scenario 21: Response planner respects investigation deadline
# ---------------------------------------------------------------------------
def test_scenario_21_response_planner_respects_investigation_deadline():
    now = datetime.now(timezone.utc)
    # Deadline expired 10 seconds ago
    expired_start = (now - timedelta(seconds=200.0)).isoformat()
    expired_deadline = (now - timedelta(seconds=10.0)).isoformat()

    risk = RiskAssessment(
        risk_score=75.0,
        risk_level="high",
        base_score=75.0,
        corroboration_boost=0.0,
        contributing_factors=["Test"],
        conflict_flag=False,
        degraded=False,
    )
    evidence = CorrelatedEvidence(
        total_findings=1,
        active_findings=1,
        fallback_findings=0,
        highest_severity="high",
        correlations=[],
        conflicts=[],
        unique_indicators=["evil.com"],
    )
    state = {
        "investigation_id": "inv-scen-21",
        "investigation_start_utc": expired_start,
        "investigation_deadline_utc": expired_deadline,
        "risk_assessment": risk,
        "correlated_evidence": evidence,
        "synthesis": None,
    }

    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat") as mock_chat:
        result = response_planner_node(state)
        # When deadline is expired, execute_with_retry raises TimeoutError before calling Ollama!
        mock_chat.assert_not_called()

    # Returns safe empty plan
    plan: ResponsePlan = result["response_plan"]
    assert plan is not None
    assert len(plan.actions) == 0

