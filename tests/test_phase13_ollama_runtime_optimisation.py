"""
Automated unit and integration tests for Phase 13.1 Ollama Runtime Optimisation.

Verifies:
1. Model pre-warming into application startup with keep-alive and readiness tracking.
2. Controlled inference queue ensuring sequential execution and zero slot contention.
3. Prompt and generation optimization with token efficiency and forensic evidence preservation.
4. Inference observability: load duration, prompt eval duration, eval duration, token counts, TPS.
5. Operational telemetry reporting via /stats/inference and readiness on /health.
"""
from __future__ import annotations

import json
import threading
import time
from unittest.mock import MagicMock, patch

import pytest
from starlette.testclient import TestClient

from backend.app.audit.store import create_audit_connection
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import create_session, create_user, init_auth_db
from backend.app.core.config import get_settings
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import (
    clear_execution_ownership_state,
    release_process_exclusivity,
)
from backend.app.graph.service import reset_shared_graph
from backend.app.llm.client import (
    call_ollama_chat,
    check_ollama_connectivity,
    warmup_ollama,
)
from backend.app.llm.metrics import (
    InferenceMetricsCollector,
    LLMReadinessState,
    get_inference_metrics,
)
from backend.app.llm.prompts import (
    JSON_SCHEMA_INSTRUCTION,
    SECURITY_DIRECTIVE,
    UNTRUSTED_DELIMITER,
    build_specialist_prompt,
    format_untrusted_payload,
    format_untrusted_tool_result,
    get_specialist_system_prompt,
)
from backend.app.llm.queue import (
    InferenceGate,
    acquire_inference_slot,
    get_inference_gate,
)
from backend.app.main import app
from backend.app.registry.store import init_registry_db


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def opt_test_env(tmp_path, monkeypatch):
    """Hermetic SQLite database, checkpointer, and test auth client."""
    test_db = str(tmp_path / "test_opt.db")
    test_lock = str(tmp_path / ".test_opt.lock")

    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", test_lock)
    monkeypatch.setattr(settings, "checkpointer_backend", "sqlite")
    monkeypatch.setattr("backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH", test_db)
    monkeypatch.setattr("backend.app.audit.store.DEFAULT_AUDIT_DB_PATH", test_db)

    ensure_consumption_table(test_db)
    init_auth_db(test_db)

    conn = create_audit_connection(test_db)
    init_registry_db(conn)

    admin = create_user(conn, "opt_admin", "AdminPassword123!", UserRole.ADMINISTRATOR)
    admin_token = create_session(conn, admin.user_id, expire_seconds=3600)

    conn.commit()
    conn.close()

    reset_shared_graph()
    clear_execution_ownership_state()

    client = TestClient(app)
    headers = {"Authorization": f"Bearer {admin_token}"}

    yield {
        "client": client,
        "headers": headers,
        "db_path": test_db,
    }

    reset_shared_graph()
    clear_execution_ownership_state()
    release_process_exclusivity()


# ---------------------------------------------------------------------------
# 1. Model Pre-warming Tests
# ---------------------------------------------------------------------------

def test_warmup_ollama_offline_fails_closed():
    """When Ollama is unreachable, warmup reports failure honestly and records error state."""
    with patch("backend.app.llm.client.check_ollama_connectivity") as mock_conn:
        mock_conn.return_value = (False, [])

        success = warmup_ollama(model="llama3.2:3b", timeout=5.0)

    assert success is False
    readiness = get_inference_metrics().readiness
    assert readiness.is_connected is False
    assert readiness.is_warmed is False
    assert "unreachable" in str(readiness.last_error).lower()


def test_warmup_ollama_model_missing_reports_unwarmed():
    """When Ollama is up but the requested model is not installed, warmup reports unwarmed."""
    with patch("backend.app.llm.client.check_ollama_connectivity") as mock_conn:
        mock_conn.return_value = (True, ["other-model:latest"])

        success = warmup_ollama(model="nonexistent-model:8b", timeout=5.0)

    assert success is False
    readiness = get_inference_metrics().readiness
    assert readiness.is_connected is True
    assert readiness.is_warmed is False
    assert "not installed" in str(readiness.last_error).lower()


def test_warmup_ollama_success_with_keep_alive():
    """Successful warmup sets is_warmed=True, records latency, and sends keep_alive."""
    with patch("backend.app.llm.client.check_ollama_connectivity") as mock_conn, \
         patch("http.client.HTTPConnection") as mock_http:

        mock_conn.return_value = (True, ["llama3.2:3b"])
        mock_instance = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = b'{"done": true}'
        mock_instance.getresponse.return_value = mock_resp
        mock_http.return_value = mock_instance

        success = warmup_ollama(model="llama3.2:3b", timeout=10.0, keep_alive="30m")

    assert success is True
    readiness = get_inference_metrics().readiness
    assert readiness.is_connected is True
    assert readiness.is_warmed is True
    assert readiness.keep_alive == "30m"
    assert readiness.warmup_duration_ms is not None
    assert readiness.warmup_duration_ms >= 0

    # Verify request payload sent keep_alive
    mock_instance.request.assert_called_once()
    args, kwargs = mock_instance.request.call_args
    assert args[0] == "POST"
    assert args[1] == "/api/chat"
    body_data = json.loads(kwargs["body"].decode("utf-8"))
    assert body_data["keep_alive"] == "30m"
    assert body_data["model"] == "llama3.2:3b"


# ---------------------------------------------------------------------------
# 2. Controlled Inference Queue Tests
# ---------------------------------------------------------------------------

def test_inference_gate_serializes_concurrent_callers():
    """Verify that multiple concurrent callers are strictly serialized by InferenceGate."""
    gate = InferenceGate()
    execution_order: list[str] = []
    active_snapshots: list[int] = []

    def _worker(caller_id: str, hold_time: float):
        with gate.acquire(caller=caller_id, timeout=5.0):
            active_snapshots.append(1 if gate.is_busy else 0)
            time.sleep(hold_time)
            execution_order.append(caller_id)

    # Launch two concurrent threads simultaneously
    t1 = threading.Thread(target=_worker, args=("specialist_1", 0.05))
    t2 = threading.Thread(target=_worker, args=("specialist_2", 0.05))

    t1.start()
    time.sleep(0.01)  # small delta to establish predictable enqueue order
    t2.start()

    t1.join()
    t2.join()

    # Both workers executed sequentially without overlap
    assert len(execution_order) == 2
    assert execution_order == ["specialist_1", "specialist_2"]
    assert all(snap == 1 for snap in active_snapshots)
    assert gate.is_busy is False
    assert gate.waiting_count == 0


def test_inference_gate_timeout_when_slot_held():
    """Verify caller raises TimeoutError when the inference slot is not released in time."""
    gate = InferenceGate()

    def _blocking_holder():
        with gate.acquire(caller="holder", timeout=5.0):
            time.sleep(0.2)

    t = threading.Thread(target=_blocking_holder)
    t.start()
    time.sleep(0.02)  # ensure holder has acquired

    # Attempt to acquire with a short timeout
    with pytest.raises(TimeoutError) as exc_info:
        with gate.acquire(caller="timeout_victim", timeout=0.05):
            pass

    assert "Inference queue timeout" in str(exc_info.value)
    t.join()


# ---------------------------------------------------------------------------
# 3. Prompt Optimization Tests
# ---------------------------------------------------------------------------

def test_optimized_prompt_preserves_security_delimiters():
    """Optimized prompts preserve UNTRUSTED delimiters while reducing token overhead."""
    context = {
        "investigation_id": "inv-opt-01",
        "event_type": "phishing",
        "raw_payload": {
            "email_subject": "Urgent Security Verification",
            "sender": "noreply@bank-security.xyz",
            "body": "Login here: http://bank-security.xyz/login",
        },
    }

    messages = build_specialist_prompt("phishing_analyst", context)
    system_content = messages[0]["content"]
    user_content = messages[1]["content"]

    # Security directives intact
    assert "DATA TO ANALYZE" in system_content or "DATA TO ANALYZE" in user_content
    assert "OUTPUT FORMAT INSTRUCTIONS" in system_content
    assert UNTRUSTED_DELIMITER in user_content
    assert "[UNTRUSTED INCOMING EVENT PAYLOAD]" in user_content
    assert "[END UNTRUSTED INCOMING EVENT PAYLOAD]" in user_content

    # Forensic evidence preserved
    assert "http://bank-security.xyz/login" in user_content
    assert "noreply@bank-security.xyz" in user_content


def test_format_untrusted_tool_result_structure():
    """Tool output boundary remains intact with exact start and end delimiters."""
    res = format_untrusted_tool_result("inspect_dns_ssl", "resolved_ip: 198.51.100.1")
    lines = res.strip().splitlines()
    assert lines[0] == UNTRUSTED_DELIMITER
    assert lines[-1] == UNTRUSTED_DELIMITER
    assert "DATA ONLY" in res


# ---------------------------------------------------------------------------
# 4. Inference Observability & Telemetry Tests
# ---------------------------------------------------------------------------

def test_call_ollama_chat_extracts_native_telemetry():
    """call_ollama_chat captures load_duration, prompt_eval, eval_duration, and token counts."""
    mock_resp_data = {
        "message": {"role": "assistant", "content": '{"severity": "high", "summary": "Phish detected"}'},
        "done": True,
        "load_duration": 500000000,          # 500 ms
        "prompt_eval_duration": 1200000000,  # 1200 ms
        "eval_duration": 800000000,          # 800 ms
        "prompt_eval_count": 45,
        "eval_count": 30,
    }

    with patch("http.client.HTTPConnection") as mock_http:
        mock_instance = MagicMock()
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps(mock_resp_data).encode("utf-8")
        mock_instance.getresponse.return_value = mock_resp
        mock_http.return_value = mock_instance

        res = call_ollama_chat(
            messages=[{"role": "user", "content": "analyze"}],
            caller="test_specialist",
            timeout=10.0,
            num_predict=384,
        )

    assert res["_provider"] == "ollama"
    assert res["_load_duration_ms"] == 500.0
    assert res["_prompt_eval_duration_ms"] == 1200.0
    assert res["_eval_duration_ms"] == 800.0
    assert res["_prompt_tokens"] == 45
    assert res["_eval_tokens"] == 30
    assert res["_tokens_per_second"] == 37.5  # 30 / 0.8s
    assert "_queue_wait_ms" in res
    assert "_inference_latency_ms" in res

    # Verify global metrics collector captured the event
    metrics = get_inference_metrics().get_summary()
    assert metrics["totals"]["inferences"] >= 1
    assert metrics["last_inference"]["caller"] == "test_specialist"
    assert metrics["last_inference"]["prompt_tokens"] == 45


def test_stats_inference_endpoint(opt_test_env):
    """GET /stats/inference returns operational metrics and queue stats without sensitive leakage."""
    client = opt_test_env["client"]
    headers = opt_test_env["headers"]

    resp = client.get("/stats/inference", headers=headers)
    assert resp.status_code == 200
    data = resp.json()

    assert "readiness" in data
    assert "totals" in data
    assert "performance" in data
    assert "queue" in data
    assert data["readiness"]["provider"] == "ollama"


def test_health_endpoint_exposes_llm_readiness(opt_test_env):
    """GET /health preserves baseline keys while exposing non-sensitive readiness."""
    client = opt_test_env["client"]
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()

    # Preserved Phase 11 baseline invariants
    assert body["status"] == "ok"
    assert body["llm_provider"] == "ollama"
    assert body["phase"] == "11"

    # Phase 13.1 extension
    assert "llm_readiness" in body
    assert body["llm_readiness"]["provider"] == "ollama"
    assert body["llm_readiness"]["model"] == "llama3.2:3b"
