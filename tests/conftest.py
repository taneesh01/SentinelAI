"""
Pytest configuration and test-wide fixtures.

Ensures that automated test runs remain 100% offline and deterministic:
- Mocks Ollama HTTP chat calls for legacy graph tests that invoke specialist nodes without explicit mocks.
"""
import json
from unittest.mock import patch
import pytest


@pytest.fixture(autouse=True)
def default_mock_ollama(request):
    """Provide a deterministic LLM response when call_ollama_chat is called in tests that do not explicitly patch it."""
    # If the test is in test_phase5_specialists, let it manage its own patches
    if "test_phase5_specialists" in request.node.nodeid:
        yield
        return

    def _mock_chat(messages, **kwargs):
        system_content = messages[0]["content"] if messages else ""
        if "Phishing Analyst" in system_content:
            payload = {
                "severity": "medium",
                "summary": "Suspicious email/content pattern detected.",
                "indicators": ["mock-phishing-indicator@example.com"],
                "details": {"analysis": "pattern matched"},
                "confidence": 0.85,
            }
        elif "Threat Intelligence" in system_content:
            payload = {
                "severity": "high",
                "summary": "Indicator resolved in threat database.",
                "indicators": ["http://mock-threat-url.invalid"],
                "details": {"reputation": "suspicious"},
                "confidence": 0.90,
            }
        elif "Attack Surface" in system_content:
            payload = {
                "severity": "low",
                "summary": "Target asset surface evaluated.",
                "indicators": ["mock-target.internal"],
                "details": {"open_ports": [80, 443]},
                "confidence": 0.80,
            }
        else:
            payload = {
                "severity": "info",
                "summary": "Default analysis finding.",
                "indicators": [],
                "details": {},
                "confidence": 1.0,
            }
        return {
            "message": {
                "role": "assistant",
                "content": json.dumps(payload),
            },
            "done": True,
        }

    with patch("backend.app.graph.nodes.specialists.call_ollama_chat", side_effect=_mock_chat) as mock_fn, \
         patch("backend.app.graph.nodes.response_planner.call_ollama_chat", side_effect=_mock_chat):
        yield mock_fn


@pytest.fixture(autouse=True)
def _isolate_test_audit_db(tmp_path, monkeypatch):
    """Ensure every test runs with an isolated temporary SQLite database."""
    test_db = str(tmp_path / "test_approval_consumption.db")
    monkeypatch.setattr(
        "backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH",
        test_db,
    )


@pytest.fixture(autouse=True)
def _isolate_test_settings(monkeypatch):
    """Ensure tests run against hermetic settings without leakage from root .env."""
    import backend.app.core.config as config_mod
    from pydantic_settings import SettingsConfigDict
    
    orig_config = config_mod.Settings.model_config
    config_mod.Settings.model_config = SettingsConfigDict(env_file=None, extra="ignore")
    monkeypatch.setenv("CHECKPOINTER_BACKEND", "memory")
    monkeypatch.delenv("INITIAL_ADMIN_PASSWORD", raising=False)
    config_mod.get_settings.cache_clear()
    yield
    config_mod.Settings.model_config = orig_config
    config_mod.get_settings.cache_clear()

