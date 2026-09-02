from fastapi.testclient import TestClient

from backend.app.main import app

client = TestClient(app)


def test_health_returns_200():
    response = client.get("/health")
    assert response.status_code == 200


def test_health_reports_dev_mode_defaults():
    response = client.get("/health")
    body = response.json()
    assert body["status"] == "ok"
    assert body["llm_provider"] == "ollama"
    assert body["checkpointer_backend"] == "memory"
