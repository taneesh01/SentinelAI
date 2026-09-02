"""
Phase 1 entrypoint: just enough app to prove config loads and the service
boots. No LangGraph, no agents, no DB queries yet -- those come in later
phases, each with their own proof gate.
"""
from fastapi import FastAPI

from backend.app.core.config import get_settings

app = FastAPI(title="SentinelAI", version="0.1.0")


@app.get("/health")
def health() -> dict:
    settings = get_settings()
    return {
        "status": "ok",
        "app_env": settings.app_env,
        "llm_provider": settings.llm_provider,
        "checkpointer_backend": settings.checkpointer_backend,
    }
