"""
Centralized configuration for SentinelAI.

All settings are loaded from environment variables (or a .env file), never
hardcoded. This is the single source of truth other modules should import
from -- do not read os.environ directly elsewhere in the codebase.
"""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    log_level: str = "INFO"

    # LLM provider (dev-mode default: Ollama; swappable in Phase 12)
    llm_provider: str = "ollama"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:3b"
    ollama_keep_alive: str = "30m"
    ollama_warmup_on_startup: bool = True
    ollama_warmup_timeout_seconds: float = 120.0
    ollama_num_ctx: int = 2048
    anthropic_api_key: str | None = None

    # Persistence (dev-mode default: SQLite; swapped to Postgres in Phase 12)
    database_url: str = "sqlite:///./sentinelai.db"

    # Checkpointer backend for LangGraph state (Phase 2+)
    checkpointer_backend: str = "memory"

    # Unified SQLite audit & auth store (Phase 10 & 11)
    audit_db_path: str = "approval_consumption.db"

    # Evidence quarantine store
    quarantine_dir: str | None = None

    # Phase 11 Authentication & Control Plane Settings
    session_expire_seconds: int = 3600
    bootstrap_secret_path: str = "./.bootstrap_admin_secret"
    trusted_proxies: list[str] = ["127.0.0.1", "::1"]
    server_lock_path: str = "./.server.lock"
    initial_admin_password: str | None = None
    shutdown_timeout_seconds: float = 15.0
    cors_allowed_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]


@lru_cache
def get_settings() -> Settings:
    """Cached settings instance -- import and call this, don't instantiate
    Settings() directly, so the whole app shares one config object."""
    return Settings()
