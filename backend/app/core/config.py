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
    ollama_model: str = "llama3"
    anthropic_api_key: str | None = None

    # Persistence (dev-mode default: SQLite; swapped to Postgres in Phase 12)
    database_url: str = "sqlite:///./sentinelai.db"

    # Checkpointer backend for LangGraph state (Phase 2+)
    checkpointer_backend: str = "memory"


@lru_cache
def get_settings() -> Settings:
    """Cached settings instance -- import and call this, don't instantiate
    Settings() directly, so the whole app shares one config object."""
    return Settings()
