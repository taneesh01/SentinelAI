"""
LangGraph state checkpointer provider for SentinelAI.

Phase 2 & Phase 11: MemorySaver support for in-memory and transient execution.
Phase 12: Durable SQLite-backed checkpointer (SqliteSaver) for persistent state,
crash recovery, and restart survival.
"""
from __future__ import annotations

import sqlite3
from typing import Sequence

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.checkpoint.sqlite import SqliteSaver

from backend.app.audit.store import DEFAULT_AUDIT_DB_PATH
from backend.app.core.config import get_settings

DEFAULT_ALLOWED_MSGPACK_MODULES: list[tuple[str, str]] = [
    ("backend.app.state.schemas", "SpecialistFinding"),
    ("backend.app.state.schemas", "TriageDecision"),
    ("backend.app.state.schemas", "SynthesisReport"),
    ("backend.app.risk.schemas", "RiskAssessment"),
    ("backend.app.risk.schemas", "CorrelatedEvidence"),
    ("backend.app.risk.schemas", "IndicatorCorrelation"),
    ("backend.app.response.schemas", "ResponsePlan"),
    ("backend.app.response.schemas", "ValidationResult"),
    ("backend.app.response.schemas", "ValidatedAction"),
    ("backend.app.response.schemas", "ActionValidationResult"),
    ("backend.app.response.schemas", "RawPlannerOutputRef"),
    ("backend.app.approval.schemas", "ApprovalDecision"),
    ("backend.app.execution.schemas", "ExecutionResult"),
    ("backend.app.execution.schemas", "ActionExecutionResult"),
]


def get_serializer(
    allowed_msgpack_modules: Sequence[tuple[str, str]] | None = None,
) -> JsonPlusSerializer:
    """Return a JsonPlusSerializer configured with allowed Pydantic modules."""
    modules = (
        list(allowed_msgpack_modules)
        if allowed_msgpack_modules is not None
        else DEFAULT_ALLOWED_MSGPACK_MODULES
    )
    return JsonPlusSerializer(allowed_msgpack_modules=modules)


def get_in_memory_checkpointer(
    allowed_msgpack_modules: Sequence[tuple[str, str]] | None = None,
) -> MemorySaver:
    """Return a fresh in-memory checkpointer for LangGraph state persistence."""
    serde = get_serializer(allowed_msgpack_modules)
    return MemorySaver(serde=serde)


def get_sqlite_checkpointer(
    db_path: str | None = None,
    conn: sqlite3.Connection | None = None,
    allowed_msgpack_modules: Sequence[tuple[str, str]] | None = None,
) -> SqliteSaver:
    """Return a durable SQLite checkpointer for LangGraph state persistence.

    Uses WAL mode and persists checkpoints in 'checkpoints' and 'writes' tables.
    The underlying SQLite connection is opened with check_same_thread=False
    so it can be used safely across FastAPI worker threads.
    """
    if conn is None:
        target_path = db_path or get_settings().audit_db_path or DEFAULT_AUDIT_DB_PATH
        conn = sqlite3.connect(target_path, timeout=30.0, check_same_thread=False)

    serde = get_serializer(allowed_msgpack_modules)
    saver = SqliteSaver(conn, serde=serde)
    saver.setup()
    return saver


def get_checkpointer(
    backend: str | None = None,
    db_path: str | None = None,
    conn: sqlite3.Connection | None = None,
) -> BaseCheckpointSaver:
    """Factory returning configured checkpointer backend ('sqlite' or 'memory')."""
    selected = (backend or get_settings().checkpointer_backend).lower()
    if selected == "sqlite":
        return get_sqlite_checkpointer(db_path=db_path, conn=conn)
    return get_in_memory_checkpointer()
