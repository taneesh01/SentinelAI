"""
Phase 11 & Phase 12 Shared LangGraph Graph Service Instance.

Provides a thread-safe singleton compiled investigation graph with configured checkpointer.
"""
from __future__ import annotations

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph.state import CompiledStateGraph

from backend.app.execution.ownership import has_active_workers
from backend.app.graph.builder import create_investigation_graph
from backend.app.graph.checkpointer import get_checkpointer

_shared_checkpointer: BaseCheckpointSaver = get_checkpointer()
_shared_graph: CompiledStateGraph = create_investigation_graph(checkpointer=_shared_checkpointer)


def get_shared_graph() -> CompiledStateGraph:
    """Return the shared compiled StateGraph instance."""
    return _shared_graph


def get_shared_checkpointer() -> BaseCheckpointSaver:
    """Return the shared checkpointer instance."""
    return _shared_checkpointer


def close_shared_checkpointer(force: bool = False) -> bool:
    """Safely close any open database connection held by the shared checkpointer.

    Guarded: Refuses to close connection if active worker threads are running,
    unless force=True is explicitly passed.
    Synchronizes on checkpointer lock to ensure no thread is mid-cursor or mid-commit.
    Returns True if closed, False if skipped due to active workers.
    """
    global _shared_checkpointer
    if not force and has_active_workers():
        return False

    lock = getattr(_shared_checkpointer, "lock", None)
    if lock is not None:
        with lock:
            if hasattr(_shared_checkpointer, "conn") and hasattr(_shared_checkpointer.conn, "close"):
                try:
                    _shared_checkpointer.conn.close()
                    return True
                except Exception:
                    pass
    else:
        if hasattr(_shared_checkpointer, "conn") and hasattr(_shared_checkpointer.conn, "close"):
            try:
                _shared_checkpointer.conn.close()
                return True
            except Exception:
                pass
    return False


def reset_shared_graph(checkpointer: BaseCheckpointSaver | None = None) -> CompiledStateGraph:
    """Recreate a fresh checkpointer and compiled graph instance (testing support)."""
    global _shared_checkpointer, _shared_graph
    close_shared_checkpointer()
    _shared_checkpointer = checkpointer if checkpointer is not None else get_checkpointer()
    _shared_graph = create_investigation_graph(checkpointer=_shared_checkpointer)
    return _shared_graph
