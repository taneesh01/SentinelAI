"""
Phase 11 Shared LangGraph Graph Service Instance.

Provides a thread-safe singleton compiled investigation graph with MemorySaver checkpointer.
"""
from __future__ import annotations

from langgraph.graph.state import CompiledStateGraph

from backend.app.graph.builder import create_investigation_graph
from backend.app.graph.checkpointer import get_in_memory_checkpointer

_shared_checkpointer = get_in_memory_checkpointer()
_shared_graph = create_investigation_graph(checkpointer=_shared_checkpointer)


def get_shared_graph() -> CompiledStateGraph:
    """Return the shared compiled StateGraph instance."""
    return _shared_graph


def reset_shared_graph() -> CompiledStateGraph:
    """Recreate a fresh checkpointer and compiled graph instance (testing support)."""
    global _shared_checkpointer, _shared_graph
    _shared_checkpointer = get_in_memory_checkpointer()
    _shared_graph = create_investigation_graph(checkpointer=_shared_checkpointer)
    return _shared_graph
