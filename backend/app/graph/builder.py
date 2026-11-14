"""
LangGraph graph builder for the SentinelAI SecOps investigation workflow.

Assembles StateGraph with supervisor, specialist fan-out nodes, and synthesizer fan-in.
"""
from __future__ import annotations

from typing import Any
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from backend.app.graph.checkpointer import get_in_memory_checkpointer
from backend.app.graph.nodes.specialists import (
    attack_surface_node,
    phishing_analyst_node,
    threat_intel_node,
)
from backend.app.graph.nodes.supervisor import (
    route_after_supervisor,
    supervisor_node,
)
from backend.app.graph.nodes.synthesizer import synthesizer_node
from backend.app.graph.nodes.response_planner import response_planner_node
from backend.app.graph.nodes.approval_gate import approval_gate_node
from backend.app.graph.nodes.execution_engine import execution_engine_node
from backend.app.state.schemas import SecOpsInvestigationState


def build_investigation_graph() -> StateGraph:
    """
    Build the uncompiled StateGraph representing the SecOps investigation topology.

    Topology:
        START -> supervisor -> (conditional fan-out to specialists) -> synthesizer -> response_planner -> approval_gate -> execution_engine -> END
    """
    builder = StateGraph(SecOpsInvestigationState)

    # Register nodes
    builder.add_node("supervisor", supervisor_node)
    builder.add_node("phishing_analyst", phishing_analyst_node)
    builder.add_node("threat_intel", threat_intel_node)
    builder.add_node("attack_surface", attack_surface_node)
    builder.add_node("synthesizer", synthesizer_node)
    builder.add_node("response_planner", response_planner_node)
    builder.add_node("approval_gate", approval_gate_node)
    builder.add_node("execution_engine", execution_engine_node)

    # Entry edge
    builder.add_edge(START, "supervisor")

    # Conditional fan-out edge from supervisor
    builder.add_conditional_edges(
        "supervisor",
        route_after_supervisor,
        {
            "phishing_analyst": "phishing_analyst",
            "threat_intel": "threat_intel",
            "attack_surface": "attack_surface",
            "synthesizer": "synthesizer",
        },
    )

    # Fan-in edges from specialists to synthesizer
    builder.add_edge("phishing_analyst", "synthesizer")
    builder.add_edge("threat_intel", "synthesizer")
    builder.add_edge("attack_surface", "synthesizer")

    # Phase 9: synthesizer → response_planner → approval_gate → execution_engine → END
    builder.add_edge("synthesizer", "response_planner")
    builder.add_edge("response_planner", "approval_gate")
    builder.add_edge("approval_gate", "execution_engine")
    builder.add_edge("execution_engine", END)

    return builder


def create_investigation_graph(
    checkpointer: BaseCheckpointSaver[Any] | None = None,
) -> CompiledStateGraph:
    """
    Build and compile the investigation graph with an in-memory checkpointer by default.
    """
    if checkpointer is None:
        checkpointer = get_in_memory_checkpointer()

    builder = build_investigation_graph()
    return builder.compile(checkpointer=checkpointer)
