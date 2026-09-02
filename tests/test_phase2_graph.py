"""
Tests for Phase 2 LangGraph skeleton, routing, fan-out, and checkpointer.
"""
from backend.app.graph.builder import create_investigation_graph
from backend.app.graph.checkpointer import get_in_memory_checkpointer
from backend.app.graph.nodes.supervisor import (
    route_after_supervisor,
    supervisor_node,
)
from backend.app.state.schemas import SecOpsInvestigationState


def test_graph_compilation():
    """Verify that the investigation StateGraph compiles successfully."""
    checkpointer = get_in_memory_checkpointer()
    graph = create_investigation_graph(checkpointer=checkpointer)
    assert graph is not None


def test_supervisor_routing_logic():
    """Verify supervisor triage and conditional routing output for different event types."""
    # URL event
    state_url: SecOpsInvestigationState = {
        "investigation_id": "test-url-1",
        "event_type": "url",
        "raw_payload": {"url": "https://example.com/login"},
    }
    update = supervisor_node(state_url)
    merged_url = {**state_url, **update}
    routes = route_after_supervisor(merged_url)
    assert isinstance(routes, list)
    assert set(routes) == {"threat_intel", "attack_surface"}

    # Email event
    state_email: SecOpsInvestigationState = {
        "investigation_id": "test-email-1",
        "event_type": "email",
        "raw_payload": {"email": "alert@example.com"},
    }
    update_email = supervisor_node(state_email)
    merged_email = {**state_email, **update_email}
    routes_email = route_after_supervisor(merged_email)
    assert set(routes_email) == {"phishing_analyst", "threat_intel"}

    # Unknown event (should route directly to synthesizer)
    state_unknown: SecOpsInvestigationState = {
        "investigation_id": "test-unknown-1",
        "event_type": "unknown_event_type",
        "raw_payload": {},
    }
    update_unknown = supervisor_node(state_unknown)
    merged_unknown = {**state_unknown, **update_unknown}
    route_unknown = route_after_supervisor(merged_unknown)
    assert route_unknown == "synthesizer"


def test_e2e_investigation_url_event():
    """Verify end-to-end execution of a URL investigation through the compiled graph."""
    checkpointer = get_in_memory_checkpointer()
    graph = create_investigation_graph(checkpointer=checkpointer)

    initial_state: SecOpsInvestigationState = {
        "investigation_id": "inv-url-100",
        "event_type": "url",
        "raw_payload": {
            "url": "https://suspicious-portal.invalid/auth",
            "domain": "suspicious-portal.invalid",
        },
        "findings": [],
        "status": "received",
    }

    config = {"configurable": {"thread_id": "thread-url-100"}}
    final_state = graph.invoke(initial_state, config=config)

    assert final_state["status"] == "synthesized"
    assert final_state["triage"] is not None
    assert final_state["triage"].event_type == "url"

    # Reducer should have gathered findings from both specialists without order assumptions
    findings = final_state.get("findings", [])
    assert len(findings) == 2
    specialists_in_findings = {f.specialist for f in findings}
    assert specialists_in_findings == {"threat_intel", "attack_surface"}

    # Verify synthesis report
    synthesis = final_state.get("synthesis")
    assert synthesis is not None
    assert synthesis.findings_count == 2
    assert synthesis.highest_severity == "high"  # Threat intel returns "high"

    # Verify state persistence in checkpointer
    saved_state = graph.get_state(config)
    assert saved_state.values["status"] == "synthesized"
    assert len(saved_state.values["findings"]) == 2


def test_e2e_investigation_email_event():
    """Verify end-to-end execution of an Email investigation."""
    checkpointer = get_in_memory_checkpointer()
    graph = create_investigation_graph(checkpointer=checkpointer)

    initial_state: SecOpsInvestigationState = {
        "investigation_id": "inv-email-200",
        "event_type": "email",
        "raw_payload": {
            "sender": "attacker@fakebank.invalid",
            "subject": "Urgent: Update your credentials",
        },
        "findings": [],
        "status": "received",
    }

    config = {"configurable": {"thread_id": "thread-email-200"}}
    final_state = graph.invoke(initial_state, config=config)

    assert final_state["status"] == "synthesized"
    findings = final_state.get("findings", [])
    assert len(findings) == 2
    specialists_in_findings = {f.specialist for f in findings}
    assert specialists_in_findings == {"phishing_analyst", "threat_intel"}


def test_e2e_investigation_mixed_event():
    """Verify execution when supervisor fans out to all three specialists."""
    checkpointer = get_in_memory_checkpointer()
    graph = create_investigation_graph(checkpointer=checkpointer)

    initial_state: SecOpsInvestigationState = {
        "investigation_id": "inv-mixed-300",
        "event_type": "mixed",
        "raw_payload": {
            "url": "https://phish.example.invalid",
            "sender": "spoofer@example.invalid",
            "domain": "phish.example.invalid",
        },
        "findings": [],
        "status": "received",
    }

    config = {"configurable": {"thread_id": "thread-mixed-300"}}
    final_state = graph.invoke(initial_state, config=config)

    assert final_state["status"] == "synthesized"
    findings = final_state.get("findings", [])
    assert len(findings) == 3
    specialists_in_findings = {f.specialist for f in findings}
    assert specialists_in_findings == {
        "phishing_analyst",
        "threat_intel",
        "attack_surface",
    }
    assert final_state["synthesis"].findings_count == 3


def test_e2e_investigation_unclassified_event():
    """Verify execution for unclassified events routes directly to synthesis without failure."""
    checkpointer = get_in_memory_checkpointer()
    graph = create_investigation_graph(checkpointer=checkpointer)

    initial_state: SecOpsInvestigationState = {
        "investigation_id": "inv-unclass-400",
        "event_type": "unrecognized",
        "raw_payload": {},
        "findings": [],
        "status": "received",
    }

    config = {"configurable": {"thread_id": "thread-unclass-400"}}
    final_state = graph.invoke(initial_state, config=config)

    assert final_state["status"] == "synthesized"
    assert len(final_state.get("findings", [])) == 0
    assert final_state["synthesis"].findings_count == 0
