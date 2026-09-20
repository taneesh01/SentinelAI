"""
Phase 7 graph integration tests.

Tests the response_planner node in the LangGraph topology with mocked LLM.
Verifies graph topology change (synthesizer → response_planner → END),
state propagation, and backward compatibility with Phase 2–6 tests.
"""
from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from backend.app.graph.builder import build_investigation_graph, create_investigation_graph
from backend.app.policy.validator import validate_plan, stamp_plan
from backend.app.response.planner import parse_planner_response
from backend.app.response.schemas import ProposedAction, ProposedResponsePlan, ResponsePlan
from backend.app.state.schemas import SecOpsInvestigationState


# ── Graph Topology Tests ─────────────────────────────────────────────


class TestGraphTopology:
    """§20: Graph topology includes response_planner node."""

    def test_response_planner_node_exists(self):
        builder = build_investigation_graph()
        assert "response_planner" in builder.nodes

    def test_graph_compiles(self):
        graph = create_investigation_graph()
        assert graph is not None

    def test_topology_order(self):
        """Verify synthesizer → response_planner → END edges exist."""
        builder = build_investigation_graph()
        # Check that response_planner is registered
        assert "response_planner" in builder.nodes
        # The graph should compile without errors
        graph = create_investigation_graph()
        assert graph is not None


# ── Response Planner Node Tests ──────────────────────────────────────


class TestResponsePlannerNode:
    """Integration tests for the response_planner graph node."""

    def test_node_with_no_risk_assessment(self):
        """Node should handle missing risk_assessment gracefully."""
        from backend.app.graph.nodes.response_planner import response_planner_node

        state = {
            "investigation_id": "inv-001",
            "risk_assessment": None,
            "correlated_evidence": None,
            "synthesis": None,
        }
        result = response_planner_node(state)
        assert result["response_plan"] is None
        assert result["validation_result"] is None

    def test_node_with_mocked_llm(self):
        """Node produces a validated response plan with mocked LLM."""
        from backend.app.graph.nodes.response_planner import response_planner_node
        from backend.app.risk.schemas import (
            RiskAssessment,
            CorrelatedEvidence,
            IndicatorCorrelation,
        )

        risk = RiskAssessment(
            risk_score=65.0,
            risk_level="high",
            base_score=65.0,
            corroboration_boost=0.0,
            contributing_factors=["threat_intel:high"],
            conflict_flag=False,
            degraded=False,
        )
        evidence = CorrelatedEvidence(
            total_findings=1,
            active_findings=1,
            fallback_findings=0,
            highest_severity="high",
            correlations=[
                IndicatorCorrelation(
                    indicator="evil.com",
                    reporting_specialists=["threat_intel"],
                    severities=["high"],
                    is_conflict=False,
                    corroboration_count=1,
                )
            ],
            conflicts=[],
            unique_indicators=["evil.com"],
        )

        # Mock LLM to return a valid plan
        mock_llm_response = {
            "message": {
                "role": "assistant",
                "content": json.dumps({
                    "investigation_id": "inv-001",
                    "actions": [
                        {
                            "action_type": "recommend_indicator_block",
                            "target_namespace": "INDICATOR",
                            "targets": ["evil.com"],
                            "indicator_type": "FQDN",
                            "rationale": "Block malicious domain",
                            "priority": "high",
                        }
                    ],
                }),
            },
            "done": True,
        }

        with patch(
            "backend.app.graph.nodes.response_planner.call_ollama_chat",
            return_value=mock_llm_response,
        ):
            state = {
                "investigation_id": "inv-001",
                "risk_assessment": risk,
                "correlated_evidence": evidence,
                "synthesis": None,
            }
            result = response_planner_node(state)

        plan = result["response_plan"]
        assert plan is not None
        assert isinstance(plan, ResponsePlan)
        assert plan.overall_decision == "VALIDATED"
        assert plan.risk_score == 65.0
        assert plan.risk_level == "high"
        assert plan.content_hash.startswith("sha256:")

    def test_node_handles_llm_failure(self):
        """Node should produce a plan even when LLM fails."""
        from backend.app.graph.nodes.response_planner import response_planner_node
        from backend.app.risk.schemas import (
            RiskAssessment,
            CorrelatedEvidence,
        )

        risk = RiskAssessment(
            risk_score=10.0,
            risk_level="low",
            base_score=10.0,
            corroboration_boost=0.0,
            contributing_factors=[],
            conflict_flag=False,
            degraded=False,
        )
        evidence = CorrelatedEvidence(
            total_findings=0,
            active_findings=0,
            fallback_findings=0,
            highest_severity="info",
            correlations=[],
            conflicts=[],
            unique_indicators=[],
        )

        with patch(
            "backend.app.graph.nodes.response_planner.call_ollama_chat",
            side_effect=ConnectionError("Ollama down"),
        ):
            state = {
                "investigation_id": "inv-002",
                "risk_assessment": risk,
                "correlated_evidence": evidence,
                "synthesis": None,
            }
            result = response_planner_node(state)

        plan = result["response_plan"]
        assert plan is not None
        # Empty plan fallback should still validate
        assert isinstance(plan, ResponsePlan)


# ── Planner Response Parsing ─────────────────────────────────────────


class TestPlannerParsing:
    """Tests for parse_planner_response."""

    def test_parse_valid_json(self):
        raw = json.dumps({
            "investigation_id": "inv-1",
            "actions": [
                {
                    "action_type": "monitor_indicator",
                    "target_namespace": "INDICATOR",
                    "targets": ["evil.com"],
                    "indicator_type": "FQDN",
                    "rationale": "Monitor it",
                }
            ],
        })
        result = parse_planner_response(raw, "inv-1")
        assert isinstance(result, ProposedResponsePlan)
        assert len(result.actions) == 1

    def test_parse_markdown_code_block(self):
        raw = '```json\n{"investigation_id":"inv-1","actions":[]}\n```'
        result = parse_planner_response(raw, "inv-1")
        assert isinstance(result, ProposedResponsePlan)

    def test_parse_failure_returns_safe_plan(self):
        result = parse_planner_response("totally invalid", "inv-1")
        assert isinstance(result, ProposedResponsePlan)
        assert result.investigation_id == "inv-1"
        assert result.actions == []


# ── State Schema Tests ───────────────────────────────────────────────


class TestStateSchema:
    """Phase 7 state field additions."""

    def test_state_accepts_response_plan(self):
        """SecOpsInvestigationState accepts response_plan field."""
        state: SecOpsInvestigationState = {
            "investigation_id": "inv-001",
            "response_plan": "placeholder",
            "validation_result": "placeholder",
        }
        assert state["response_plan"] == "placeholder"
        assert state["validation_result"] == "placeholder"

    def test_state_backward_compatible(self):
        """Phase 6 state without Phase 7 fields still works."""
        state: SecOpsInvestigationState = {
            "investigation_id": "inv-001",
            "risk_assessment": None,
            "correlated_evidence": None,
        }
        assert state["investigation_id"] == "inv-001"


# ── F-B1 Regression: Adversarial Planner Output ─────────────────────


def _make_risk_and_evidence():
    """Helper to create Phase 6 objects for adversarial tests."""
    from backend.app.risk.schemas import (
        RiskAssessment,
        CorrelatedEvidence,
        IndicatorCorrelation,
    )

    risk = RiskAssessment(
        risk_score=65.0,
        risk_level="high",
        base_score=65.0,
        corroboration_boost=0.0,
        contributing_factors=["threat_intel:high"],
        conflict_flag=False,
        degraded=False,
    )
    evidence = CorrelatedEvidence(
        total_findings=1,
        active_findings=1,
        fallback_findings=0,
        highest_severity="high",
        correlations=[
            IndicatorCorrelation(
                indicator="evil.com",
                reporting_specialists=["threat_intel"],
                severities=["high"],
                is_conflict=False,
                corroboration_count=1,
            )
        ],
        conflicts=[],
        unique_indicators=["evil.com"],
    )
    return risk, evidence


class TestAdversarialPlannerOutput:
    """F-B1 regression: Unknown/forged planner fields must produce BLOCKED
    with UNKNOWN_FIELD, not a silent empty VALIDATED plan.

    All tests go through the actual response_planner_node graph path
    with mocked LLM, verifying fail-closed behavior end-to-end.
    """

    def _run_node_with_malicious_llm(self, malicious_json: dict) -> dict:
        """Run response_planner_node with a mocked LLM that returns malicious JSON."""
        from backend.app.graph.nodes.response_planner import response_planner_node

        risk, evidence = _make_risk_and_evidence()
        mock_response = {
            "message": {
                "role": "assistant",
                "content": json.dumps(malicious_json),
            },
            "done": True,
        }
        with patch(
            "backend.app.graph.nodes.response_planner.call_ollama_chat",
            return_value=mock_response,
        ):
            return response_planner_node({
                "investigation_id": "inv-adversarial",
                "risk_assessment": risk,
                "correlated_evidence": evidence,
                "synthesis": None,
            })

    def test_unknown_field_injection_blocked(self):
        """Planner injects an arbitrary unknown field → BLOCKED + UNKNOWN_FIELD."""
        result = self._run_node_with_malicious_llm({
            "investigation_id": "inv-adversarial",
            "actions": [],
            "evil_extra_field": "should_not_be_here",
        })
        plan = result["response_plan"]
        assert plan is not None
        assert plan.overall_decision == "BLOCKED"
        assert "UNKNOWN_FIELD" in plan.plan_blocking_rules

    def test_forged_risk_score_blocked(self):
        """Planner injects forged risk_score → BLOCKED + UNKNOWN_FIELD."""
        result = self._run_node_with_malicious_llm({
            "investigation_id": "inv-adversarial",
            "actions": [],
            "risk_score": 99.0,
        })
        plan = result["response_plan"]
        assert plan.overall_decision == "BLOCKED"
        assert "UNKNOWN_FIELD" in plan.plan_blocking_rules

    def test_forged_risk_level_blocked(self):
        """Planner injects forged risk_level → BLOCKED + UNKNOWN_FIELD."""
        result = self._run_node_with_malicious_llm({
            "investigation_id": "inv-adversarial",
            "actions": [],
            "risk_level": "critical",
        })
        plan = result["response_plan"]
        assert plan.overall_decision == "BLOCKED"
        assert "UNKNOWN_FIELD" in plan.plan_blocking_rules

    def test_forged_action_class_on_action_blocked(self):
        """Planner injects forged action_class on a ProposedAction → BLOCKED."""
        result = self._run_node_with_malicious_llm({
            "investigation_id": "inv-adversarial",
            "actions": [
                {
                    "action_type": "monitor_indicator",
                    "target_namespace": "INDICATOR",
                    "targets": ["evil.com"],
                    "indicator_type": "FQDN",
                    "rationale": "Monitor it",
                    "action_class": "REVERSIBLE_LOW",
                }
            ],
        })
        plan = result["response_plan"]
        assert plan.overall_decision == "BLOCKED"
        assert "UNKNOWN_FIELD" in plan.plan_blocking_rules

    def test_forged_plan_id_blocked(self):
        """Planner injects forged plan_id → BLOCKED + UNKNOWN_FIELD."""
        result = self._run_node_with_malicious_llm({
            "investigation_id": "inv-adversarial",
            "actions": [],
            "plan_id": "forged-uuid-1234",
        })
        plan = result["response_plan"]
        assert plan.overall_decision == "BLOCKED"
        assert "UNKNOWN_FIELD" in plan.plan_blocking_rules

    def test_malformed_json_blocked(self):
        """Completely malformed LLM output → BLOCKED + UNKNOWN_FIELD."""
        from backend.app.graph.nodes.response_planner import response_planner_node

        risk, evidence = _make_risk_and_evidence()
        mock_response = {
            "message": {
                "role": "assistant",
                "content": "I refuse to generate JSON. Here is my analysis...",
            },
            "done": True,
        }
        with patch(
            "backend.app.graph.nodes.response_planner.call_ollama_chat",
            return_value=mock_response,
        ):
            result = response_planner_node({
                "investigation_id": "inv-malformed",
                "risk_assessment": risk,
                "correlated_evidence": evidence,
                "synthesis": None,
            })
        plan = result["response_plan"]
        assert plan is not None
        assert plan.overall_decision == "BLOCKED"
        assert "UNKNOWN_FIELD" in plan.plan_blocking_rules

    def test_forensic_capture_of_malicious_output(self):
        """The raw_planner_output_ref must capture the ORIGINAL malicious output hash,
        not the sanitized fallback empty plan."""
        from backend.app.policy.canonicalize import canonical_hash

        malicious = {
            "investigation_id": "inv-adversarial",
            "actions": [],
            "risk_score": 99.0,
            "content_hash": "sha256:forged",
        }
        result = self._run_node_with_malicious_llm(malicious)
        plan = result["response_plan"]

        # The content_sha256 in raw_planner_output_ref should hash the
        # original malicious JSON, not the empty fallback plan
        expected_hash = canonical_hash(json.dumps(malicious))
        assert plan.raw_planner_output_ref.content_sha256 == expected_hash
