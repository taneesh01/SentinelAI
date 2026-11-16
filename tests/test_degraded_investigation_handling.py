"""
Priority 5 Acceptance Tests: Degraded Investigation Handling & Risk Semantics.

Verifies:
1. Both specialists timing out -> unassessed risk, inconclusive status, technical failure preserved.
2. One specialist timing out and another succeeding -> valid findings preserved, degraded flag set.
3. Ollama unavailable -> graceful handling, connection error recorded, unassessed risk.
4. Valid successful Ollama analysis -> normal scoring and completed status.
5. Degraded risk assessment semantics -> absence of indicators != failure to analyze.
6. Investigation status when all specialists fail -> terminal status is 'inconclusive' in API and registry.
7. No automatic execution after inconclusive analysis -> empty plan, approval/execution skipped, safeguards intact.
"""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest
from starlette.testclient import TestClient

from backend.app.audit.store import create_audit_connection
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import create_session, create_user, init_auth_db
from backend.app.core.config import get_settings
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import (
    clear_execution_ownership_state,
    release_process_exclusivity,
)
from backend.app.graph.builder import create_investigation_graph
from backend.app.graph.checkpointer import get_sqlite_checkpointer
from backend.app.graph.nodes.response_planner import response_planner_node
from backend.app.graph.nodes.specialists import (
    FALLBACK_LLM_CALL_TIMEOUT,
    FALLBACK_LLM_CONNECTION_ERROR,
    _make_fallback_finding,
    phishing_analyst_node,
    threat_intel_node,
)
from backend.app.graph.nodes.synthesizer import synthesizer_node
from backend.app.graph.service import reset_shared_graph
from backend.app.main import app
from backend.app.registry.store import (
    ensure_registry_table,
    init_registry_db,
    query_summary_stats,
)
from backend.app.response.schemas import ResponsePlan
from backend.app.risk.engine import (
    compute_risk_score,
    correlate_findings,
    _partition_findings,
)
from backend.app.risk.schemas import RiskAssessment
from backend.app.state.schemas import (
    SecOpsInvestigationState,
    SpecialistFinding,
    SynthesisReport,
)


def _score_findings(findings: list[SpecialistFinding]) -> RiskAssessment:
    """Helper to correlate and score findings in one step."""
    evidence = correlate_findings(findings)
    active, _ = _partition_findings(findings)
    return compute_risk_score(evidence, active)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def degraded_test_env(tmp_path, monkeypatch):
    """Hermetic SQLite database, checkpointer, and test auth client."""
    test_db = str(tmp_path / "test_degraded.db")
    test_lock = str(tmp_path / ".test_degraded.lock")

    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", test_lock)
    monkeypatch.setattr(settings, "checkpointer_backend", "sqlite")
    monkeypatch.setattr("backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH", test_db)
    monkeypatch.setattr("backend.app.audit.store.DEFAULT_AUDIT_DB_PATH", test_db)

    ensure_consumption_table(test_db)
    init_auth_db(test_db)

    conn = create_audit_connection(test_db)
    init_registry_db(conn)

    admin = create_user(conn, "secops_admin", "AdminPass12345!", UserRole.ADMINISTRATOR)
    admin_token = create_session(conn, admin.user_id, expire_seconds=3600)

    conn.commit()
    conn.close()

    reset_shared_graph()
    clear_execution_ownership_state()

    client = TestClient(app)
    headers = {"Authorization": f"Bearer {admin_token}"}

    yield {
        "client": client,
        "headers": headers,
        "db_path": test_db,
    }

    reset_shared_graph()
    clear_execution_ownership_state()
    release_process_exclusivity()


# ---------------------------------------------------------------------------
# Test 1: Both Specialists Timing Out
# ---------------------------------------------------------------------------

def test_both_specialists_timing_out():
    """When both specialists time out after 120s, risk is unassessed and status is inconclusive."""
    state: SecOpsInvestigationState = {
        "investigation_id": "inv-timeout-both",
        "event_type": "phishing",
        "raw_payload": {
            "email_subject": "Urgent: Account Verification",
            "sender": "attacker@suspicious-domain.xyz",
            "body": "Please click http://phishing.xyz/login immediately.",
        },
    }

    # Simulate 120s timeout on both specialist LLM calls
    with patch("backend.app.graph.nodes.specialists.call_ollama_chat") as mock_chat:
        mock_chat.side_effect = TimeoutError("LLM call timed out after 120s")
        res_phish = phishing_analyst_node(state)
        res_intel = threat_intel_node(state)

    f_phish = res_phish["findings"][0]
    f_intel = res_intel["findings"][0]

    assert f_phish.severity == "info"
    assert f_phish.confidence == 0.0
    assert f_phish.details.get("fallback_type") == FALLBACK_LLM_CALL_TIMEOUT
    assert "timed out after 120s" in f_phish.details.get("fallback_reason", "")

    assert f_intel.severity == "info"
    assert f_intel.confidence == 0.0
    assert f_intel.details.get("fallback_type") == FALLBACK_LLM_CALL_TIMEOUT
    assert "timed out after 120s" in f_intel.details.get("fallback_reason", "")

    # Pass both fallback findings to the deterministic risk engine
    all_findings = [f_phish, f_intel]
    risk_assessment = _score_findings(all_findings)

    # Core invariant: must NEVER be classified as 'low'
    assert risk_assessment.risk_level == "unassessed"
    assert risk_assessment.risk_score == 0.0
    assert risk_assessment.degraded is True

    # Contributing factors must capture technical failure reasons
    factors = risk_assessment.contributing_factors
    assert any("phishing_analyst" in factor and "timed out" in factor for factor in factors)
    assert any("threat_intel" in factor and "timed out" in factor for factor in factors)

    # Synthesizer must report 'inconclusive'
    state_with_findings: SecOpsInvestigationState = {
        **state,
        "findings": all_findings,
        "risk_assessment": risk_assessment,
    }
    synth_res = synthesizer_node(state_with_findings)
    assert synth_res["status"] == "inconclusive"
    synthesis: SynthesisReport = synth_res["synthesis"]
    assert synthesis.overall_status == "inconclusive"
    assert synthesis.risk_level == "unassessed"

    # Response planner must NOT generate actions or invoke LLM on unassessed risk
    state_for_planner: SecOpsInvestigationState = {
        **state_with_findings,
        **synth_res,
    }
    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat") as mock_planner_llm:
        plan_res = response_planner_node(state_for_planner)
        # Planner LLM must NOT have been called
        mock_planner_llm.assert_not_called()

    plan: ResponsePlan = plan_res["response_plan"]
    assert len(plan.actions) == 0
    assert plan.risk_level == "unassessed"


# ---------------------------------------------------------------------------
# Test 2: One Specialist Timing Out and Another Succeeding
# ---------------------------------------------------------------------------

def test_one_specialist_timing_out_and_another_succeeding():
    """When one specialist succeeds with high severity and one times out, positive findings are preserved."""
    state: SecOpsInvestigationState = {
        "investigation_id": "inv-partial-timeout",
        "event_type": "phishing",
        "raw_payload": {
            "email_subject": "Security Alert",
            "body": "Login to http://evil-phish.com/harvest",
        },
    }

    # Phishing analyst succeeds with high-severity finding
    with patch("backend.app.graph.nodes.specialists.call_ollama_chat") as mock_chat:
        mock_chat.return_value = {
            "message": {
                "role": "assistant",
                "content": json.dumps({
                    "severity": "high",
                    "summary": "High-risk credential harvesting URL observed",
                    "indicators": ["http://evil-phish.com/harvest"],
                    "details": {"attack_vector": "credential_harvesting"},
                    "confidence": 0.90,
                }),
            },
            "done": True,
        }
        res_phish = phishing_analyst_node(state)

    # Threat intel specialist times out
    with patch("backend.app.graph.nodes.specialists.call_ollama_chat") as mock_chat:
        mock_chat.side_effect = TimeoutError("LLM call timed out after 120s")
        res_intel = threat_intel_node(state)

    all_findings = res_phish["findings"] + res_intel["findings"]
    assert len(all_findings) == 2

    risk = _score_findings(all_findings)

    # Invariant: high risk is preserved from the successful specialist
    assert risk.risk_level == "high"
    assert risk.risk_score > 0.0
    # Invariant: degraded flag is TRUE because threat_intel failed
    assert risk.degraded is True

    # Contributing factors must report both the high finding and the missing specialist
    factors = risk.contributing_factors
    assert any("phishing_analyst" in f for f in factors)
    assert any("threat_intel" in f and "timed out" in f for f in factors)

    # Synthesizer must report 'degraded'
    state_with_findings: SecOpsInvestigationState = {
        **state,
        "findings": all_findings,
        "risk_assessment": risk,
    }
    synth_res = synthesizer_node(state_with_findings)
    assert synth_res["synthesis"].overall_status == "degraded"
    assert synth_res["synthesis"].risk_level == "high"


# ---------------------------------------------------------------------------
# Test 3: Ollama Unavailable
# ---------------------------------------------------------------------------

def test_ollama_unavailable():
    """When Ollama daemon is down/unreachable, specialists catch connection errors gracefully."""
    state: SecOpsInvestigationState = {
        "investigation_id": "inv-ollama-down",
        "event_type": "phishing",
        "raw_payload": {"url": "http://suspicious.example.com"},
    }

    with patch("backend.app.graph.nodes.specialists.call_ollama_chat") as mock_chat:
        mock_chat.side_effect = ConnectionRefusedError("[Errno 61] Connection refused")
        res = phishing_analyst_node(state)

    findings = res["findings"]
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "info"
    assert f.confidence == 0.0
    assert f.details.get("fallback_type") == FALLBACK_LLM_CONNECTION_ERROR
    assert "Connection refused" in f.details.get("fallback_reason", "")

    # Scoring on this finding must yield unassessed
    risk = _score_findings(findings)
    assert risk.risk_level == "unassessed"
    assert risk.degraded is True
    assert "Connection refused" in str(risk.contributing_factors)


# ---------------------------------------------------------------------------
# Test 4: Valid Successful Ollama Analysis
# ---------------------------------------------------------------------------

def test_valid_successful_ollama_analysis():
    """When Ollama responds normally with valid findings, risk is computed and status is completed."""
    state: SecOpsInvestigationState = {
        "investigation_id": "inv-valid-normal",
        "event_type": "phishing",
        "raw_payload": {"url": "http://legit-site.com"},
    }

    with patch("backend.app.graph.nodes.specialists.call_ollama_chat") as mock_chat:
        mock_chat.return_value = {
            "message": {
                "role": "assistant",
                "content": json.dumps({
                    "severity": "medium",
                    "summary": "Suspicious login form structure without SSL",
                    "indicators": ["http://legit-site.com/login"],
                    "details": {"suspicious_tags": ["form"]},
                    "confidence": 0.70,
                }),
            },
            "done": True,
        }
        res_phish = phishing_analyst_node(state)

    findings = res_phish["findings"]
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert findings[0].confidence == 0.70

    risk = _score_findings(findings)
    assert risk.risk_level == "medium"
    assert risk.risk_score > 0.0
    assert risk.degraded is False

    synth = synthesizer_node({
        **state,
        "findings": findings,
        "risk_assessment": risk,
    })
    assert synth["synthesis"].overall_status == "synthesis_complete"
    assert synth["status"] == "synthesized"


# ---------------------------------------------------------------------------
# Test 5: Degraded Risk Assessment Semantics
# ---------------------------------------------------------------------------

def test_degraded_risk_assessment_semantics():
    """Deterministic risk engine rigorously differentiates absence of threat from failure to analyze."""
    # Scenario A: Clean scan - zero findings produced by working specialists
    clean_risk = _score_findings([])
    assert clean_risk.risk_level == "low"
    assert clean_risk.risk_score == 0.0
    assert clean_risk.degraded is False

    # Scenario B: All specialists failed with fallbacks
    fallback_1 = _make_fallback_finding(
        specialist_type="phishing_analyst",
        investigation_id="inv-deg",
        fallback_type="llm_call_timeout",
        fallback_reason="LLM call timed out after 120s",
    )
    fallback_2 = _make_fallback_finding(
        specialist_type="threat_intel",
        investigation_id="inv-deg",
        fallback_type="llm_call_timeout",
        fallback_reason="LLM call timed out after 120s",
    )

    failed_risk = _score_findings([fallback_1, fallback_2])
    # Core rule: failure to analyze is UNASSESSED, never LOW!
    assert failed_risk.risk_level == "unassessed"
    assert failed_risk.risk_score == 0.0
    assert failed_risk.degraded is True
    # 1 general unassessed explanation + 2 specialist fallback details
    assert len(failed_risk.contributing_factors) == 3

    # Scenario C: 1 fallback + 1 successful info finding with 0 score
    info_finding = SpecialistFinding(
        finding_id="inv-deg-info-001",
        specialist="phishing_analyst",
        severity="info",
        confidence=0.0,
        summary="No overt indicators extracted",
        indicators=[],
        details={},
    )
    info_and_fallback_risk = _score_findings([fallback_2, info_finding])
    # When active findings produce 0 score and a specialist failed, risk is UNASSESSED
    assert info_and_fallback_risk.risk_level == "unassessed"
    assert info_and_fallback_risk.degraded is True


# ---------------------------------------------------------------------------
# Test 6: Investigation Terminal Status When All Specialists Fail
# ---------------------------------------------------------------------------

def test_investigation_status_when_all_specialists_fail(degraded_test_env):
    """Triggering an investigation where specialists timeout marks status as 'inconclusive' in registry & API."""
    client = degraded_test_env["client"]
    headers = degraded_test_env["headers"]

    # Mock all specialist LLM calls to time out
    with patch("backend.app.graph.nodes.specialists.call_ollama_chat") as mock_chat:
        mock_chat.side_effect = TimeoutError("LLM call timed out after 120s")

        response = client.post(
            "/investigate",
            json={
                "event_type": "phishing",
                "raw_payload": {
                    "email_subject": "Urgent Wire Transfer",
                    "sender": "cfo@fake-wire.com",
                    "body": "Please wire $50,000 to account #12345.",
                },
                "is_test": False,
            },
            headers=headers,
        )

    assert response.status_code == 200
    data = response.json()
    inv_id = data["investigation_id"]

    # Terminal investigation status must be 'inconclusive' (NOT 'completed')
    assert data["status"] == "inconclusive"
    assert data["values"]["risk_assessment"]["risk_level"] == "unassessed"
    assert data["values"]["risk_assessment"]["degraded"] is True

    # Retrieve individual investigation
    get_res = client.get(f"/investigations/{inv_id}", headers=headers)
    assert get_res.status_code == 200
    detail = get_res.json()
    assert detail["status"] == "inconclusive"
    assert detail["outcome_summary"] is not None
    assert "INCONCLUSIVE:" in detail["outcome_summary"]
    assert "timed out after 120s" in detail["outcome_summary"]

    # Query investigations list with status filter
    list_res = client.get("/investigations?status=inconclusive", headers=headers)
    assert list_res.status_code == 200
    items = list_res.json()["items"]
    assert any(item["investigation_id"] == inv_id for item in items)

    # Check stats summary
    stats_res = client.get("/stats/summary", headers=headers)
    assert stats_res.status_code == 200
    stats = stats_res.json()
    assert stats["by_status"].get("inconclusive", 0) >= 1
    assert stats["by_risk_level"].get("unassessed", 0) >= 1


# ---------------------------------------------------------------------------
# Test 7: No Automatic Execution After Inconclusive Analysis
# ---------------------------------------------------------------------------

def test_no_automatic_execution_after_inconclusive_analysis(degraded_test_env):
    """When an investigation is inconclusive, 0 actions are planned and no execution occurs."""
    client = degraded_test_env["client"]
    headers = degraded_test_env["headers"]

    with patch("backend.app.graph.nodes.specialists.call_ollama_chat") as mock_spec_chat, \
         patch("backend.app.graph.nodes.response_planner.call_ollama_chat") as mock_plan_chat, \
         patch("backend.app.execution.engine.execute_authorized_plan") as mock_exec:

        mock_spec_chat.side_effect = TimeoutError("LLM call timed out after 120s")

        response = client.post(
            "/investigate",
            json={
                "event_type": "phishing",
                "raw_payload": {
                    "email_subject": "Security notice",
                    "sender": "attacker@phish.invalid",
                    "body": "Click http://attack.invalid",
                },
                "is_test": False,
            },
            headers=headers,
        )

        assert response.status_code == 200
        inv_data = response.json()

        # Planner LLM was never called
        mock_plan_chat.assert_not_called()
        # Mock executor was never called
        mock_exec.assert_not_called()

        plan = inv_data["values"].get("response_plan", {})
        actions = plan.get("actions", [])
        assert len(actions) == 0

        # Investigation is inconclusive, not pending approval or completed
        assert inv_data["status"] == "inconclusive"

    # Verify audit database records
    conn = create_audit_connection(degraded_test_env["db_path"])
    try:
        events = conn.execute(
            "SELECT event_type, payload FROM audit_events WHERE investigation_id = ? ORDER BY event_id ASC;",
            (inv_data["investigation_id"],),
        ).fetchall()
        event_types = [row[0] for row in events]

        # Approval and execution must be skipped with appropriate reasons
        assert "APPROVAL_SKIPPED" in event_types
        assert "EXECUTION_SKIPPED" in event_types
        assert "ACTION_EXECUTED" not in event_types

        # Verify APPROVAL_SKIPPED reason
        appr_skip = next(r for r in events if r[0] == "APPROVAL_SKIPPED")
        appr_payload = json.loads(appr_skip[1])
        assert appr_payload["skip_reason"] == "SKIPPED_NO_ACTIONS"

        # Verify EXECUTION_SKIPPED reason
        exec_skip = next(r for r in events if r[0] == "EXECUTION_SKIPPED")
        exec_payload = json.loads(exec_skip[1])
        assert exec_payload["skip_reason"] == "NOT_APPROVED"
    finally:
        conn.close()

