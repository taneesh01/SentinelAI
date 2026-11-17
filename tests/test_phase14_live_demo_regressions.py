"""
Targeted regression tests for the three issues discovered during the live
Operation Payroll Spoof demonstration:

1. Response planner schema adherence (Ollama JSON Schema structured output +
   exact three observed LLM failure patterns preserving fail-closed validation).
2. Phishing .eml file-upload evidence integrity (durable quarantine of uploaded
   .eml bytes, attachment hash preservation without execution, end-to-end
   verification, corruption detection, and forensic artifact preservation).
3. Prometheus ingestion buffer gauge correctness (bounded status labels reset
   to 0.0 on transitions rather than retaining stale counts).
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import stat
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from backend.app.api.metrics import BUFFER_STATUS_LABELS, _refresh_dynamic_gauges
from backend.app.audit.store import create_audit_connection
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import create_user, init_auth_db
from backend.app.core.config import get_settings
from backend.app.execution import consumption
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.graph.nodes.response_planner import response_planner_node
from backend.app.ingestion.buffer import (
    buffer_submission,
    complete_buffer_item,
    ensure_ingestion_buffer_table,
)
from backend.app.ingestion.evidence_store import (
    ensure_evidence_table,
    record_evidence_submission,
    verify_evidence_ledger_anchor,
)
from backend.app.llm.client import call_ollama_chat
from backend.app.main import create_app
from backend.app.observability.metrics import BUFFER_ITEMS, get_metrics_registry
from backend.app.policy.actions import (
    ACTION_NAMESPACE_MAP,
    ACTION_TYPES,
    NOTIFICATION_ROLES,
    SOLE_ACTION_TYPES,
)
from backend.app.registry.store import init_registry_db
from backend.app.response.planner import PLANNER_RESPONSE_JSON_SCHEMA
from backend.app.risk.schemas import (
    CorrelatedEvidence,
    IndicatorCorrelation,
    RiskAssessment,
)


def _sample_high_risk_state(inv_id: str = "inv-reg-001") -> dict:
    risk = RiskAssessment(
        risk_score=68.5,
        risk_level="high",
        base_score=58.5,
        corroboration_boost=10.0,
        contributing_factors=["phishing_analyst:high", "threat_intel:high"],
        conflict_flag=False,
        degraded=False,
    )
    evidence = CorrelatedEvidence(
        total_findings=2,
        active_findings=2,
        fallback_findings=0,
        highest_severity="high",
        correlations=[
            IndicatorCorrelation(
                indicator="login-acme-sso.example",
                reporting_specialists=["phishing_analyst", "threat_intel"],
                severities=["high", "high"],
                is_conflict=False,
                corroboration_count=2,
            )
        ],
        conflicts=[],
        unique_indicators=[
            "198.51.100.42",
            "login-acme-sso.example",
            "https://login-acme-sso.example/oauth/redirect?next=https://198.51.100.42/harvest",
        ],
    )
    return {
        "investigation_id": inv_id,
        "risk_assessment": risk,
        "correlated_evidence": evidence,
        "synthesis": None,
    }


# ==============================================================================
# 1. Response Planner Schema Adherence & Exact 3 Failure Patterns
# ==============================================================================


def test_planner_json_schema_enforces_strict_vocabulary_and_namespaces():
    """PLANNER_RESPONSE_JSON_SCHEMA mirrors ProposedResponsePlan and ACTION_NAMESPACE_MAP."""
    assert PLANNER_RESPONSE_JSON_SCHEMA["additionalProperties"] is False
    assert set(PLANNER_RESPONSE_JSON_SCHEMA["required"]) == {"investigation_id", "actions"}

    action_branches = PLANNER_RESPONSE_JSON_SCHEMA["properties"]["actions"]["oneOf"]
    assert len(action_branches) == 2

    # Branch 0: Sole actions (minItems=1, maxItems=1, NONE namespace, targets=[])
    sole_branch = action_branches[0]
    assert sole_branch["minItems"] == 1
    assert sole_branch["maxItems"] == 1
    sole_item = sole_branch["items"]
    assert sole_item["additionalProperties"] is False
    assert set(sole_item["properties"]["action_type"]["enum"]) == set(SOLE_ACTION_TYPES)
    assert sole_item["properties"]["target_namespace"]["enum"] == ["NONE"]
    assert sole_item["properties"]["targets"]["maxItems"] == 0
    assert sole_item["properties"]["indicator_type"]["type"] == "null"

    # Branch 1: Non-sole actions (1..3 items, each locked to its exact namespace)
    multi_branch = action_branches[1]
    assert multi_branch["minItems"] == 1
    assert multi_branch["maxItems"] <= 10
    covered_actions = set(SOLE_ACTION_TYPES)
    for variant in multi_branch["items"]["oneOf"]:
        assert variant["additionalProperties"] is False
        ns_enum = variant["properties"]["target_namespace"]["enum"]
        assert len(ns_enum) == 1
        ns = ns_enum[0]
        for action_name in variant["properties"]["action_type"]["enum"]:
            covered_actions.add(action_name)
            assert ACTION_NAMESPACE_MAP[action_name] == ns
        if ns == "ROLE":
            assert set(variant["properties"]["targets"]["items"]["enum"]) == set(NOTIFICATION_ROLES)

    assert covered_actions == set(ACTION_TYPES)


def test_call_ollama_chat_passes_format_schema_in_payload():
    """call_ollama_chat sends the JSON Schema dict under 'format' when format_schema is provided."""
    captured_body: dict = {}

    class _FakeResp:
        status = 200

        def read(self) -> bytes:
            return json.dumps({"message": {"content": '{"investigation_id":"x","actions":[]}'}}).encode()

    class _FakeConn:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, method, path, body=None, headers=None):
            captured_body.update(json.loads(body.decode("utf-8")))

        def getresponse(self):
            return _FakeResp()

        def close(self):
            pass

    with patch.object(http.client, "HTTPConnection", _FakeConn):
        call_ollama_chat(
            messages=[{"role": "user", "content": "hi"}],
            format_json=True,
            format_schema=PLANNER_RESPONSE_JSON_SCHEMA,
            caller="response_planner",
        )

    assert captured_body["format"] == PLANNER_RESPONSE_JSON_SCHEMA


def test_planner_node_passes_format_schema_and_validates_clean_plan():
    """response_planner_node supplies PLANNER_RESPONSE_JSON_SCHEMA and validates a compliant plan."""
    valid_json = json.dumps(
        {
            "investigation_id": "inv-reg-valid",
            "actions": [
                {
                    "action_type": "recommend_indicator_block",
                    "target_namespace": "INDICATOR",
                    "targets": ["login-acme-sso.example"],
                    "indicator_type": "FQDN",
                    "rationale": "Block corroborated phishing domain.",
                    "priority": "high",
                },
                {
                    "action_type": "notify_analyst",
                    "target_namespace": "ROLE",
                    "targets": ["soc_analyst"],
                    "indicator_type": None,
                    "rationale": "Notify SOC analyst for review.",
                    "priority": "high",
                },
            ],
        }
    )

    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat") as mock_chat:
        mock_chat.return_value = {"message": {"content": valid_json}}
        out = response_planner_node(_sample_high_risk_state("inv-reg-valid"))

    call_kwargs = mock_chat.call_args.kwargs
    assert call_kwargs["format_json"] is True
    assert call_kwargs["format_schema"] == PLANNER_RESPONSE_JSON_SCHEMA
    assert out["response_plan"].overall_decision == "VALIDATED"
    assert len(out["response_plan"].actions) == 2
    assert out["validation_result"].decision == "VALIDATED"


def test_planner_failure_pattern_1_unknown_field_fails_closed():
    """Observed Attempt 1 pattern: extra unknown key in planner output -> BLOCKED / UNKNOWN_FIELD."""
    bad_json = json.dumps(
        {
            "investigation_id": "inv-reg-p1",
            "risk_score": 0,  # Forbidden extra field
            "actions": [
                {
                    "action_type": "notify_analyst",
                    "target_namespace": "ROLE",
                    "targets": ["soc_analyst"],
                    "indicator_type": None,
                    "rationale": "Notify analyst.",
                    "priority": "high",
                }
            ],
        }
    )

    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat") as mock_chat:
        mock_chat.return_value = {"message": {"content": bad_json}}
        out = response_planner_node(_sample_high_risk_state("inv-reg-p1"))

    assert out["response_plan"].overall_decision == "BLOCKED"
    assert "UNKNOWN_FIELD" in out["response_plan"].plan_blocking_rules
    assert out["response_plan"].actions == []


def test_planner_failure_pattern_2_sole_action_and_invalid_namespace_fails_closed():
    """Observed Attempt 2 pattern: enrich_investigation + notify_analyst with bad targets -> BLOCKED."""
    bad_json = json.dumps(
        {
            "investigation_id": "inv-reg-p2",
            "actions": [
                {
                    "action_type": "enrich_investigation",
                    "target_namespace": "INDICATOR",
                    "targets": ["https://198.51.100.42/harvest", "login-acme-sso.example"],
                    "indicator_type": "URL",
                    "rationale": "Enrich indicators.",
                    "priority": "medium",
                },
                {
                    "action_type": "notify_analyst",
                    "target_namespace": "NONE",
                    "targets": [""],
                    "indicator_type": None,
                    "rationale": "Notify analyst.",
                    "priority": "medium",
                },
            ],
        }
    )

    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat") as mock_chat:
        mock_chat.return_value = {"message": {"content": bad_json}}
        out = response_planner_node(_sample_high_risk_state("inv-reg-p2"))

    assert out["response_plan"].overall_decision == "BLOCKED"
    assert "SOLE_ACTION_VIOLATION" in out["response_plan"].plan_blocking_rules
    action0_rules = out["validation_result"].per_action_results[0].blocking_rule_ids
    action1_rules = out["validation_result"].per_action_results[1].blocking_rule_ids
    assert "INVALID_TARGET_NAMESPACE" in action0_rules
    assert "INVALID_INDICATOR_FORMAT" in action0_rules
    assert "INVALID_TARGET_NAMESPACE" in action1_rules


def test_planner_failure_pattern_3_comma_separated_indicator_type_fails_closed():
    """Observed Attempt 3 pattern: enrich_investigation with INDICATOR namespace and 'IPV4, URL' -> BLOCKED."""
    bad_json = json.dumps(
        {
            "investigation_id": "inv-reg-p3",
            "actions": [
                {
                    "action_type": "enrich_investigation",
                    "target_namespace": "INDICATOR",
                    "targets": ["198.51.100.42", "https://198.51.100.42/harvest"],
                    "indicator_type": "IPV4, URL",
                    "rationale": "Enrich mixed indicators.",
                    "priority": "medium",
                }
            ],
        }
    )

    with patch("backend.app.graph.nodes.response_planner.call_ollama_chat") as mock_chat:
        mock_chat.return_value = {"message": {"content": bad_json}}
        out = response_planner_node(_sample_high_risk_state("inv-reg-p3"))

    assert out["response_plan"].overall_decision == "BLOCKED"
    action0_rules = out["validation_result"].per_action_results[0].blocking_rule_ids
    assert "INVALID_TARGET_NAMESPACE" in action0_rules
    assert "INVALID_INDICATOR_FORMAT" in action0_rules


# ==============================================================================
# 2. Phishing .eml File-Upload Evidence Integrity & Corruption Detection
# ==============================================================================


@pytest.fixture
def isolated_env(tmp_path, monkeypatch):
    db_path = str(tmp_path / "demo_reg.db")
    q_dir = str(tmp_path / "quarantine")
    os.makedirs(q_dir, exist_ok=True)

    monkeypatch.setenv("AUDIT_DB_PATH", db_path)
    monkeypatch.setenv("QUARANTINE_DIR", q_dir)
    monkeypatch.setenv("CHECKPOINTER_BACKEND", "memory")
    monkeypatch.setenv("SERVER_LOCK_PATH", str(tmp_path / ".server.lock"))
    monkeypatch.setenv("BOOTSTRAP_SECRET_PATH", str(tmp_path / ".bootstrap_secret"))
    monkeypatch.setattr(consumption, "DEFAULT_CONSUMPTION_DB_PATH", db_path)
    get_settings.cache_clear()

    ensure_consumption_table(db_path)
    init_auth_db(db_path)
    conn = create_audit_connection(db_path)
    init_registry_db(conn)
    ensure_evidence_table(conn)
    ensure_ingestion_buffer_table(conn)
    create_user(conn, "analyst", "AnalystPassword12345!", UserRole.SECURITY_ANALYST)
    conn.close()

    yield {"db_path": db_path, "quarantine_dir": q_dir}
    get_settings.cache_clear()


def test_phishing_eml_upload_quarantine_verify_and_corruption_detection(isolated_env):
    """Uploading a .eml file quarantines raw bytes, verifies SHA-256 end-to-end,
    preserves attachment hashes without execution, detects corruption, and retains
    the corrupted forensic artifact on disk."""
    eml_bytes = (
        b'From: "Acme Payroll" <hr-payroll@acme-payroll-verify.example>\r\n'
        b"To: employee@acme.internal\r\n"
        b"Subject: URGENT: Direct Deposit Verification\r\n"
        b"Authentication-Results: mx.acme.internal; spf=fail; dkim=fail\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="REG-BOUNDARY"\r\n'
        b"\r\n"
        b"--REG-BOUNDARY\r\n"
        b'Content-Type: text/plain; charset="utf-8"\r\n\r\n'
        b"Verify at https://login-acme-sso.example/auth\r\n"
        b"--REG-BOUNDARY\r\n"
        b'Content-Type: application/octet-stream; name="Payroll_Update.pdf.exe"\r\n'
        b'Content-Disposition: attachment; filename="Payroll_Update.pdf.exe"\r\n'
        b"Content-Transfer-Encoding: base64\r\n\r\n"
        b"U0VOVElORUxBSV9TWU5USEVUSUNfQVRUQUNITUVOVA==\r\n"
        b"--REG-BOUNDARY--\r\n"
    )
    expected_eml_sha256 = hashlib.sha256(eml_bytes).hexdigest()
    expected_att_sha256 = hashlib.sha256(b"SENTINELAI_SYNTHETIC_ATTACHMENT").hexdigest()

    app = create_app()
    client = TestClient(app)

    # 1. Authenticate as analyst
    login_resp = client.post(
        "/auth/login",
        json={"username": "analyst", "password": "AnalystPassword12345!"},
    )
    assert login_resp.status_code == 200
    headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

    # 2. Upload synthetic .eml file via POST /ingest/upload
    upload_resp = client.post(
        "/ingest/upload",
        headers=headers,
        json={
            "category": "phishing",
            "filename": "payroll_spoof.eml",
            "file_content_base64": base64.b64encode(eml_bytes).decode("ascii"),
            "context": {"reported_by": "employee@acme.internal"},
        },
    )
    assert upload_resp.status_code == 200
    parsed = upload_resp.json()
    assert parsed["evidence_source"] == "file_upload"

    # Uploaded .eml SHA-256 is first in file_hashes, attachment SHA-256 preserved too
    assert parsed["observables"]["file_hashes"][0] == expected_eml_sha256
    assert expected_att_sha256 in parsed["observables"]["file_hashes"]
    assert len(parsed["observables"]["attachments"]) == 1
    assert parsed["observables"]["attachments"][0]["sha256"] == expected_att_sha256

    q_path = parsed["normalized_payload"]["quarantine_path"]
    assert q_path is not None
    assert os.path.isfile(q_path)
    assert os.path.basename(q_path) == f"{expected_eml_sha256}.quarantine"
    # Confirm non-executable permissions
    mode = stat.S_IMODE(os.stat(q_path).st_mode)
    assert (mode & 0o111) == 0

    # 3. Persist & dispatch evidence synchronously via POST /ingest/dispatch
    # Deliberately omit quarantine_path in context to also prove UI-style dispatch resolves it cleanly
    inv_id = "inv-eml-integrity-001"
    dispatch_resp = client.post(
        "/ingest/dispatch",
        headers={**headers, "Idempotency-Key": "eml-integrity-reg-001"},
        json={
            "category": "phishing",
            "investigation_id": inv_id,
            "observables": parsed["observables"],
            "context": {"filename": "payroll_spoof.eml"},
            "evidence_source": "file_upload",
            "is_test": True,
        },
    )
    assert dispatch_resp.status_code == 200

    # 4. Independently verify stored bytes, hash, and audit anchor via GET /investigations/{id}/evidence/verify
    verify_resp = client.get(f"/investigations/{inv_id}/evidence/verify", headers=headers)
    assert verify_resp.status_code == 200
    v_data = verify_resp.json()
    assert v_data["verified"] is True
    assert v_data["anchored"] is True
    assert v_data["metadata_valid"] is True
    assert v_data["file_bytes_valid"] is True
    assert v_data["evidence_valid"] is True
    assert v_data["audit_chain_valid"] is True
    assert v_data["file_byte_integrity"]["verified"] is True
    assert v_data["file_byte_integrity"]["verified_files"] == 1
    assert v_data["file_byte_integrity"]["files"][0]["file_sha256"] == expected_eml_sha256
    assert v_data["file_byte_integrity"]["files"][0]["disk_sha256"] == expected_eml_sha256
    assert v_data["file_byte_integrity"]["files"][0]["file_size_bytes"] == len(eml_bytes)
    assert v_data["violations"] == []

    # 5. Simulate subsequent file corruption on disk
    os.chmod(q_path, 0o600)
    with open(q_path, "ab") as f:
        f.write(b"TAMPERED_BYTES")

    verify_corrupt = client.get(f"/investigations/{inv_id}/evidence/verify", headers=headers)
    assert verify_corrupt.status_code == 200
    c_data = verify_corrupt.json()
    assert c_data["verified"] is False
    assert c_data["file_bytes_valid"] is False
    assert c_data["file_byte_integrity"]["verified"] is False
    assert c_data["file_byte_integrity"]["files"][0]["status"] == "modified"
    assert len(c_data["violations"]) >= 1

    # 6. Confirm corrupted forensic artifact is preserved on disk (never deleted/overwritten)
    assert os.path.isfile(q_path)
    with open(q_path, "rb") as f:
        assert f.read().endswith(b"TAMPERED_BYTES")


# ==============================================================================
# 3. Prometheus Buffer Gauge Correctness Across Status Transitions
# ==============================================================================


def test_prometheus_buffer_gauge_resets_zero_count_statuses_on_transition(isolated_env):
    """_refresh_dynamic_gauges() accurately updates all bounded buffer status labels
    including resetting transitioned statuses back to 0.0 (no stale values)."""
    db_path = isolated_env["db_path"]
    conn = create_audit_connection(db_path)

    # Seed 3 items in PROCESSING status (backed by real evidence_submissions FK rows)
    buffer_ids = []
    for i in range(3):
        sub = record_evidence_submission(
            conn=conn,
            investigation_id=f"inv-gauge-{i}",
            submitted_by="analyst",
            category="phishing",
            evidence_source="pasted_text",
            parsing_status="success",
            parser_version="ingestion_v1.0",
            observable_summary={"indicators": [f"ind-{i}.example"]},
            context_metadata={},
        )
        rec, _ = buffer_submission(
            conn=conn,
            submission_id=sub.submission_id,
            investigation_id=f"inv-gauge-{i}",
            idempotency_key=f"idem-gauge-{i}",
            category="phishing",
            evidence_source="pasted_text",
            raw_payload_json='{"test": true}',
            evidence_hash=sub.evidence_hash,
            status="PROCESSING",
        )
        buffer_ids.append(rec["buffer_id"])

    # Refresh while all 3 are PROCESSING
    _refresh_dynamic_gauges()
    assert BUFFER_ITEMS.get(labels={"status": "processing"}) == 3.0
    assert BUFFER_ITEMS.get(labels={"status": "completed"}) == 0.0
    assert BUFFER_ITEMS.get(labels={"status": "queued"}) == 0.0

    # Transition all 3 items from PROCESSING -> COMPLETED
    for bid in buffer_ids:
        complete_buffer_item(conn, buffer_id=bid, status="COMPLETED")

    # Refresh again: completed=3.0 and processing MUST reset to 0.0
    _refresh_dynamic_gauges()
    assert BUFFER_ITEMS.get(labels={"status": "completed"}) == 3.0
    assert BUFFER_ITEMS.get(labels={"status": "processing"}) == 0.0
    assert BUFFER_ITEMS.get(labels={"status": "queued"}) == 0.0
    assert BUFFER_ITEMS.get(labels={"status": "failed"}) == 0.0
    assert BUFFER_ITEMS.get(labels={"status": "corrupted"}) == 0.0
    assert BUFFER_ITEMS.get(labels={"status": "indeterminate"}) == 0.0

    # Verify Prometheus exposition contains exact bounded labels and zero stale processing count
    prom_text = get_metrics_registry().generate_prometheus_text()
    assert 'sentinelai_buffer_items{status="completed"} 3.0' in prom_text
    assert 'sentinelai_buffer_items{status="processing"} 0.0' in prom_text
    for st in BUFFER_STATUS_LABELS:
        assert f'sentinelai_buffer_items{{status="{st}"}}' in prom_text

    conn.close()
