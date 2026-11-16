"""
Comprehensive End-to-End Investigation Lifecycle Acceptance Tests for SentinelAI (Phase 13).

Traces the entire application flow across all 8 target architecture stages:
Stage 1: Evidence ingestion (emails, binaries, auth logs, network telemetry)
Stage 2: Forensic extraction (indicators, defanged URLs, hashes, static entropy, accounts, ports)
Stage 3: LangGraph investigation (supervisor routing, specialist fan-out, untrusted payload isolation)
Stage 4: Risk assessment (deterministic scoring, severity levels, corroboration boosts, conflict detection)
Stage 5: Policy evaluation (Rego / deterministic policy engine, action validation, VALIDATED vs BLOCKED)
Stage 6: Human approval (single-use authorization, server-bound reviewer identity, content hash matching)
Stage 7: Execution and independent verification (mock target adapter dispatch, observer target state check)
Stage 8: Auditable investigation outcome (end-to-end provenance, evidence verification, unbroken audit chain)

Scenarios Covered:
- Scenario A: Phishing (email -> extract -> specialist -> risk -> policy -> approval -> execution -> verification -> audit)
- Scenario B: Ransomware (binary + note -> quarantine -> static analysis -> specialist -> risk -> policy -> approval -> execution -> verify)
- Scenario C: Brute Force (auth logs -> extract -> specialist -> risk -> policy -> approval -> execution -> verification -> audit)
- Scenario D: Port Scan (PCAP headers -> passive analysis -> specialist -> risk -> policy -> approval -> execution -> verification -> audit)
- Scenario E: Sensitive Action Approval Rejection Branch (approval rejected -> no execution -> recorded rejection)
- Scenario F: Policy Denial Branch (unauthorized action -> policy blocks -> never reaches approval gate -> no execution)
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct
import pytest
from fastapi.testclient import TestClient

from backend.app.audit.store import create_audit_connection
from backend.app.auth.schemas import UserRole
from backend.app.auth.store import create_session, create_user, init_auth_db
from backend.app.execution.consumption import ensure_consumption_table
from backend.app.execution.ownership import clear_execution_ownership_state
from backend.app.graph.checkpointer import get_sqlite_checkpointer
from backend.app.graph.service import reset_shared_graph
from backend.app.ingestion.evidence_store import (
    ensure_evidence_table,
    get_evidence_submissions_for_investigation,
    verify_evidence_ledger_anchor,
)
from backend.app.main import create_app
from backend.app.registry.store import init_registry_db


# ------------------------------------------------------------------------------
# Deterministic LLM Mock Adapter for End-to-End Lifecycle Traversal
# ------------------------------------------------------------------------------
def _lifecycle_mock_chat(messages, **kwargs):
    """Deterministic LLM adapter grounding specialist and planner reasoning in real scenario evidence."""
    system_content = messages[0]["content"] if messages else ""
    user_content = messages[1]["content"] if len(messages) > 1 else ""

    # 1. Response Planner Node
    if "SentinelAI Response Planner" in system_content or "response planner" in system_content.lower():
        # Check if this is a policy denial test
        if "policy-deny" in user_content.lower() or "policy_denial" in user_content.lower() or "unauthorized" in user_content.lower():
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps({
                        "investigation_id": "inv-policy-denied",
                        "actions": [
                            {
                                "action_type": "unauthorized_remediation_action",
                                "target_namespace": "INDICATOR",
                                "targets": ["198.51.100.99"],
                                "indicator_type": "IPV4",
                                "rationale": "Unauthorized destructive action",
                                "priority": "critical",
                            }
                        ],
                    }),
                },
                "done": True,
            }

        # Parse indicators from user prompt
        indicators: list[str] = []
        for line in user_content.splitlines():
            if "Indicators:" in line:
                raw_inds = line.replace("Indicators:", "").split(",")
                indicators = [i.strip() for i in raw_inds if i.strip()]
                break

        actions = []
        if indicators:
            primary_ind = indicators[0]
            if primary_ind.startswith("http://") or primary_ind.startswith("https://"):
                actions.append({
                    "action_type": "recommend_indicator_block",
                    "target_namespace": "INDICATOR",
                    "targets": [primary_ind],
                    "indicator_type": "URL",
                    "rationale": f"Block confirmed malicious phishing URL: {primary_ind}",
                    "priority": "high",
                })
            elif len(primary_ind) == 64 and all(c in "0123456789abcdefABCDEF" for c in primary_ind):
                actions.append({
                    "action_type": "recommend_indicator_block",
                    "target_namespace": "INDICATOR",
                    "targets": [primary_ind.lower()],
                    "indicator_type": "SHA256",
                    "rationale": f"Block confirmed malicious ransomware binary: {primary_ind}",
                    "priority": "critical",
                })
            elif "." in primary_ind and all(part.isdigit() for part in primary_ind.split(".") if part):
                actions.append({
                    "action_type": "recommend_indicator_block",
                    "target_namespace": "INDICATOR",
                    "targets": [primary_ind],
                    "indicator_type": "IPV4",
                    "rationale": f"Block attacking IP address observed in telemetry: {primary_ind}",
                    "priority": "high",
                })
            else:
                actions.append({
                    "action_type": "notify_analyst",
                    "target_namespace": "ROLE",
                    "targets": ["soc_analyst"],
                    "indicator_type": None,
                    "rationale": f"Notify SOC analyst of suspicious indicator {primary_ind}",
                    "priority": "medium",
                })
        else:
            actions.append({
                "action_type": "notify_analyst",
                "target_namespace": "ROLE",
                "targets": ["soc_analyst"],
                "indicator_type": None,
                "rationale": "Review suspicious investigation observables",
                "priority": "medium",
            })

        return {
            "message": {
                "role": "assistant",
                "content": json.dumps({
                    "investigation_id": "test-lifecycle-inv",
                    "actions": actions,
                }),
            },
            "done": True,
        }

    # 2. Specialist Agent Nodes
    if "Phishing Analyst" in system_content:
        urls = re.findall(r"https?://[^\s\"'>]+", user_content)
        ind = urls[0] if urls else "http://secure-login.paypal-update-security.invalid/auth"
        return {
            "message": {
                "role": "assistant",
                "content": json.dumps({
                    "severity": "high",
                    "summary": f"Deceptive credential phishing site detected targeting users: {ind}",
                    "indicators": [ind],
                    "details": {"attack_vector": "email_phishing", "impersonated_brand": "PayPal"},
                    "confidence": 0.95,
                }),
            },
            "done": True,
        }

    elif "Threat Intelligence" in system_content:
        sha_match = re.search(r"\b[0-9a-fA-F]{64}\b", user_content)
        url_match = re.search(r"https?://[^\s\"'>]+", user_content)
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", user_content)

        ind = ""
        if sha_match:
            ind = sha_match.group(0).lower()
        elif url_match:
            ind = url_match.group(0)
        elif ip_match:
            ind = ip_match.group(0)
        else:
            ind = "198.51.100.99"

        return {
            "message": {
                "role": "assistant",
                "content": json.dumps({
                    "severity": "high",
                    "summary": f"Threat intelligence database matched known malicious indicator: {ind}",
                    "indicators": [ind],
                    "details": {"threat_actor": "Fin7 / Cybercrime", "feed_reputation": "malicious"},
                    "confidence": 0.92,
                }),
            },
            "done": True,
        }

    elif "Attack Surface" in system_content:
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", user_content)
        ind = ip_match.group(0) if ip_match else "198.51.100.45"
        return {
            "message": {
                "role": "assistant",
                "content": json.dumps({
                    "severity": "high",
                    "summary": f"Attack surface analysis confirmed scanning behavior from {ind}",
                    "indicators": [ind],
                    "details": {"affected_port": 445, "protocol": "TCP"},
                    "confidence": 0.88,
                }),
            },
            "done": True,
        }

    # Default fallback
    return {
        "message": {
            "role": "assistant",
            "content": json.dumps({
                "severity": "info",
                "summary": "Observation analyzed.",
                "indicators": [],
                "details": {},
                "confidence": 1.0,
            }),
        },
        "done": True,
    }


@pytest.fixture
def e2e_env(tmp_path, monkeypatch):
    """Sets up an isolated SQLite database, test quarantine directory, and auth client."""
    test_db = str(tmp_path / "e2e_audit.db")
    test_lock = str(tmp_path / ".e2e.lock")
    quarantine_dir = str(tmp_path / "quarantine")
    os.makedirs(quarantine_dir, exist_ok=True)

    from backend.app.core.config import get_settings
    settings = get_settings()
    monkeypatch.setattr(settings, "audit_db_path", test_db)
    monkeypatch.setattr(settings, "server_lock_path", test_lock)
    monkeypatch.setattr(settings, "checkpointer_backend", "sqlite")
    monkeypatch.setattr(settings, "quarantine_dir", quarantine_dir)
    monkeypatch.setattr("backend.app.execution.consumption.DEFAULT_CONSUMPTION_DB_PATH", test_db)
    monkeypatch.setattr("backend.app.audit.store.DEFAULT_AUDIT_DB_PATH", test_db)
    monkeypatch.setattr("backend.app.ingestion.storage.DEFAULT_QUARANTINE_DIR", quarantine_dir)

    # Deterministic LLM reasoning adapter for specialists and response planner
    monkeypatch.setattr("backend.app.graph.nodes.specialists.call_ollama_chat", _lifecycle_mock_chat)
    monkeypatch.setattr("backend.app.graph.nodes.response_planner.call_ollama_chat", _lifecycle_mock_chat)

    ensure_consumption_table(test_db)
    init_auth_db(test_db)
    conn = create_audit_connection(test_db)
    init_registry_db(conn)
    ensure_evidence_table(conn)

    # Create admin user with full permissions for investigation + approvals + audit
    admin_user = create_user(conn, "secops_analyst", "SecOpsPass12345!", UserRole.ADMINISTRATOR)
    token = create_session(conn, admin_user.user_id, expire_seconds=3600)
    conn.commit()
    conn.close()

    # Shared checkpointer and graph wired to isolated test_db
    saver = get_sqlite_checkpointer(db_path=test_db)
    reset_shared_graph(checkpointer=saver)
    clear_execution_ownership_state()

    app = create_app()
    client = TestClient(app)
    auth_headers = {"Authorization": f"Bearer {token}"}

    yield {
        "db": test_db,
        "client": client,
        "auth_headers": auth_headers,
        "quarantine_dir": quarantine_dir,
    }


# ==============================================================================
# SCENARIO A: Phishing Investigation Lifecycle
# ==============================================================================
def test_scenario_a_phishing_lifecycle(e2e_env):
    """Scenario A: Phishing email -> extract -> investigate -> risk -> policy -> approval -> execution -> verification -> audit."""
    client = e2e_env["client"]
    headers = e2e_env["auth_headers"]
    inv_id = "inv-e2e-phish-101"

    # Stage 1: Evidence ingestion
    email_text = (
        "From: billing@paypal-update-security.invalid\n"
        "To: employee@victim-corp.local\n"
        "Subject: Urgent: Verify Account Suspension\n\n"
        "Your business account has been suspended due to suspicious activity. "
        "Please confirm your credentials immediately at http://secure-login.paypal-update-security.invalid/auth "
        "or fallback link http://backup-portal.invalid/verify\n"
    )
    # Stage 2: Forensic extraction
    parse_resp = client.post(
        "/ingest/parse",
        json={
            "category": "phishing",
            "evidence_text": email_text,
            "context": {
                "sender": "billing@paypal-update-security.invalid",
                "recipient": "employee@victim-corp.local",
                "subject": "Urgent: Verify Account Suspension",
            },
        },
        headers=headers,
    )
    assert parse_resp.status_code == 200
    parse_data = parse_resp.json()
    assert parse_data["category"] == "phishing"
    assert "paypal-update-security.invalid" in parse_data["observables"]["domains"]
    assert len(parse_data["observables"]["urls"]) >= 2
    primary_url = parse_data["observables"]["urls"][0]

    # Stage 3: LangGraph investigation dispatch
    dispatch_resp = client.post(
        "/ingest/dispatch",
        json={
            "category": "phishing",
            "investigation_id": inv_id,
            "observables": parse_data["observables"],
            "evidence_source": "pasted_text",
            "context": {"subject": "Urgent: Verify Account Suspension"},
            "is_test": False,
        },
        headers=headers,
    )
    assert dispatch_resp.status_code == 200
    disp_data = dispatch_resp.json()
    assert disp_data["investigation_id"] == inv_id
    assert disp_data["status"] == "pending_approval"
    assert "approval_gate" in disp_data["next"]

    # Verify Stage 3 (Triage) & Stage 4 (Risk assessment)
    values = disp_data.get("values", {})
    triage = values.get("triage", {})
    assert triage.get("event_type") == "phishing"
    assert "phishing_analyst" in triage.get("selected_specialists", [])

    risk = values.get("risk_assessment", {})
    assert risk.get("risk_score") >= 60.0
    assert risk.get("risk_level") == "high"

    # Stage 5: Policy evaluation
    plan = values.get("response_plan", {})
    assert plan.get("overall_decision") == "VALIDATED"
    assert len(plan.get("actions", [])) >= 1
    assert plan.get("content_hash") is not None
    plan_id = plan["plan_id"]
    content_hash = plan["content_hash"]

    # Stage 6: Human approval gate
    # Verify pending approvals query returns this investigation
    pending_resp = client.get("/approvals/pending", headers=headers)
    assert pending_resp.status_code == 200
    pending_items = pending_resp.json().get("items", [])
    assert any(item["investigation_id"] == inv_id for item in pending_items)

    # Submit authorized human approval
    approve_resp = client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan_id,
            "content_hash": content_hash,
            "reviewer_comment": "Phishing indicator block verified and authorized by SOC Lead.",
        },
        headers=headers,
    )
    assert approve_resp.status_code == 200
    appr_data = approve_resp.json()
    assert appr_data["status"] == "COMPLETED"
    assert appr_data["decision"] == "APPROVED"

    # Stage 7: Authorized execution & independent verification
    exec_res = appr_data.get("execution_result", {})
    assert exec_res.get("decision") == "EXECUTED"
    action_results = exec_res.get("action_results", [])
    assert len(action_results) >= 1
    assert action_results[0]["status"] == "EXECUTED_VERIFIED"
    assert action_results[0]["verification_result"]["verified"] is True

    # Stage 8: Auditable investigation outcome
    inv_detail = client.get(f"/investigations/{inv_id}", headers=headers).json()
    assert inv_detail["status"] == "completed"

    # Verify multi-dimensional evidence integrity
    verify_resp = client.get(f"/investigations/{inv_id}/evidence/verify", headers=headers)
    assert verify_resp.status_code == 200
    v_data = verify_resp.json()
    assert v_data["verified"] is True
    assert v_data["metadata_valid"] is True
    assert v_data["audit_chain_valid"] is True
    assert v_data["anchored"] is True

    # Verify complete chronological audit trail
    trail_resp = client.get(f"/audit/trail/{inv_id}", headers=headers)
    assert trail_resp.status_code == 200
    trail_data = trail_resp.json()
    event_types = [e["event_type"] for e in trail_data["events"]]
    expected_sequence = [
        "INVESTIGATION_STARTED",
        "RISK_ASSESSED",
        "PLAN_VALIDATED",
        "APPROVAL_REQUESTED",
        "APPROVAL_GRANTED",
        "EXECUTION_STARTED",
        "ACTION_DISPATCH_STARTED",
        "ACTION_EXECUTED",
        "ACTION_VERIFIED",
        "EXECUTION_COMPLETED",
    ]
    for exp_type in expected_sequence:
        assert exp_type in event_types, f"Expected audit event '{exp_type}' missing from trail"


# ==============================================================================
# SCENARIO B: Ransomware Investigation Lifecycle with Quarantined File
# ==============================================================================
def test_scenario_b_ransomware_file_lifecycle(e2e_env):
    """Scenario B: Upload ransomware sample -> quarantine -> static forensic -> policy -> approval -> execution -> file verify."""
    client = e2e_env["client"]
    headers = e2e_env["auth_headers"]
    inv_id = "inv-e2e-ransomware-202"

    # Stage 1: Upload suspicious binary and ransom note
    malware_bytes = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 100 + b"All your files encrypted! Contact lockbithelp.onion or pay bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
    file_b64 = base64.b64encode(malware_bytes).decode("ascii")
    file_sha256 = hashlib.sha256(malware_bytes).hexdigest()

    # Stage 2: Forensic static extraction with zero host execution
    upload_resp = client.post(
        "/ingest/upload",
        json={
            "category": "ransomware",
            "filename": "lockbit_payload.exe",
            "file_content_base64": file_b64,
            "evidence_text": "Ransom note found: Contact lockbithelp.onion or pay to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
        },
        headers=headers,
    )
    assert upload_resp.status_code == 200
    upload_data = upload_resp.json()
    assert upload_data["static_analysis"]["is_executable"] is True
    assert upload_data["static_analysis"]["magic_bytes"].lower() == "4d5a"
    quarantine_path = upload_data["normalized_payload"]["quarantine_record"]["quarantine_path"]
    assert os.path.exists(quarantine_path)

    # Stage 3: Dispatch through LangGraph
    disp_resp = client.post(
        "/ingest/dispatch",
        json={
            "category": "ransomware",
            "investigation_id": inv_id,
            "observables": upload_data["observables"],
            "evidence_source": "file_upload",
            "context": {
                "filename": "lockbit_payload.exe",
                "quarantine_path": quarantine_path,
                "file_size_bytes": len(malware_bytes),
                "file_sha256": file_sha256,
            },
            "is_test": False,
        },
        headers=headers,
    )
    assert disp_resp.status_code == 200
    disp_data = disp_resp.json()
    assert disp_data["status"] == "pending_approval"
    assert "approval_gate" in disp_data["next"]

    # Stage 4 & 5: Risk assessment & policy evaluation
    plan = disp_data["values"]["response_plan"]
    assert plan["overall_decision"] == "VALIDATED"
    plan_id = plan["plan_id"]
    content_hash = plan["content_hash"]

    # Stage 6: Human approval
    approve_resp = client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan_id,
            "content_hash": content_hash,
            "reviewer_comment": "Ransomware IOC block authorized.",
        },
        headers=headers,
    )
    assert approve_resp.status_code == 200
    appr_data = approve_resp.json()
    assert appr_data["status"] == "COMPLETED"

    # Stage 7: Execution and independent verification
    exec_res = appr_data["execution_result"]
    assert exec_res["decision"] == "EXECUTED"
    assert exec_res["action_results"][0]["status"] == "EXECUTED_VERIFIED"
    assert exec_res["action_results"][0]["verification_result"]["verified"] is True

    # Stage 8: Verify file-byte integrity and audit provenance
    verify_resp = client.get(f"/investigations/{inv_id}/evidence/verify", headers=headers)
    assert verify_resp.status_code == 200
    v_data = verify_resp.json()
    assert v_data["verified"] is True
    assert v_data["file_bytes_valid"] is True
    assert v_data["file_byte_integrity"]["files"][0]["status"] == "intact"
    assert v_data["file_byte_integrity"]["files"][0]["disk_sha256"] == file_sha256


# ==============================================================================
# SCENARIO C: Brute Force Investigation Lifecycle
# ==============================================================================
def test_scenario_c_brute_force_lifecycle(e2e_env):
    """Scenario C: Authentication logs -> extract -> investigate -> risk -> policy -> approval -> execution -> audit."""
    client = e2e_env["client"]
    headers = e2e_env["auth_headers"]
    inv_id = "inv-e2e-bruteforce-303"

    # Stage 1 & 2: Parse syslog / auth.log entries
    auth_log = (
        "Nov 15 14:01:00 auth-server sshd[1001]: Failed password for invalid user admin from 198.51.100.99 port 41234 ssh2\n"
        "Nov 15 14:01:05 auth-server sshd[1002]: Failed password for root from 198.51.100.99 port 41236 ssh2\n"
        "Nov 15 14:01:10 auth-server sshd[1003]: Failed password for root from 198.51.100.99 port 41238 ssh2\n"
        "Nov 15 14:01:15 auth-server sshd[1004]: Failed password for root from 198.51.100.99 port 41240 ssh2\n"
        "Nov 15 14:01:20 auth-server sshd[1005]: Accepted password for root from 198.51.100.99 port 41242 ssh2\n"
    )
    parse_resp = client.post(
        "/ingest/parse",
        json={
            "category": "brute_force",
            "evidence_text": auth_log,
        },
        headers=headers,
    )
    assert parse_resp.status_code == 200
    parse_data = parse_resp.json()
    assert "198.51.100.99" in parse_data["observables"]["ipv4_addresses"]
    assert "root" in parse_data["observables"]["targeted_accounts"]

    # Stage 3: Dispatch through LangGraph
    disp_resp = client.post(
        "/ingest/dispatch",
        json={
            "category": "brute_force",
            "investigation_id": inv_id,
            "observables": parse_data["observables"],
            "evidence_source": "pasted_text",
            "is_test": False,
        },
        headers=headers,
    )
    assert disp_resp.status_code == 200
    disp_data = disp_resp.json()
    assert disp_data["status"] == "pending_approval"
    assert "approval_gate" in disp_data["next"]

    # Stage 4 & 5: Risk assessment & policy evaluation
    plan = disp_data["values"]["response_plan"]
    assert plan["overall_decision"] == "VALIDATED"
    plan_id = plan["plan_id"]
    content_hash = plan["content_hash"]

    # Stage 6: Human approval
    approve_resp = client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan_id,
            "content_hash": content_hash,
            "reviewer_comment": "Attacker IP block authorized after compromised login verification.",
        },
        headers=headers,
    )
    assert approve_resp.status_code == 200
    appr_data = approve_resp.json()
    assert appr_data["status"] == "COMPLETED"

    # Stage 7 & 8: Execution, verification & audit
    exec_res = appr_data["execution_result"]
    assert exec_res["decision"] == "EXECUTED"
    assert exec_res["action_results"][0]["status"] == "EXECUTED_VERIFIED"
    assert exec_res["action_results"][0]["verification_result"]["verified"] is True

    verify_resp = client.get(f"/investigations/{inv_id}/evidence/verify", headers=headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["verified"] is True


# ==============================================================================
# SCENARIO D: Port Scan Investigation Lifecycle (Passive Telemetry)
# ==============================================================================
def test_scenario_d_port_scan_passive_telemetry_lifecycle(e2e_env):
    """Scenario D: PCAP telemetry -> passive extraction -> policy -> approval -> execution -> audit."""
    client = e2e_env["client"]
    headers = e2e_env["auth_headers"]
    inv_id = "inv-e2e-portscan-404"

    # Stage 1 & 2: PCAP packet header parsing without socket or active scan
    global_hdr = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    eth_hdr = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    ip_hdr = b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00\xc6\x33\x64\x2d\x0a\x00\x00\x0f"  # src 198.51.100.45, dst 10.0.0.15
    tcp_hdr = struct.pack(">HHIIBBHHH", 54321, 445, 1, 0, 0x50, 0x02, 1024, 0, 0)
    pkt_data = eth_hdr + ip_hdr + tcp_hdr
    pkt_hdr = struct.pack("<IIII", 1600000000, 0, len(pkt_data), len(pkt_data))
    pcap_bytes = global_hdr + pkt_hdr + pkt_data

    parse_resp = client.post(
        "/ingest/upload",
        json={
            "category": "port_scan",
            "filename": "ingress_recon.pcap",
            "file_content_base64": base64.b64encode(pcap_bytes).decode("ascii"),
            "evidence_text": "Firewall dropped ingress TCP SYN probes from 198.51.100.45 to SMB port 445.",
        },
        headers=headers,
    )
    assert parse_resp.status_code == 200
    parse_data = parse_resp.json()
    assert 445 in parse_data["observables"]["targeted_ports"]
    assert "198.51.100.45" in parse_data["observables"]["ipv4_addresses"]
    # Defensive guarantee: Active scanning strictly forbidden notice
    assert any("active probing" in lim.lower() or "observed alerts" in lim.lower() for lim in parse_data["limitations"])

    quarantine_path = parse_data["normalized_payload"]["quarantine_record"]["quarantine_path"]
    assert os.path.exists(quarantine_path)

    # Stage 3: Dispatch investigation
    disp_resp = client.post(
        "/ingest/dispatch",
        json={
            "category": "port_scan",
            "investigation_id": inv_id,
            "observables": parse_data["observables"],
            "evidence_source": "file_upload",
            "context": {
                "source_ip": "198.51.100.45",
                "target_port": 445,
                "filename": "ingress_recon.pcap",
                "quarantine_path": quarantine_path,
                "file_size_bytes": len(pcap_bytes),
            },
            "is_test": False,
        },
        headers=headers,
    )
    assert disp_resp.status_code == 200
    disp_data = disp_resp.json()
    assert disp_data["status"] == "pending_approval"
    assert "approval_gate" in disp_data["next"]

    # Stage 4 & 5: Risk & policy
    plan = disp_data["values"]["response_plan"]
    assert plan["overall_decision"] == "VALIDATED"
    plan_id = plan["plan_id"]
    content_hash = plan["content_hash"]

    # Stage 6: Human approval
    approve_resp = client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "APPROVED",
            "plan_id": plan_id,
            "content_hash": content_hash,
            "reviewer_comment": "Reconnaissance source IP block authorized.",
        },
        headers=headers,
    )
    assert approve_resp.status_code == 200
    appr_data = approve_resp.json()
    assert appr_data["status"] == "COMPLETED"

    # Stage 7 & 8: Execution, verification & audit
    exec_res = appr_data["execution_result"]
    assert exec_res["decision"] == "EXECUTED"
    assert exec_res["action_results"][0]["status"] == "EXECUTED_VERIFIED"
    assert exec_res["action_results"][0]["verification_result"]["verified"] is True

    verify_resp = client.get(f"/investigations/{inv_id}/evidence/verify", headers=headers)
    assert verify_resp.status_code == 200
    assert verify_resp.json()["verified"] is True


# ==============================================================================
# SCENARIO E: Sensitive Action Approval Rejection Branch
# ==============================================================================
def test_scenario_e_approval_rejection_branch(e2e_env):
    """Scenario E: Sensitive action is REJECTED by human -> no execution occurs -> recorded rejection."""
    client = e2e_env["client"]
    headers = e2e_env["auth_headers"]
    inv_id = "inv-e2e-reject-505"

    email_text = (
        "From: alerts@partner-portal.invalid\n"
        "To: employee@victim-corp.local\n"
        "Subject: Routine Partner Maintenance\n\n"
        "Please update scheduled downtime at http://partner-portal.invalid/schedule\n"
    )
    parse_resp = client.post(
        "/ingest/parse",
        json={
            "category": "phishing",
            "evidence_text": email_text,
        },
        headers=headers,
    )
    assert parse_resp.status_code == 200

    # Dispatch investigation -> reaches approval gate
    dispatch_resp = client.post(
        "/ingest/dispatch",
        json={
            "category": "phishing",
            "investigation_id": inv_id,
            "observables": parse_resp.json()["observables"],
            "evidence_source": "pasted_text",
            "is_test": False,
        },
        headers=headers,
    )
    assert dispatch_resp.status_code == 200
    disp_data = dispatch_resp.json()
    assert disp_data["status"] == "pending_approval"
    plan = disp_data["values"]["response_plan"]

    # Human REJECTS the proposed action
    reject_resp = client.post(
        f"/investigations/{inv_id}/approve",
        json={
            "decision": "REJECTED",
            "plan_id": plan["plan_id"],
            "content_hash": plan["content_hash"],
            "reviewer_comment": "Verified operational false positive; legitimate partner communication.",
        },
        headers=headers,
    )
    assert reject_resp.status_code == 200
    rej_data = reject_resp.json()
    assert rej_data["status"] == "REJECTED"
    assert rej_data["decision"] == "REJECTED"

    # Confirm registry status updated to rejected
    inv_detail = client.get(f"/investigations/{inv_id}", headers=headers).json()
    assert inv_detail["status"] == "rejected"

    # Check audit trail confirms APPROVAL_REJECTED and EXECUTION_SKIPPED with ZERO action executions
    trail_resp = client.get(f"/audit/trail/{inv_id}", headers=headers).json()
    event_types = [e["event_type"] for e in trail_resp["events"]]
    assert "APPROVAL_REJECTED" in event_types
    assert "EXECUTION_SKIPPED" in event_types
    assert "ACTION_EXECUTED" not in event_types
    assert "ACTION_VERIFIED" not in event_types


# ==============================================================================
# SCENARIO F: Policy Denial Branch
# ==============================================================================
def test_scenario_f_policy_denial_branch(e2e_env):
    """Scenario F: Unauthorized proposed action -> policy blocks plan -> never reaches approval gate or execution."""
    client = e2e_env["client"]
    headers = e2e_env["auth_headers"]
    inv_id = "inv-e2e-policy-deny-606"

    # Trigger investigation with context flagged for policy denial
    dispatch_resp = client.post(
        "/ingest/dispatch",
        json={
            "category": "brute_force",
            "investigation_id": inv_id,
            "observables": {
                "indicators": ["198.51.100.99"],
                "ipv4_addresses": ["198.51.100.99"],
                "targeted_accounts": ["admin"],
            },
            "evidence_source": "pasted_text",
            "context": {"unauthorized_test": True},
            "is_test": False,
        },
        headers=headers,
    )
    assert dispatch_resp.status_code == 200
    disp_data = dispatch_resp.json()

    # Verify policy engine marked the plan BLOCKED
    plan = disp_data["values"]["response_plan"]
    assert plan["overall_decision"] == "BLOCKED"
    val_result = disp_data["values"]["validation_result"]
    assert val_result["decision"] == "BLOCKED"
    per_act = val_result.get("per_action_results", [])
    assert len(per_act) >= 1
    assert "UNKNOWN_ACTION_TYPE" in per_act[0]["blocking_rule_ids"]

    # Verify the graph NEVER paused for approval
    assert disp_data["status"] == "completed"
    assert "approval_gate" not in disp_data.get("next", [])

    # Confirm zero actions were dispatched or executed
    trail_resp = client.get(f"/audit/trail/{inv_id}", headers=headers).json()
    event_types = [e["event_type"] for e in trail_resp["events"]]
    assert "PLAN_BLOCKED" in event_types
    assert "APPROVAL_REQUESTED" not in event_types
    assert "ACTION_EXECUTED" not in event_types
