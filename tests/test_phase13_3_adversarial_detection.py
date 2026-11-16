"""
Deterministic Adversarial Detection Regression Tests (Phase 13.3)
==================================================================

Validates that:
1. Credential phishing without '/verify' or '/login' in URL remains HIGH.
2. Phishing using a misleading document-sharing link remains HIGH.
3. Spoofed sender identity remains HIGH.
4. Phishing through a suspicious attachment remains HIGH.
5. Legitimate emails containing words like 'verify' or 'login' remain LOW.
6. Malicious infrastructure that currently fails DNS resolution remains HIGH.
7. Unknown reputation data combined with independent positive indicators remains HIGH.
8. Plans with only 'no_action_recommended' auto-skip approval as SKIPPED_NO_ACTIONS.

Zero live Ollama calls. Deterministic unit/integration execution.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
import pytest

from backend.app.state.schemas import SpecialistFinding
from backend.app.risk.engine import (
    compute_risk_score,
    correlate_findings,
    normalize_findings,
)
from backend.app.response.schemas import (
    ProposedAction,
    ProposedResponsePlan,
    ResponsePlan,
    ValidatedAction,
    ValidationResult,
)
from backend.app.policy.canonicalize import canonical_hash
from backend.app.policy.validator import (
    VALIDATOR_CONFIG_VERSION,
    stamp_plan,
    validate_plan,
)
from backend.app.graph.nodes.approval_gate import approval_gate_node
from backend.app.graph.nodes.response_planner import _get_default_policy


class TestPhase133AdversarialDetection:
    """Adversarial evasion and false-positive calibration tests."""

    def test_credential_phishing_without_verify_or_login_in_url(self):
        """Phishing using paths like /session/direct-deposit-update or query tokens remains HIGH."""
        raw_payload = {
            "sender": "payroll-notice@external-payroll-cloud.com",
            "recipient": "victim@company.local",
            "subject": "Action Required: Update Direct Deposit Routing",
            "suspicious_urls": ["https://portal-update.external-payroll-cloud.com/session/direct-deposit-update?account_id=98214"],
            "raw_text": "Please provide your banking credentials to ensure uninterrupted salary disbursement.",
        }

        finding = SpecialistFinding(
            specialist="phishing_analyst",
            finding_id="find-cred-001",
            severity="high",
            summary="Credential harvesting attempt detected targeting direct deposit banking details.",
            indicators=["https://portal-update.external-payroll-cloud.com/session/direct-deposit-update?account_id=98214"],
            details={
                "attack_type": "credential_phishing",
                "target_type": "banking_credentials",
            },
            confidence=0.9,
        )

        normalized = normalize_findings([finding], raw_payload=raw_payload)
        assert normalized[0].severity == "high"

        correlated = correlate_findings(normalized)
        risk = compute_risk_score(correlated, normalized)
        assert risk.risk_level == "high"
        assert risk.risk_score >= 50.0

    def test_phishing_using_misleading_document_sharing_link(self):
        """Phishing disguising credential theft behind document lures (SharePoint/OneDrive) remains HIGH."""
        raw_payload = {
            "sender": "executive-assistant@sharepoint-docs-storage.net",
            "recipient": "employee@company.local",
            "subject": "Confidential: Q4 Compensation and Bonus Overview",
            "suspicious_urls": ["https://sharepoint-docs-storage.net/d/q4-compensation-statement.pdf"],
            "raw_text": "Review the attached compensation statement by accessing the secure document portal.",
        }

        finding = SpecialistFinding(
            specialist="phishing_analyst",
            finding_id="find-doc-001",
            severity="high",
            summary="Document lure impersonating corporate SharePoint portal.",
            indicators=["https://sharepoint-docs-storage.net/d/q4-compensation-statement.pdf"],
            details={
                "lure_type": "document_sharing",
                "impersonated_service": "sharepoint",
            },
            confidence=0.85,
        )

        normalized = normalize_findings([finding], raw_payload=raw_payload)
        assert normalized[0].severity == "high"

        correlated = correlate_findings(normalized)
        risk = compute_risk_score(correlated, normalized)
        assert risk.risk_level == "high"
        assert risk.risk_score >= 50.0

    def test_spoofed_sender_identity(self):
        """Phishing leveraging sender display-name deception or lookalike domains remains HIGH."""
        raw_payload = {
            "sender": "IT Helpdesk Admin <helpdesk-alerts@paypa1-support.com>",
            "recipient": "user@company.local",
            "subject": "Security Alert: Unauthorized Device Detected",
            "suspicious_urls": ["https://paypa1-support.com/device/manage"],
            "raw_text": "An unrecognized login was blocked. Review device activity immediately.",
        }

        finding = SpecialistFinding(
            specialist="phishing_analyst",
            finding_id="find-spoof-001",
            severity="high",
            summary="Sender identity spoofing and typosquatted domain paypa1-support.com detected.",
            indicators=["paypa1-support.com"],
            details={
                "spoofed_sender": "IT Helpdesk Admin",
                "typosquat_target": "paypal.com",
            },
            confidence=0.9,
        )

        normalized = normalize_findings([finding], raw_payload=raw_payload)
        assert normalized[0].severity == "high"

        correlated = correlate_findings(normalized)
        risk = compute_risk_score(correlated, normalized)
        assert risk.risk_level == "high"
        assert risk.risk_score >= 50.0

    def test_phishing_through_suspicious_attachment(self):
        """Phishing delivering weaponized executable/macro attachments remains HIGH."""
        raw_payload = {
            "sender": "billing-dispatch@vendor-invoices.com",
            "recipient": "finance@company.local",
            "subject": "Overdue Invoice Notice: INV-98214",
            "attachment": "invoice_payment_statement.xlsm",
            "raw_text": "Please open the attached spreadsheet and enable content to view invoice breakdown.",
        }

        finding = SpecialistFinding(
            specialist="phishing_analyst",
            finding_id="find-att-001",
            severity="high",
            summary="Macro-enabled spreadsheet attachment detected with suspicious execution payload.",
            indicators=["invoice_payment_statement.xlsm"],
            details={
                "attachment_name": "invoice_payment_statement.xlsm",
                "risk_category": "macro_malware",
            },
            confidence=0.95,
        )

        normalized = normalize_findings([finding], raw_payload=raw_payload)
        assert normalized[0].severity == "high"

        correlated = correlate_findings(normalized)
        risk = compute_risk_score(correlated, normalized)
        assert risk.risk_level == "high"
        assert risk.risk_score >= 50.0

    def test_legitimate_internal_email_containing_verify_and_login_words(self):
        """Legitimate internal notice containing words 'verify' and 'login' remains LOW (< 20.0)."""
        raw_payload = {
            "sender": "hr-portal@company.local",
            "recipient": "all-staff@company.local",
            "subject": "Annual Administrative Update: Verify Contact Information",
            "suspicious_urls": ["https://intranet.company.local/portal/directory"],
            "raw_text": (
                "Please login to the internal staff portal at https://intranet.company.local/portal/directory "
                "to verify your emergency contact telephone and home mailing address for tax records."
            ),
        }

        # Specialist sees DNS lookup failure on internal .local outside corp network, but no attacks
        finding = SpecialistFinding(
            specialist="phishing_analyst",
            finding_id="find-legit-001",
            severity="high",
            summary="Target hostname 'intranet.company.local' DNS resolution failed (nodename nor servname provided).",
            indicators=["intranet.company.local"],
            details={
                "dns_status": "unresolved",
                "failure_reason": "nodename nor servname provided, or not known",
            },
            confidence=0.7,
        )

        normalized = normalize_findings([finding], raw_payload=raw_payload)
        assert normalized[0].severity == "low"
        assert normalized[0].details.get("calibration_applied") == "calibrated_unavailable_evidence_to_low"

        correlated = correlate_findings(normalized)
        risk = compute_risk_score(correlated, normalized)
        assert risk.risk_level == "low"
        assert risk.risk_score < 20.0

    def test_malicious_infrastructure_currently_failing_dns_resolution(self):
        """Malicious domain that fails DNS resolution (NXDOMAIN) does NOT get calibrated down to LOW."""
        raw_payload = {
            "sender": "alert@microsoft-security-auth.net",
            "recipient": "employee@company.local",
            "subject": "Urgent: Microsoft 365 Account Suspension",
            "suspicious_urls": ["https://microsoft-security-auth.net/auth/session/renew"],
            "raw_text": "Your account is scheduled for immediate suspension. Renew credentials immediately.",
        }

        # Domain took down DNS, but phishing specialist clearly detected brand impersonation and credential theft
        finding = SpecialistFinding(
            specialist="phishing_analyst",
            finding_id="find-nx-malicious-001",
            severity="high",
            summary="High severity credential harvesting targeting Microsoft 365. Hostname currently fails DNS resolution.",
            indicators=["microsoft-security-auth.net"],
            details={
                "attack_type": "credential_harvesting",
                "impersonated_brand": "Microsoft 365",
                "dns_status": "nxdomain",
            },
            confidence=0.88,
        )

        normalized = normalize_findings([finding], raw_payload=raw_payload)
        # MUST NOT be suppressed: contains affirmative attack_type, credential lure, and brand impersonation!
        assert normalized[0].severity == "high"

        correlated = correlate_findings(normalized)
        risk = compute_risk_score(correlated, normalized)
        assert risk.risk_level == "high"
        assert risk.risk_score >= 50.0

    def test_unknown_reputation_data_combined_with_independent_positive_indicators(self):
        """Unknown threat reputation data combined with positive phishing findings evaluates as HIGH."""
        # Threat intel reports unknown reputation for a newly registered domain
        threat_intel_finding = SpecialistFinding(
            specialist="threat_intel",
            finding_id="ti-001",
            severity="info",
            summary="Domain new-payroll-corp.com has no reputation records in threat intelligence feeds.",
            indicators=["new-payroll-corp.com"],
            details={"reputation": "unknown", "evidence_status": "unavailable"},
            confidence=0.3,
        )

        # Phishing specialist identifies clear credential harvesting lure
        phishing_finding = SpecialistFinding(
            specialist="phishing_analyst",
            finding_id="phish-001",
            severity="high",
            summary="Credential theft page detected mimicking corporate HR payroll portal.",
            indicators=["new-payroll-corp.com"],
            details={
                "attack_type": "credential_phishing",
                "form_action": "/submit-credentials",
            },
            confidence=0.85,
        )

        findings = [threat_intel_finding, phishing_finding]
        normalized = normalize_findings(findings)

        correlated = correlate_findings(normalized)
        risk = compute_risk_score(correlated, normalized)

        # Overall risk must reflect the substantive phishing finding
        assert risk.risk_level == "high"
        assert risk.risk_score >= 50.0

    def test_no_action_recommended_plan_auto_skips_approval_gate(self):
        """A plan with only 'no_action_recommended' auto-skips approval as SKIPPED_NO_ACTIONS (no interrupt)."""
        finding = SpecialistFinding(
            specialist="phishing_analyst",
            finding_id="f-0",
            severity="low",
            summary="Routine notice",
            indicators=["intranet.company.local"],
            confidence=0.9,
        )
        correlated = correlate_findings([finding])
        risk = compute_risk_score(correlated, [finding])

        policy = _get_default_policy()
        proposed = ProposedResponsePlan(
            investigation_id="inv-low-001",
            actions=[
                ProposedAction(
                    action_type="no_action_recommended",
                    target_namespace="NONE",
                    targets=[],
                    rationale="Risk score is low; no threats found.",
                    priority="low",
                )
            ],
        )

        verdict = validate_plan(
            proposed=proposed,
            risk_assessment=risk,
            correlated_evidence=correlated,
            policy=policy,
        )

        plan, vr = stamp_plan(verdict)

        state = {
            "investigation_id": "inv-low-001",
            "response_plan": plan,
            "validation_result": vr,
            "risk_assessment": risk,
            "correlated_evidence": correlated,
        }

        # Gate 3 should auto-skip without raising GraphInterrupt
        result = approval_gate_node(state)
        decision = result.get("approval_decision")
        assert decision is not None
        assert decision.decision == "SKIPPED"
        assert "SKIPPED_NO_ACTIONS" in decision.denial_reasons
