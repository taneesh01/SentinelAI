"""
Deterministic regression tests for Phase 13.2: False-Positive Scoring & Telemetry Review.

Enforces:
- Legitimate internal payroll email is not automatically HIGH because its hostname cannot be resolved.
- Original phishing sample remains HIGH based on confirmed malicious indicators.
- .invalid NXDOMAIN is recognized as expected RFC 2606/6761 test-domain behaviour.
- Missing threat intelligence information is represented as unknown/unavailable, not malicious.
- Conflicting specialist findings are handled transparently.
- Genuine malicious domain with independent supporting evidence remains detectable.
- Uncertain findings do not trigger autonomous containment.
- url_analyzer performs structural analysis on unresolvable hostnames without false SSRF blocks.

All tests are pure, deterministic, and require zero LLM inference.
"""
from __future__ import annotations

from unittest.mock import patch
import pytest

from backend.app.policy.canonicalize import canonical_hash
from backend.app.policy.schemas import PolicyConfig
from backend.app.policy.validator import validate_plan
from backend.app.response.schemas import ProposedAction, ProposedResponsePlan
from backend.app.risk.engine import (
    compute_risk_score,
    correlate_findings,
    normalize_findings,
)
from backend.app.state.schemas import SpecialistFinding
from backend.app.tools.dns_ssl_inspector import inspect_dns_ssl
from backend.app.tools.header_auditor import audit_http_headers
from backend.app.tools.schemas import ToolStatus
from backend.app.tools.url_analyzer import analyze_url


def _make_finding(
    specialist: str,
    severity: str = "info",
    confidence: float = 1.0,
    summary: str = "Test finding",
    indicators: list[str] | None = None,
    details: dict | None = None,
) -> SpecialistFinding:
    return SpecialistFinding(
        specialist=specialist,  # type: ignore[arg-type]
        finding_id=f"test-{specialist}-001",
        severity=severity,  # type: ignore[arg-type]
        summary=summary,
        indicators=indicators or [],
        details=details or {},
        confidence=confidence,
    )


def _make_policy() -> PolicyConfig:
    data = {
        "policy_version": "dev-1.0",
        "allow_endpoint_isolation": False,
        "allow_credential_reset": True,
        "allow_indicator_block": True,
        "max_actions_per_plan": 10,
        "max_targets_per_action": 25,
        "max_total_entities": 50,
        "protected_indicators": [],
        "risk_overrides": {},
    }
    return PolicyConfig(content_hash=canonical_hash(data), **data)


class TestPhase132FalsePositiveScoring:
    """Deterministic regression suite for Phase 13.2 false-positive handling."""

    def test_legitimate_payroll_control_not_automatically_high_on_unresolvable_local_domain(self):
        """Legitimate internal payroll notice must NOT be scored HIGH due to unresolvable .local domain."""
        raw_payload = {
            "sender": "payroll-notifications@company.local",
            "recipient": "finance-analyst@company.local",
            "subject": "Internal Notice: Routine November Paystub Available on Portal",
            "urls": ["https://intranet.company.local/payroll/paystub?period=2026-11"],
            "body": (
                "Hello finance-analyst@company.local, your routine monthly payroll statement has been issued. "
                "You can view your standard earnings statement directly on the company internal intranet "
                "at https://intranet.company.local/payroll/paystub?period=2026-11. No action is required."
            ),
        }

        # Simulating specialists that flagged DNS failure / missing headers as HIGH
        raw_findings = [
            _make_finding(
                "phishing_analyst",
                severity="high",
                confidence=0.8,
                summary="Suspicious URL and HTTP headers indicate potential phishing attempt on internal host",
                indicators=[
                    "https://intranet.company.local/payroll/paystub?period=2026-11",
                    "intranet.company.local",
                ],
                details={"http_error": "DNS resolution failed on hop 0"},
            ),
            _make_finding(
                "threat_intel",
                severity="low",
                confidence=0.4,
                summary="The DNS resolution for domain 'intranet.company.local' failed with nodename nor servname provided",
                indicators=["intranet.company.local"],
                details={"dns_error": "nodename nor servname provided, or not known"},
            ),
        ]

        normalized = normalize_findings(raw_findings, raw_payload)
        phish_finding = next(f for f in normalized if f.specialist == "phishing_analyst")

        # Must be calibrated to low because unavailable evidence on .local without attack signals
        assert phish_finding.severity == "low"
        assert phish_finding.details.get("calibration_applied") == "calibrated_unavailable_evidence_to_low"
        assert phish_finding.details.get("evidence_status") == "unavailable"

        evidence = correlate_findings(normalized)
        risk = compute_risk_score(evidence, normalized)

        # Risk level must be LOW, not HIGH
        assert risk.risk_level == "low"
        assert risk.risk_score < 20.0

    def test_original_phishing_sample_remains_high(self):
        """Original payroll phishing sample must remain HIGH based on credential harvesting and urgency."""
        raw_payload = {
            "sender": "payroll-security@example.invalid",
            "recipient": "finance-analyst@company.local",
            "subject": "Urgent: Verify Your Corporate Payroll Account",
            "urls": ["https://payroll-login.example.invalid/verify?case=DEMO-001"],
            "body": "Urgent action required: verify your corporate payroll account immediately.",
        }

        raw_findings = [
            _make_finding(
                "phishing_analyst",
                severity="high",
                confidence=0.85,
                summary="Deceptive credential harvesting attempt mimicking corporate payroll security",
                indicators=[
                    "https://payroll-login.example.invalid/verify?case=DEMO-001",
                    "payroll-login.example.invalid",
                ],
                details={"credential_harvesting": True, "urgency": True},
            ),
            _make_finding(
                "threat_intel",
                severity="high",
                confidence=0.8,
                summary="Suspicious unverified domain impersonating corporate payroll security infrastructure",
                indicators=["payroll-login.example.invalid"],
                details={"reputation": "suspicious"},
            ),
        ]

        normalized = normalize_findings(raw_findings, raw_payload)
        phish_finding = next(f for f in normalized if f.specialist == "phishing_analyst")

        # Must NOT be downgraded: positive phishing signals (credential harvesting + urgency) present
        assert phish_finding.severity == "high"

        evidence = correlate_findings(normalized)
        risk = compute_risk_score(evidence, normalized)

        # Risk level must remain HIGH
        assert risk.risk_level == "high"
        assert risk.risk_score >= 50.0

    def test_invalid_nxdomain_recognized_as_expected_test_domain(self):
        """Non-resolution of .invalid domain is recognized as standard RFC 2606/6761 test behavior."""
        result = inspect_dns_ssl("test-service.invalid")
        assert result.status == ToolStatus.DNS_ERROR
        assert "RFC 2606/6761" in (result.error_message or "")
        assert "expected test behavior" in (result.error_message or "")

        header_res = audit_http_headers("https://test-service.invalid/login")
        assert header_res.status == ToolStatus.DNS_ERROR
        assert "RFC 2606/6761" in (header_res.error_message or "")

    def test_missing_threat_intel_represented_as_unknown(self):
        """Missing threat-intelligence records must be treated as unavailable/unknown evidence."""
        raw_payload = {
            "sender": "internal-system@company.local",
            "subject": "System status update",
            "urls": ["https://status.company.local/"],
        }
        findings = [
            _make_finding(
                "threat_intel",
                severity="high",
                confidence=0.7,
                summary="DNS resolution failed for status.company.local: no threat intelligence records found",
                indicators=["status.company.local"],
                details={"dns_error": "could not be resolved"},
            )
        ]

        normalized = normalize_findings(findings, raw_payload)
        assert normalized[0].severity == "low"
        assert normalized[0].details.get("evidence_status") == "unavailable"

    def test_conflicting_specialist_findings_handled_transparently(self):
        """Specialist severity conflicts are transparently surfaced in evidence and risk assessment."""
        findings = [
            _make_finding(
                "phishing_analyst",
                severity="high",
                confidence=0.8,
                indicators=["example.org"],
            ),
            _make_finding(
                "threat_intel",
                severity="low",
                confidence=0.5,
                indicators=["example.org"],
            ),
        ]

        evidence = correlate_findings(findings)
        risk = compute_risk_score(evidence, findings)

        assert evidence.conflicts[0].is_conflict is True
        assert risk.conflict_flag is True
        assert any("[CONFLICT]" in factor for factor in risk.contributing_factors)

    def test_genuine_malicious_domain_with_supporting_evidence_remains_detectable(self):
        """Malicious domain with credential harvesting indicators remains detectable even if DNS fails."""
        raw_payload = {
            "sender": "attacker@suspicious-mail.org",
            "subject": "Urgent: Your account is suspended - click to verify",
            "urls": ["https://malicious-takedown.org/signin?token=compromised123"],
        }
        findings = [
            _make_finding(
                "phishing_analyst",
                severity="high",
                confidence=0.9,
                summary="Credential harvest portal targeting corporate accounts with token theft",
                indicators=["https://malicious-takedown.org/signin?token=compromised123"],
            )
        ]

        normalized = normalize_findings(findings, raw_payload)
        assert normalized[0].severity == "high"

        evidence = correlate_findings(normalized)
        risk = compute_risk_score(evidence, normalized)
        assert risk.risk_level == "high"

    def test_uncertain_findings_do_not_trigger_autonomous_containment(self):
        """Low risk or conflicted indicators must not permit autonomous containment actions."""
        policy = _make_policy()

        # Low risk assessment
        from backend.app.risk.schemas import RiskAssessment
        low_risk = RiskAssessment(
            risk_score=15.0,
            risk_level="low",
            base_score=15.0,
            corroboration_boost=0.0,
            contributing_factors=[],
            conflict_flag=False,
            degraded=False,
            scoring_version="1.0",
        )

        # Propose consequential actions under low risk
        proposed = ProposedResponsePlan(
            investigation_id="inv-low-risk-test",
            actions=[
                ProposedAction(
                    action_type="recommend_indicator_block",
                    target_namespace="INDICATOR",
                    targets=["malicious.invalid"],
                    indicator_type="FQDN",
                    rationale="Block indicator as preventive measure",
                    priority="high",
                )
            ],
        )

        evidence = correlate_findings([])
        verdict = validate_plan(
            proposed=proposed,
            risk_assessment=low_risk,
            correlated_evidence=evidence,
            policy=policy,
        )

        # Consequential action must be BLOCKED for low risk
        assert verdict.overall_decision == "BLOCKED"
        assert "RISK_LEVEL_NOT_PERMITTED" in verdict.action_verdicts[0].blocking_rule_ids

    def test_url_analyzer_structural_analysis_succeeds_on_unresolved_domain(self):
        """url_analyzer performs lexical analysis on unresolvable hostnames without false SSRF block."""
        url = "https://intranet.company.local/payroll/paystub?period=2026-11"
        res = analyze_url(url)

        # Must succeed and provide structural metrics
        assert res.status == ToolStatus.SUCCESS
        assert res.data["scheme"] == "https"
        assert res.data["hostname"] == "intranet.company.local"
        assert res.data["path"] == "/payroll/paystub"
        assert res.data["query"] == "period=2026-11"
        assert res.data["dns_status"] == "unresolved"

        # Conversely, direct loopback IP literal must remain strictly blocked as SSRF
        loopback_res = analyze_url("http://127.0.0.1/admin")
        assert loopback_res.status == ToolStatus.BLOCKED_SSRF
