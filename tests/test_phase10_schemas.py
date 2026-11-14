"""
Phase 10 Category 1: Schema & Data Integrity Tests (TS1 - TS8).

Locked Contract v1.6 §12.1:
- TS1: Valid instance construction with all required fields
- TS2: Reject extra fields (extra="forbid")
- TS3: Immutability check (frozen=True)
- TS4: Validate each of the 21 dedicated payload models
- TS5: Reject payload with invalid/missing fields, unrestricted dicts, or strings exceeding per-element bounds
- TS6: SafeErrorMetadata truncation, sanitization, and secret stripping
- TS7: Canonical hash recomputation matches stored event_hash
- TS8: Discriminated union rejects mismatched event_type and payload
"""
import pytest
from pydantic import ValidationError

from backend.app.audit.schemas import (
    ActionDispatchStartedPayload,
    ActionExecutedPayload,
    ActionFailedPayload,
    ActionVerificationMismatchPayload,
    ActionVerificationUnavailablePayload,
    ActionVerifiedPayload,
    ApprovalDeniedPayload,
    ApprovalGrantedPayload,
    ApprovalRejectedPayload,
    ApprovalRequestedPayload,
    ApprovalSkippedPayload,
    AuditEvent,
    AuditEventType,
    ExecutionAuthorizedPayload,
    ExecutionCompletedPayload,
    ExecutionDeniedPayload,
    ExecutionSkippedPayload,
    ExecutionStartedPayload,
    InvestigationStartedPayload,
    PlanBlockedPayload,
    PlanValidatedPayload,
    RiskAssessedPayload,
    SafeErrorMetadata,
    SecurityBoundaryErrorPayload,
)
from backend.app.policy.canonicalize import canonical_hash_excluding


def create_sample_payload(event_type: AuditEventType):
    """Helper returning a valid payload instance for each of the 21 event types."""
    safe_err = SafeErrorMetadata.sanitize("TestError", "ERR_CODE", "Something failed")

    payload_factories = {
        AuditEventType.INVESTIGATION_STARTED: lambda: InvestigationStartedPayload(
            trigger_type="alert",
            selected_specialists=["network", "iam"],
            priority="HIGH",
        ),
        AuditEventType.RISK_ASSESSED: lambda: RiskAssessedPayload(
            scoring_version="v1.0",
            risk_score=68.5,
            risk_level="MEDIUM",
            base_score=60.0,
            corroboration_boost=8.5,
            degraded=False,
            conflict_flag=False,
            findings_count=4,
        ),
        AuditEventType.PLAN_VALIDATED: lambda: PlanValidatedPayload(
            plan_id="plan-001",
            content_hash="sha256:1111111111111111111111111111111111111111111111111111111111111111",
            action_count=2,
            validation_status="VALID",
            policy_config_hash="sha256:2222222222222222222222222222222222222222222222222222222222222222",
        ),
        AuditEventType.PLAN_BLOCKED: lambda: PlanBlockedPayload(
            plan_id="plan-002",
            blocking_rules=["RULE_MAX_RISK_EXCEEDED"],
            action_count=1,
        ),
        AuditEventType.APPROVAL_REQUESTED: lambda: ApprovalRequestedPayload(
            plan_id="plan-003",
            content_hash="sha256:3333333333333333333333333333333333333333333333333333333333333333",
            risk_level="HIGH",
            risk_score=85.0,
            valid_until="2026-11-15T00:00:00Z",
        ),
        AuditEventType.APPROVAL_GRANTED: lambda: ApprovalGrantedPayload(
            plan_id="plan-004",
            content_hash="sha256:4444444444444444444444444444444444444444444444444444444444444444",
            approval_id="appr-001",
            reviewer_id_claim="secops-lead",
            reviewer_comment="Approved for immediate containment",
        ),
        AuditEventType.APPROVAL_REJECTED: lambda: ApprovalRejectedPayload(
            plan_id="plan-005",
            content_hash="sha256:5555555555555555555555555555555555555555555555555555555555555555",
            approval_id="appr-002",
            reviewer_id_claim="secops-lead",
            reason="Blast radius too large",
        ),
        AuditEventType.APPROVAL_DENIED: lambda: ApprovalDeniedPayload(
            plan_id="plan-006",
            content_hash="sha256:6666666666666666666666666666666666666666666666666666666666666666",
            denial_reasons=["PROD_LOCKDOWN_ACTIVE"],
        ),
        AuditEventType.APPROVAL_SKIPPED: lambda: ApprovalSkippedPayload(
            plan_id="plan-007",
            skip_reason="ZERO_ACTIONS",
        ),
        AuditEventType.EXECUTION_AUTHORIZED: lambda: ExecutionAuthorizedPayload(
            authorization_id="auth-001",
            approval_id="appr-003",
            plan_id="plan-008",
            content_hash="sha256:7777777777777777777777777777777777777777777777777777777777777777",
            authorized_actions_count=2,
        ),
        AuditEventType.EXECUTION_DENIED: lambda: ExecutionDeniedPayload(
            plan_id="plan-009",
            denial_reason="POLICY_REVALIDATION_FAILED",
        ),
        AuditEventType.EXECUTION_SKIPPED: lambda: ExecutionSkippedPayload(
            plan_id="plan-010",
            skip_reason="ZERO_ACTIONS",
        ),
        AuditEventType.EXECUTION_STARTED: lambda: ExecutionStartedPayload(
            execution_id="exec-001",
            authorization_id="auth-002",
            plan_id="plan-011",
            total_actions=2,
        ),
        AuditEventType.ACTION_DISPATCH_STARTED: lambda: ActionDispatchStartedPayload(
            action_index=0,
            attempt_index=0,
            action_type="BLOCK_IP",
            target_namespace="firewall",
            targets=["192.168.1.100"],
        ),
        AuditEventType.ACTION_EXECUTED: lambda: ActionExecutedPayload(
            action_index=0,
            attempt_index=0,
            action_type="BLOCK_IP",
            executor_success=True,
            target_system="palo_alto_fw",
            target_resource="rule-deny-192.168.1.100",
            execution_status_code="SUCCESS",
            details_summary="IP blocked successfully",
        ),
        AuditEventType.ACTION_FAILED: lambda: ActionFailedPayload(
            action_index=0,
            attempt_index=0,
            action_type="BLOCK_IP",
            error=safe_err,
        ),
        AuditEventType.ACTION_VERIFIED: lambda: ActionVerifiedPayload(
            action_index=0,
            attempt_index=0,
            action_type="BLOCK_IP",
            verified=True,
            observer_system="fw_observer",
            observed_resource="active_rules",
            observation_method="API_QUERY",
            details_summary="Rule verified active in table",
        ),
        AuditEventType.ACTION_VERIFICATION_MISMATCH: lambda: ActionVerificationMismatchPayload(
            action_index=0,
            attempt_index=0,
            action_type="BLOCK_IP",
            executor_claimed=True,
            observer_found=False,
            target_identifier="192.168.1.100",
            details_summary="Observer found IP still allowed",
        ),
        AuditEventType.ACTION_VERIFICATION_UNAVAILABLE: lambda: ActionVerificationUnavailablePayload(
            action_index=0,
            attempt_index=0,
            action_type="BLOCK_IP",
            error=safe_err,
        ),
        AuditEventType.EXECUTION_COMPLETED: lambda: ExecutionCompletedPayload(
            execution_id="exec-002",
            authorization_id="auth-003",
            decision="EXECUTED",
            verified_count=2,
            total_actions=2,
            execution_hash="sha256:8888888888888888888888888888888888888888888888888888888888888888",
        ),
        AuditEventType.SECURITY_BOUNDARY_ERROR: lambda: SecurityBoundaryErrorPayload(
            component="execution_engine",
            boundary_name="target_dispatch",
            attempt_index=0,
            error=safe_err,
        ),
    }

    return payload_factories[event_type]()


# ── TS1: Valid Instance Construction ─────────────────────────────────


def test_ts1_valid_audit_event_construction():
    payload = create_sample_payload(AuditEventType.INVESTIGATION_STARTED)
    event_dict = {
        "event_id": "00000000-0000-0000-0000-000000000001",
        "sequence_number": 0,
        "idempotency_key": "inv-start:sha256:dummy",
        "event_type": AuditEventType.INVESTIGATION_STARTED,
        "timestamp": "2026-11-14T12:00:00Z",
        "investigation_id": "inv-100",
        "component": "supervisor",
        "actor": "supervisor_agent",
        "actor_type": "system_component",
        "outcome": "SUCCESS",
        "outcome_detail": "Investigation initialized",
        "payload": payload,
        "event_hash": "sha256:dummyhash",
        "previous_event_hash": "sha256:genesis",
        "schema_version": "10.0",
    }
    event = AuditEvent.model_validate(event_dict)
    assert event.event_id == "00000000-0000-0000-0000-000000000001"
    assert event.sequence_number == 0
    assert event.event_type == AuditEventType.INVESTIGATION_STARTED
    assert event.payload.trigger_type == "alert"


# ── TS2: Reject Extra Fields (extra="forbid") ────────────────────────


def test_ts2_reject_extra_fields():
    payload = create_sample_payload(AuditEventType.INVESTIGATION_STARTED)
    event_dict = {
        "event_id": "00000000-0000-0000-0000-000000000002",
        "sequence_number": 1,
        "idempotency_key": "inv-start:sha256:dummy2",
        "event_type": AuditEventType.INVESTIGATION_STARTED,
        "timestamp": "2026-11-14T12:00:00Z",
        "investigation_id": "inv-100",
        "component": "supervisor",
        "actor": "supervisor_agent",
        "actor_type": "system_component",
        "outcome": "SUCCESS",
        "payload": payload,
        "event_hash": "sha256:dummyhash",
        "previous_event_hash": "sha256:genesis",
        "schema_version": "10.0",
        "forbidden_extra_field": "disallowed",
    }
    with pytest.raises(ValidationError):
        AuditEvent.model_validate(event_dict)


# ── TS3: Immutability Check (frozen=True) ────────────────────────────


def test_ts3_immutability():
    payload = create_sample_payload(AuditEventType.INVESTIGATION_STARTED)
    event = AuditEvent(
        event_id="00000000-0000-0000-0000-000000000003",
        sequence_number=0,
        idempotency_key="inv-start:sha256:dummy3",
        event_type=AuditEventType.INVESTIGATION_STARTED,
        timestamp="2026-11-14T12:00:00Z",
        investigation_id="inv-100",
        component="supervisor",
        actor="supervisor_agent",
        actor_type="system_component",
        outcome="SUCCESS",
        payload=payload,
        event_hash="sha256:dummyhash",
        previous_event_hash="sha256:genesis",
    )
    with pytest.raises(ValidationError):
        event.sequence_number = 5  # type: ignore

    with pytest.raises(ValidationError):
        payload.trigger_type = "modified"  # type: ignore


# ── TS4: Validate Each of the 21 Dedicated Payload Models ────────────


def test_ts4_all_21_payload_models():
    assert len(AuditEventType) == 21

    for event_type in AuditEventType:
        payload = create_sample_payload(event_type)
        assert payload.event_type == event_type

        # Verify that each payload constructs a valid AuditEvent
        event = AuditEvent(
            event_id=f"00000000-0000-0000-0000-{len(event_type.value):012d}",
            sequence_number=0,
            idempotency_key=f"test:{event_type.value}",
            event_type=event_type,
            timestamp="2026-11-14T12:00:00Z",
            investigation_id="inv-test",
            component="test_component",
            actor="test_actor",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=payload,
            event_hash="sha256:hash",
            previous_event_hash="sha256:genesis",
        )
        assert event.event_type == event_type
        assert event.payload.event_type == event_type


# ── TS5: Reject Payloads with Invalid / Out-of-Bound Fields ──────────


def test_ts5_payload_bounds_and_invalid_fields():
    # 1. Specialist string exceeding 32 chars
    with pytest.raises(ValidationError):
        InvestigationStartedPayload(
            trigger_type="alert",
            selected_specialists=["a" * 33],
            priority="HIGH",
        )

    # 2. Specialist list exceeding 10 items
    with pytest.raises(ValidationError):
        InvestigationStartedPayload(
            trigger_type="alert",
            selected_specialists=["specialist"] * 11,
            priority="HIGH",
        )

    # 3. Target exceeding 256 chars
    with pytest.raises(ValidationError):
        ActionDispatchStartedPayload(
            action_index=0,
            attempt_index=0,
            action_type="BLOCK_IP",
            target_namespace="firewall",
            targets=["t" * 257],
        )

    # 4. Risk score out of bounds
    with pytest.raises(ValidationError):
        RiskAssessedPayload(
            risk_score=105.0,  # ge=0, le=100
            risk_level="HIGH",
            base_score=100.0,
            corroboration_boost=5.0,
            degraded=False,
            conflict_flag=False,
            findings_count=1,
        )


# ── TS6: SafeErrorMetadata Sanitization & Secret Stripping ───────────


def test_ts6_safe_error_metadata_sanitization():
    raw_message = (
        "Authorization failed with Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.token "
        "and api_key=secret_123456789. "
        "Failed at /Users/taneesh/secret/config.json\n"
        "Traceback (most recent call last):\n"
        "  File '/Users/taneesh/app.py', line 42, in <module>\n"
    )
    safe = SafeErrorMetadata.sanitize(
        error_type="AuthFailureException",
        error_code="AUTH_001",
        message=raw_message,
    )
    assert safe.error_type == "AuthFailureException"
    assert safe.error_code == "AUTH_001"
    assert "Bearer" not in safe.sanitized_message
    assert "[REDACTED_BEARER]" in safe.sanitized_message
    assert "secret_123456789" not in safe.sanitized_message
    assert "[REDACTED_SECRET]" in safe.sanitized_message
    assert "/Users/taneesh" not in safe.sanitized_message
    assert "[REDACTED_PATH]" in safe.sanitized_message
    assert "Traceback" not in safe.sanitized_message
    assert len(safe.sanitized_message) <= 256

    # Test extreme message length truncation
    long_msg = "error " * 100
    safe_long = SafeErrorMetadata.sanitize("Err", "E", long_msg)
    assert len(safe_long.sanitized_message) <= 256


# ── TS7: Canonical Hash Recomputation Matches event_hash ─────────────


def test_ts7_canonical_hash_recomputation():
    payload = create_sample_payload(AuditEventType.PLAN_VALIDATED)
    event_dict = {
        "event_id": "00000000-0000-0000-0000-000000000007",
        "sequence_number": 0,
        "idempotency_key": "plan-val:sha256:plan001",
        "event_type": AuditEventType.PLAN_VALIDATED.value,
        "timestamp": "2026-11-14T12:00:00Z",
        "investigation_id": "inv-001",
        "component": "response_planner",
        "plan_id": "plan-001",
        "approval_id": None,
        "authorization_id": None,
        "execution_id": None,
        "actor": "response_planner",
        "actor_type": "system_component",
        "outcome": "SUCCESS",
        "outcome_detail": "Plan policy validated",
        "payload": payload.model_dump(),
        "previous_event_hash": "sha256:genesis",
        "schema_version": "10.0",
    }
    computed_hash = canonical_hash_excluding(event_dict, {"event_hash"})
    event_dict["event_hash"] = computed_hash

    event = AuditEvent.model_validate(event_dict)
    recomputed = canonical_hash_excluding(event.model_dump(), {"event_hash"})
    assert recomputed == event.event_hash


# ── TS8: Discriminated Union Rejects Mismatched Payload Type ─────────


def test_ts8_discriminated_union_mismatch_rejection():
    # Attempt to pair PLAN_BLOCKED event_type with INVESTIGATION_STARTED payload
    inv_payload = create_sample_payload(AuditEventType.INVESTIGATION_STARTED)

    with pytest.raises(ValidationError) as exc_info:
        AuditEvent(
            event_id="00000000-0000-0000-0000-000000000008",
            sequence_number=0,
            idempotency_key="mismatch:test",
            event_type=AuditEventType.PLAN_BLOCKED,  # Contradicts payload.event_type
            timestamp="2026-11-14T12:00:00Z",
            investigation_id="inv-001",
            component="response_planner",
            actor="planner",
            actor_type="system_component",
            outcome="FAILURE",
            payload=inv_payload,
            event_hash="sha256:dummy",
            previous_event_hash="sha256:genesis",
        )
    assert "does not match" in str(exc_info.value)
