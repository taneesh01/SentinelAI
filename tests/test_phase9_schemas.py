"""
Phase 9 schema unit tests — Slice 1.

Covers: ExecutionAuthorization, ActionExecutionResult, ExecutionResult.

Test areas:
  - Schema construction with valid data
  - extra="forbid" rejects unknown fields
  - frozen=True prevents mutation
  - Literal/status validation
  - Required-field validation
  - Default values
  - Canonical hashing behavior
  - execution_hash semantics (excludes execution_hash itself)
  - Deterministic hashing
  - Schema version defaults

No LLM, no network.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from backend.app.execution.schemas import (
    ActionExecutionResult,
    ExecutionAuthorization,
    ExecutionResult,
)
from backend.app.policy.canonicalize import canonical_hash, canonical_hash_excluding


# ── Fixture helpers ──────────────────────────────────────────────────


def _make_auth(**overrides) -> ExecutionAuthorization:
    """Build a valid ExecutionAuthorization with sensible defaults."""
    data = {
        "authorization_id": "auth-uuid-1",
        "approval_id": "approval-uuid-1",
        "plan_id": "plan-uuid-1",
        "content_hash": "sha256:abc123",
        "investigation_id": "inv-1",
        "consumed_at": "2026-01-01T00:00:00+00:00",
        "authorized_actions_count": 2,
    }
    data.update(overrides)
    return ExecutionAuthorization(**data)


def _make_action_result(**overrides) -> ActionExecutionResult:
    """Build a valid ActionExecutionResult with sensible defaults."""
    data = {
        "action_index": 0,
        "action_type": "notify_analyst",
        "status": "EXECUTED_VERIFIED",
    }
    data.update(overrides)
    return ActionExecutionResult(**data)


def _make_execution_result(**overrides) -> ExecutionResult:
    """Build a valid ExecutionResult with sensible defaults."""
    data = {
        "execution_id": "exec-uuid-1",
        "authorization_id": "auth-uuid-1",
        "approval_id": "approval-uuid-1",
        "plan_id": "plan-uuid-1",
        "content_hash": "sha256:abc123",
        "investigation_id": "inv-1",
        "decision": "EXECUTED",
        "executed_at": "2026-01-01T00:00:00+00:00",
        "completed_at": "2026-01-01T00:00:01+00:00",
        "execution_hash": "sha256:placeholder",
    }
    data.update(overrides)
    return ExecutionResult(**data)


# ═══════════════════════════════════════════════════════════════════════
# ExecutionAuthorization Tests
# ═══════════════════════════════════════════════════════════════════════


class TestExecutionAuthorization:
    """§4.1 — ExecutionAuthorization schema."""

    def test_construction_valid(self):
        auth = _make_auth()
        assert auth.authorization_id == "auth-uuid-1"
        assert auth.approval_id == "approval-uuid-1"
        assert auth.plan_id == "plan-uuid-1"
        assert auth.content_hash == "sha256:abc123"
        assert auth.investigation_id == "inv-1"
        assert auth.consumed_at == "2026-01-01T00:00:00+00:00"
        assert auth.authorized_actions_count == 2
        assert auth.schema_version == "9.0"

    def test_schema_version_default(self):
        auth = _make_auth()
        assert auth.schema_version == "9.0"

    def test_schema_version_override(self):
        auth = _make_auth(schema_version="9.1")
        assert auth.schema_version == "9.1"

    def test_extra_forbid_rejects_unknown_field(self):
        with pytest.raises(ValidationError, match="extra_forbidden"):
            _make_auth(unexpected_field="sneaky")

    def test_frozen_prevents_mutation(self):
        auth = _make_auth()
        with pytest.raises(ValidationError):
            auth.authorization_id = "mutated"

    def test_required_fields(self):
        """All fields except schema_version are required."""
        required = [
            "authorization_id",
            "approval_id",
            "plan_id",
            "content_hash",
            "investigation_id",
            "consumed_at",
            "authorized_actions_count",
        ]
        for field in required:
            data = {
                "authorization_id": "a",
                "approval_id": "a",
                "plan_id": "a",
                "content_hash": "a",
                "investigation_id": "a",
                "consumed_at": "a",
                "authorized_actions_count": 1,
            }
            del data[field]
            with pytest.raises(ValidationError):
                ExecutionAuthorization(**data)

    def test_authorized_actions_count_must_be_int(self):
        with pytest.raises(ValidationError):
            _make_auth(authorized_actions_count="not_int")

    def test_canonical_hash_deterministic(self):
        auth1 = _make_auth()
        auth2 = _make_auth()
        assert canonical_hash(auth1) == canonical_hash(auth2)

    def test_canonical_hash_differs_on_field_change(self):
        auth1 = _make_auth(authorization_id="id-1")
        auth2 = _make_auth(authorization_id="id-2")
        assert canonical_hash(auth1) != canonical_hash(auth2)


# ═══════════════════════════════════════════════════════════════════════
# ActionExecutionResult Tests
# ═══════════════════════════════════════════════════════════════════════


class TestActionExecutionResult:
    """§4.2 — ActionExecutionResult schema."""

    def test_construction_valid(self):
        r = _make_action_result()
        assert r.action_index == 0
        assert r.action_type == "notify_analyst"
        assert r.status == "EXECUTED_VERIFIED"
        assert r.executor_result is None
        assert r.verification_result is None
        assert r.error is None

    def test_all_valid_statuses(self):
        for status in [
            "EXECUTED_VERIFIED",
            "FAILED",
            "VERIFICATION_MISMATCH",
            "VERIFICATION_UNAVAILABLE",
            "NOT_ATTEMPTED",
        ]:
            r = _make_action_result(status=status)
            assert r.status == status

    def test_invalid_status_rejected(self):
        with pytest.raises(ValidationError, match="literal_error"):
            _make_action_result(status="EXECUTED_UNVERIFIED")

    def test_invalid_status_executed_denied(self):
        """EXECUTION_DENIED is not a valid action-level status."""
        with pytest.raises(ValidationError, match="literal_error"):
            _make_action_result(status="EXECUTION_DENIED")

    def test_extra_forbid_rejects_unknown_field(self):
        with pytest.raises(ValidationError, match="extra_forbidden"):
            _make_action_result(rogue="value")

    def test_frozen_prevents_mutation(self):
        r = _make_action_result()
        with pytest.raises(ValidationError):
            r.status = "FAILED"

    def test_required_fields(self):
        with pytest.raises(ValidationError):
            ActionExecutionResult(action_index=0, action_type="x")
        with pytest.raises(ValidationError):
            ActionExecutionResult(action_index=0, status="FAILED")
        with pytest.raises(ValidationError):
            ActionExecutionResult(action_type="x", status="FAILED")

    def test_optional_fields_default_none(self):
        r = _make_action_result()
        assert r.executor_result is None
        assert r.verification_result is None
        assert r.error is None

    def test_optional_fields_populated(self):
        r = _make_action_result(
            executor_result={"success": True, "detail": "blocked"},
            verification_result={"verified": True, "state": "active"},
            error="some error",
        )
        assert r.executor_result == {"success": True, "detail": "blocked"}
        assert r.verification_result == {"verified": True, "state": "active"}
        assert r.error == "some error"

    def test_canonical_hash_deterministic(self):
        r1 = _make_action_result()
        r2 = _make_action_result()
        assert canonical_hash(r1) == canonical_hash(r2)

    def test_canonical_hash_differs_on_status_change(self):
        r1 = _make_action_result(status="EXECUTED_VERIFIED")
        r2 = _make_action_result(status="FAILED")
        assert canonical_hash(r1) != canonical_hash(r2)


# ═══════════════════════════════════════════════════════════════════════
# ExecutionResult Tests
# ═══════════════════════════════════════════════════════════════════════


class TestExecutionResult:
    """§4.3 — ExecutionResult schema."""

    def test_construction_valid(self):
        r = _make_execution_result()
        assert r.execution_id == "exec-uuid-1"
        assert r.authorization_id == "auth-uuid-1"
        assert r.approval_id == "approval-uuid-1"
        assert r.plan_id == "plan-uuid-1"
        assert r.content_hash == "sha256:abc123"
        assert r.investigation_id == "inv-1"
        assert r.decision == "EXECUTED"
        assert r.denial_reason == ""
        assert r.action_results == []
        assert r.executed_at == "2026-01-01T00:00:00+00:00"
        assert r.completed_at == "2026-01-01T00:00:01+00:00"
        assert r.schema_version == "9.0"

    def test_schema_version_default(self):
        r = _make_execution_result()
        assert r.schema_version == "9.0"

    def test_all_valid_decisions(self):
        for decision in [
            "EXECUTED",
            "PARTIALLY_EXECUTED",
            "EXECUTION_FAILED",
            "EXECUTION_DENIED",
            "EXECUTION_SKIPPED",
        ]:
            r = _make_execution_result(decision=decision)
            assert r.decision == decision

    def test_invalid_decision_rejected(self):
        with pytest.raises(ValidationError, match="literal_error"):
            _make_execution_result(decision="APPROVED")

    def test_invalid_decision_success(self):
        with pytest.raises(ValidationError, match="literal_error"):
            _make_execution_result(decision="SUCCESS")

    def test_extra_forbid_rejects_unknown_field(self):
        with pytest.raises(ValidationError, match="extra_forbidden"):
            _make_execution_result(bonus="nope")

    def test_frozen_prevents_mutation(self):
        r = _make_execution_result()
        with pytest.raises(ValidationError):
            r.decision = "EXECUTION_FAILED"

    def test_frozen_prevents_execution_id_mutation(self):
        r = _make_execution_result()
        with pytest.raises(ValidationError):
            r.execution_id = "tampered"

    def test_required_fields(self):
        """Verify all required fields are enforced."""
        required = [
            "execution_id",
            "authorization_id",
            "approval_id",
            "plan_id",
            "content_hash",
            "investigation_id",
            "decision",
            "executed_at",
            "completed_at",
            "execution_hash",
        ]
        for field in required:
            data = {
                "execution_id": "e",
                "authorization_id": "a",
                "approval_id": "a",
                "plan_id": "p",
                "content_hash": "c",
                "investigation_id": "i",
                "decision": "EXECUTED",
                "executed_at": "t",
                "completed_at": "t",
                "execution_hash": "h",
            }
            del data[field]
            with pytest.raises(ValidationError):
                ExecutionResult(**data)

    def test_default_denial_reason(self):
        r = _make_execution_result()
        assert r.denial_reason == ""

    def test_default_action_results(self):
        r = _make_execution_result()
        assert r.action_results == []

    def test_with_action_results(self):
        ar1 = _make_action_result(action_index=0, status="EXECUTED_VERIFIED")
        ar2 = _make_action_result(
            action_index=1,
            action_type="recommend_indicator_block",
            status="FAILED",
            error="connection refused",
        )
        r = _make_execution_result(
            decision="PARTIALLY_EXECUTED",
            action_results=[ar1, ar2],
        )
        assert len(r.action_results) == 2
        assert r.action_results[0].status == "EXECUTED_VERIFIED"
        assert r.action_results[1].status == "FAILED"
        assert r.action_results[1].error == "connection refused"

    def test_denied_with_reason(self):
        r = _make_execution_result(
            decision="EXECUTION_DENIED",
            denial_reason="APPROVAL_ALREADY_CONSUMED",
        )
        assert r.decision == "EXECUTION_DENIED"
        assert r.denial_reason == "APPROVAL_ALREADY_CONSUMED"

    def test_skipped_with_reason(self):
        r = _make_execution_result(
            decision="EXECUTION_SKIPPED",
            denial_reason="NOT_APPROVED",
        )
        assert r.decision == "EXECUTION_SKIPPED"
        assert r.denial_reason == "NOT_APPROVED"

    def test_failed_with_reason(self):
        r = _make_execution_result(
            decision="EXECUTION_FAILED",
            denial_reason="AUTHORIZATION_PLAN_HASH_MISMATCH",
        )
        assert r.decision == "EXECUTION_FAILED"
        assert r.denial_reason == "AUTHORIZATION_PLAN_HASH_MISMATCH"


# ═══════════════════════════════════════════════════════════════════════
# Execution Hash Tests (execution_hash semantics)
# ═══════════════════════════════════════════════════════════════════════


class TestExecutionHashSemantics:
    """execution_hash covers all fields except itself."""

    def _compute_execution_hash(self, result: ExecutionResult) -> str:
        """Recompute execution_hash using canonical_hash_excluding."""
        return canonical_hash_excluding(
            result.model_dump(), {"execution_hash"}
        )

    def test_execution_hash_recomputable(self):
        """execution_hash can be recomputed by hashing all fields except execution_hash."""
        # Build a record with a known hash
        data = {
            "execution_id": "exec-uuid-1",
            "authorization_id": "auth-uuid-1",
            "approval_id": "approval-uuid-1",
            "plan_id": "plan-uuid-1",
            "content_hash": "sha256:abc123",
            "investigation_id": "inv-1",
            "decision": "EXECUTED",
            "denial_reason": "",
            "action_results": [],
            "executed_at": "2026-01-01T00:00:00+00:00",
            "completed_at": "2026-01-01T00:00:01+00:00",
            "schema_version": "9.0",
        }
        # Compute the hash first
        expected_hash = canonical_hash_excluding(data, {"execution_hash"})
        data["execution_hash"] = expected_hash

        result = ExecutionResult(**data)
        recomputed = self._compute_execution_hash(result)
        assert result.execution_hash == recomputed

    def test_execution_hash_deterministic(self):
        """Same data → same execution_hash."""
        data = {
            "execution_id": "exec-uuid-1",
            "authorization_id": "auth-uuid-1",
            "approval_id": "approval-uuid-1",
            "plan_id": "plan-uuid-1",
            "content_hash": "sha256:abc123",
            "investigation_id": "inv-1",
            "decision": "EXECUTED",
            "executed_at": "2026-01-01T00:00:00+00:00",
            "completed_at": "2026-01-01T00:00:01+00:00",
        }
        hash1 = canonical_hash_excluding(data, {"execution_hash"})
        hash2 = canonical_hash_excluding(data, {"execution_hash"})
        assert hash1 == hash2

    def test_execution_hash_changes_on_decision_change(self):
        """Different decisions → different execution_hash."""
        base = {
            "execution_id": "exec-uuid-1",
            "authorization_id": "auth-uuid-1",
            "approval_id": "approval-uuid-1",
            "plan_id": "plan-uuid-1",
            "content_hash": "sha256:abc123",
            "investigation_id": "inv-1",
            "executed_at": "2026-01-01T00:00:00+00:00",
            "completed_at": "2026-01-01T00:00:01+00:00",
        }
        h1 = canonical_hash_excluding({**base, "decision": "EXECUTED"}, {"execution_hash"})
        h2 = canonical_hash_excluding(
            {**base, "decision": "EXECUTION_DENIED"}, {"execution_hash"}
        )
        assert h1 != h2

    def test_execution_hash_changes_on_action_results(self):
        """Adding action results changes execution_hash."""
        base = {
            "execution_id": "exec-uuid-1",
            "authorization_id": "auth-uuid-1",
            "approval_id": "approval-uuid-1",
            "plan_id": "plan-uuid-1",
            "content_hash": "sha256:abc123",
            "investigation_id": "inv-1",
            "decision": "EXECUTED",
            "executed_at": "2026-01-01T00:00:00+00:00",
            "completed_at": "2026-01-01T00:00:01+00:00",
            "action_results": [],
        }
        h_empty = canonical_hash_excluding(base, {"execution_hash"})

        ar = _make_action_result().model_dump()
        base_with_results = {**base, "action_results": [ar]}
        h_with = canonical_hash_excluding(base_with_results, {"execution_hash"})
        assert h_empty != h_with

    def test_execution_hash_excludes_only_self(self):
        """execution_hash value does NOT affect the recomputed hash."""
        # Include all fields (with defaults) so dict matches model_dump()
        data = {
            "execution_id": "exec-uuid-1",
            "authorization_id": "auth-uuid-1",
            "approval_id": "approval-uuid-1",
            "plan_id": "plan-uuid-1",
            "content_hash": "sha256:abc123",
            "investigation_id": "inv-1",
            "decision": "EXECUTED",
            "denial_reason": "",
            "action_results": [],
            "executed_at": "2026-01-01T00:00:00+00:00",
            "completed_at": "2026-01-01T00:00:01+00:00",
            "schema_version": "9.0",
        }
        correct_hash = canonical_hash_excluding(data, {"execution_hash"})

        # Build two ExecutionResults with different execution_hash values
        r1 = ExecutionResult(**data, execution_hash=correct_hash)
        r2 = ExecutionResult(**data, execution_hash="sha256:wrong")

        # Both should produce the same recomputed hash
        h1 = self._compute_execution_hash(r1)
        h2 = self._compute_execution_hash(r2)
        assert h1 == h2 == correct_hash

    def test_execution_hash_includes_denial_reason(self):
        """denial_reason is included in hash computation."""
        base = {
            "execution_id": "exec-uuid-1",
            "authorization_id": "auth-uuid-1",
            "approval_id": "approval-uuid-1",
            "plan_id": "plan-uuid-1",
            "content_hash": "sha256:abc123",
            "investigation_id": "inv-1",
            "decision": "EXECUTION_DENIED",
            "executed_at": "2026-01-01T00:00:00+00:00",
            "completed_at": "2026-01-01T00:00:01+00:00",
        }
        h1 = canonical_hash_excluding(
            {**base, "denial_reason": "A"}, {"execution_hash"}
        )
        h2 = canonical_hash_excluding(
            {**base, "denial_reason": "B"}, {"execution_hash"}
        )
        assert h1 != h2

    def test_execution_hash_includes_schema_version(self):
        """schema_version is included in hash computation."""
        base = {
            "execution_id": "exec-uuid-1",
            "authorization_id": "auth-uuid-1",
            "approval_id": "approval-uuid-1",
            "plan_id": "plan-uuid-1",
            "content_hash": "sha256:abc123",
            "investigation_id": "inv-1",
            "decision": "EXECUTED",
            "executed_at": "2026-01-01T00:00:00+00:00",
            "completed_at": "2026-01-01T00:00:01+00:00",
        }
        h1 = canonical_hash_excluding(
            {**base, "schema_version": "9.0"}, {"execution_hash"}
        )
        h2 = canonical_hash_excluding(
            {**base, "schema_version": "10.0"}, {"execution_hash"}
        )
        assert h1 != h2

    def test_execution_hash_via_model_dump_round_trip(self):
        """A properly stamped ExecutionResult round-trips through model_dump."""
        ar = _make_action_result()
        data = {
            "execution_id": "exec-uuid-1",
            "authorization_id": "auth-uuid-1",
            "approval_id": "approval-uuid-1",
            "plan_id": "plan-uuid-1",
            "content_hash": "sha256:abc123",
            "investigation_id": "inv-1",
            "decision": "PARTIALLY_EXECUTED",
            "denial_reason": "",
            "action_results": [ar.model_dump()],
            "executed_at": "2026-01-01T00:00:00+00:00",
            "completed_at": "2026-01-01T00:00:01+00:00",
            "schema_version": "9.0",
        }
        hash_val = canonical_hash_excluding(data, {"execution_hash"})
        data["execution_hash"] = hash_val

        result = ExecutionResult(**data)
        dumped = result.model_dump()
        reloaded = ExecutionResult(**dumped)

        assert reloaded.execution_hash == hash_val
        recomputed = canonical_hash_excluding(
            reloaded.model_dump(), {"execution_hash"}
        )
        assert recomputed == hash_val
