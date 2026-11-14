"""
Phase 10 — Slice 4: Upstream Lifecycle, Query API, and Final Traceability Proof Gate.

Locked Contract v1.6 §12:
- Category 7 Upstream Lifecycle & Gate Tests: TU1–TU3 (TU4–TU7 in test_phase10_execution.py).
- Category 5 Concurrency & Interleaving Tests: TI1–TI4.
- Category 8 Public Query API Tests: TQ1–TQ4.
- Proof Gate PG1: End-to-end incident run connecting triage -> risk -> plan -> approval -> execution
  with simulated verification mismatch, query reconstructed trail via AuditQuery, verify unbroken
  global hash chain, first-class mismatch visibility, and PARTIALLY_EXECUTED final outcome.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any
from unittest.mock import patch

import pytest
from langgraph.types import Command

from backend.app.audit.query import AuditQuery, InvestigationAuditTrail
from backend.app.audit.recorder import AuditRecorder
from backend.app.audit.schemas import (
    AuditEvent,
    AuditEventType,
    InvestigationStartedPayload,
    PlanBlockedPayload,
    PlanValidatedPayload,
    RiskAssessedPayload,
)
from backend.app.audit.store import (
    AuditIdempotencyConflictError,
    AuditIntegrityError,
    AuditPersistenceError,
    AuditStore,
    create_audit_connection,
)
from backend.app.execution import consumption
from backend.app.execution.mock_targets import (
    MockFirewall,
    MockNotification,
)
from backend.app.graph.builder import create_investigation_graph
from backend.app.graph.nodes.response_planner import response_planner_node
from backend.app.graph.nodes.supervisor import supervisor_node
from backend.app.graph.nodes.synthesizer import synthesizer_node
from backend.app.policy.canonicalize import canonical_hash
from backend.app.policy.schemas import PolicyConfig
from backend.app.response.schemas import (
    ProposedAction,
    ProposedResponsePlan,
    ResponsePlan,
    ValidatedAction,
    ValidationResult,
)
from backend.app.risk.schemas import (
    CorrelatedEvidence,
    IndicatorCorrelation,
    RiskAssessment,
)
from backend.app.state.schemas import (
    FindingSeverity,
    SecOpsInvestigationState,
    SpecialistFinding,
    SpecialistType,
)


# ═══════════════════════════════════════════════════════════════════════
#  CATEGORY 7: UPSTREAM LIFECYCLE & GATE TESTS (TU1–TU3)
# ═══════════════════════════════════════════════════════════════════════


class TestUpstreamLifecycleAndGate:
    """TU1–TU3: Upstream lifecycle node audit emission with complete-component hashed keys."""

    def test_tu1_supervisor_emits_investigation_started(self):
        """TU1: Supervisor node emits INVESTIGATION_STARTED with trigger_type and hashed key."""
        state: SecOpsInvestigationState = {
            "investigation_id": "inv-tu1-001",
            "event_type": "url",
            "raw_payload": {"url": "https://suspicious-tu1.invalid/login"},
            "findings": [],
            "status": "received",
        }

        output = supervisor_node(state)
        assert output["triage"] is not None

        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        query = AuditQuery(db_path)
        trail = query.get_investigation_trail("inv-tu1-001")

        assert trail.event_count == 1
        event = trail.events[0]
        assert event.event_type == AuditEventType.INVESTIGATION_STARTED
        assert event.investigation_id == "inv-tu1-001"
        assert event.component == "supervisor"
        assert event.actor == "supervisor"
        assert event.outcome == "SUCCESS"

        payload = event.payload
        assert isinstance(payload, InvestigationStartedPayload)
        assert payload.trigger_type == "url"
        assert set(payload.selected_specialists) == {"threat_intel", "attack_surface"}
        assert payload.priority == "normal"

        expected_key = f"inv-start:{canonical_hash(['inv-tu1-001'])}"
        assert event.idempotency_key == expected_key
        assert len(event.idempotency_key) <= 90
        assert len(event.idempotency_key) <= 128

    def test_tu1_supervisor_fail_closed_on_audit_persistence_failure(self):
        """TU1: Supervisor fails closed (raises exception) if audit persistence fails (§8.1, TF1)."""
        state: SecOpsInvestigationState = {
            "investigation_id": "inv-tu1-err",
            "event_type": "email",
            "raw_payload": {"email": "phish@tu1.invalid"},
            "findings": [],
            "status": "received",
        }

        with patch.object(
            AuditRecorder,
            "emit",
            side_effect=AuditPersistenceError("Database disk full"),
        ):
            with pytest.raises(AuditPersistenceError, match="Database disk full"):
                supervisor_node(state)

    def test_tu2_synthesizer_emits_risk_assessed(self):
        """TU2: Synthesizer node emits RISK_ASSESSED with scoring_version and complete-component key."""
        findings = [
            SpecialistFinding(
                finding_id="f1",
                specialist="threat_intel",
                severity="high",
                confidence=0.9,
                summary="Malicious domain identified",
                indicators=["evil-tu2.invalid"],
                details={},
            ),
            SpecialistFinding(
                finding_id="f2",
                specialist="attack_surface",
                severity="medium",
                confidence=0.8,
                summary="Associated domain found",
                indicators=["evil-tu2.invalid"],
                details={},
            ),
        ]

        state: SecOpsInvestigationState = {
            "investigation_id": "inv-tu2-001",
            "event_type": "url",
            "findings": findings,
            "status": "specialists_complete",
        }

        output = synthesizer_node(state)
        risk = output["risk_assessment"]
        assert risk is not None

        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        query = AuditQuery(db_path)
        trail = query.get_investigation_trail("inv-tu2-001")

        assert trail.event_count == 1
        event = trail.events[0]
        assert event.event_type == AuditEventType.RISK_ASSESSED
        assert event.investigation_id == "inv-tu2-001"
        assert event.component == "synthesizer"
        assert event.outcome == "SUCCESS"

        payload = event.payload
        assert isinstance(payload, RiskAssessedPayload)
        assert payload.scoring_version == risk.scoring_version
        assert payload.risk_score == risk.risk_score
        assert payload.risk_level == risk.risk_level
        assert payload.findings_count == len(findings)

        expected_key = f"risk-assess:{canonical_hash(['inv-tu2-001', risk.scoring_version, payload.model_dump()])}"
        assert event.idempotency_key == expected_key
        assert len(event.idempotency_key) <= 90
        assert len(event.idempotency_key) <= 128

    def test_tu2_synthesizer_fail_closed_on_audit_persistence_failure(self):
        """TU2: Synthesizer fails closed if audit persistence fails (§8.1, TF1)."""
        state: SecOpsInvestigationState = {
            "investigation_id": "inv-tu2-err",
            "event_type": "url",
            "findings": [],
            "status": "specialists_complete",
        }

        with patch.object(
            AuditRecorder,
            "emit",
            side_effect=AuditPersistenceError("Lock timeout"),
        ):
            with pytest.raises(AuditPersistenceError, match="Lock timeout"):
                synthesizer_node(state)

    def test_tu3_response_planner_emits_plan_validated_for_valid_plan(self):
        """TU3: Response planner emits PLAN_VALIDATED with complete-component hashed key for valid plan."""
        risk = RiskAssessment(
            risk_score=70.0,
            risk_level="high",
            base_score=70.0,
            corroboration_boost=0.0,
            contributing_factors=["threat_intel:high"],
            conflict_flag=False,
            degraded=False,
            scoring_version="1.0",
        )
        evidence = CorrelatedEvidence(
            total_findings=1,
            active_findings=1,
            fallback_findings=0,
            highest_severity="high",
            correlations=[
                IndicatorCorrelation(
                    indicator="tu3-malicious.invalid",
                    reporting_specialists=["threat_intel"],
                    severities=["high"],
                    is_conflict=False,
                    corroboration_count=1,
                )
            ],
            conflicts=[],
            unique_indicators=["tu3-malicious.invalid"],
        )

        valid_llm_json = json.dumps({
            "investigation_id": "inv-tu3-valid",
            "actions": [
                {
                    "action_type": "recommend_indicator_block",
                    "target_namespace": "INDICATOR",
                    "targets": ["tu3-malicious.invalid"],
                    "indicator_type": "FQDN",
                    "rationale": "Block known malicious domain per policy",
                    "priority": "high",
                }
            ],
        })

        mock_llm_response = {
            "message": {"role": "assistant", "content": valid_llm_json},
            "done": True,
        }

        with patch(
            "backend.app.graph.nodes.response_planner.call_ollama_chat",
            return_value=mock_llm_response,
        ):
            state = {
                "investigation_id": "inv-tu3-valid",
                "risk_assessment": risk,
                "correlated_evidence": evidence,
                "synthesis": None,
            }
            output = response_planner_node(state)

        plan = output["response_plan"]
        assert plan is not None
        assert plan.overall_decision == "VALIDATED"

        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        query = AuditQuery(db_path)
        trail = query.get_investigation_trail("inv-tu3-valid")

        assert trail.event_count == 1
        event = trail.events[0]
        assert event.event_type == AuditEventType.PLAN_VALIDATED
        assert event.plan_id == plan.plan_id
        assert event.outcome == "SUCCESS"

        payload = event.payload
        assert isinstance(payload, PlanValidatedPayload)
        assert payload.plan_id == plan.plan_id
        assert payload.content_hash == plan.content_hash
        assert payload.action_count == 1
        assert payload.validation_status == "VALIDATED"

        expected_key = f"plan-val:{canonical_hash([plan.plan_id, plan.content_hash])}"
        assert event.idempotency_key == expected_key
        assert len(event.idempotency_key) <= 90
        assert len(event.idempotency_key) <= 128

    def test_tu3_response_planner_emits_plan_blocked_for_invalid_plan(self):
        """TU3: Response planner emits PLAN_BLOCKED with complete-component hashed key for blocked plan."""
        risk = RiskAssessment(
            risk_score=70.0,
            risk_level="high",
            base_score=70.0,
            corroboration_boost=0.0,
            contributing_factors=["threat_intel:high"],
            conflict_flag=False,
            degraded=False,
            scoring_version="1.0",
        )
        evidence = CorrelatedEvidence(
            total_findings=1,
            active_findings=1,
            fallback_findings=0,
            highest_severity="high",
            correlations=[],
            conflicts=[],
            unique_indicators=[],
        )

        # Plan proposing an unbound target or unknown field causes BLOCKED
        blocked_llm_json = json.dumps({
            "investigation_id": "inv-tu3-blocked",
            "actions": [
                {
                    "action_type": "recommend_indicator_block",
                    "target_namespace": "INDICATOR",
                    "targets": ["unbound-domain.invalid"],
                    "indicator_type": "FQDN",
                    "rationale": "Block target not present in evidence",
                    "priority": "high",
                }
            ],
        })

        mock_llm_response = {
            "message": {"role": "assistant", "content": blocked_llm_json},
            "done": True,
        }

        with patch(
            "backend.app.graph.nodes.response_planner.call_ollama_chat",
            return_value=mock_llm_response,
        ):
            state = {
                "investigation_id": "inv-tu3-blocked",
                "risk_assessment": risk,
                "correlated_evidence": evidence,
                "synthesis": None,
            }
            output = response_planner_node(state)

        plan = output["response_plan"]
        assert plan is not None
        assert plan.overall_decision == "BLOCKED"

        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        query = AuditQuery(db_path)
        trail = query.get_investigation_trail("inv-tu3-blocked")

        assert trail.event_count == 1
        event = trail.events[0]
        assert event.event_type == AuditEventType.PLAN_BLOCKED
        assert event.plan_id == plan.plan_id
        assert event.outcome == "DENIED"

        payload = event.payload
        assert isinstance(payload, PlanBlockedPayload)
        assert payload.plan_id == plan.plan_id
        assert len(payload.blocking_rules) > 0

        expected_key = f"plan-blk:{canonical_hash(['inv-tu3-blocked', plan.plan_id, sorted(payload.blocking_rules)])}"
        assert event.idempotency_key == expected_key
        assert len(event.idempotency_key) <= 90
        assert len(event.idempotency_key) <= 128


# ═══════════════════════════════════════════════════════════════════════
#  CATEGORY 5: CONCURRENCY & INTERLEAVING TESTS (TI1–TI4)
# ═══════════════════════════════════════════════════════════════════════


class TestConcurrencyAndInterleaving:
    """TI1–TI4: Interleaving, contiguous sequence monotonicity, filtering, and tamper isolation."""

    def test_ti1_interleaved_investigations_maintain_contiguous_sequence(self):
        """TI1: Two interleaved investigations maintain a single contiguous global sequence (0, 1, 2, ...)."""
        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        recorder = AuditRecorder(AuditStore(db_path))
        consumption.ensure_consumption_table(db_path)

        # Interleave 5 events across Investigation A and B
        # 0: Inv A - Started
        recorder.emit(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp="2026-11-14T10:00:00Z",
            investigation_id="inv-A",
            component="supervisor",
            actor="supervisor",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=InvestigationStartedPayload(trigger_type="alert", selected_specialists=["threat_intel"], priority="high"),
        )
        # 1: Inv B - Started
        recorder.emit(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp="2026-11-14T10:00:01Z",
            investigation_id="inv-B",
            component="supervisor",
            actor="supervisor",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=InvestigationStartedPayload(trigger_type="email", selected_specialists=["phishing_analyst"], priority="normal"),
        )
        # 2: Inv A - Risk Assessed
        recorder.emit(
            event_type=AuditEventType.RISK_ASSESSED,
            timestamp="2026-11-14T10:00:02Z",
            investigation_id="inv-A",
            component="synthesizer",
            actor="synthesizer",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=RiskAssessedPayload(scoring_version="1.0", risk_score=80.0, risk_level="critical", base_score=80.0, corroboration_boost=0.0, degraded=False, conflict_flag=False, findings_count=2),
            scoring_version="1.0",
        )
        # 3: Inv B - Risk Assessed
        recorder.emit(
            event_type=AuditEventType.RISK_ASSESSED,
            timestamp="2026-11-14T10:00:03Z",
            investigation_id="inv-B",
            component="synthesizer",
            actor="synthesizer",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=RiskAssessedPayload(scoring_version="1.0", risk_score=40.0, risk_level="medium", base_score=40.0, corroboration_boost=0.0, degraded=False, conflict_flag=False, findings_count=1),
            scoring_version="1.0",
        )
        # 4: Inv A - Plan Validated
        recorder.emit(
            event_type=AuditEventType.PLAN_VALIDATED,
            timestamp="2026-11-14T10:00:04Z",
            investigation_id="inv-A",
            component="response_planner",
            actor="response_planner",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=PlanValidatedPayload(plan_id="plan-A-1", content_hash="sha256:hashA", action_count=1, validation_status="VALIDATED", policy_config_hash="sha256:polA"),
            plan_id="plan-A-1",
        )

        conn = create_audit_connection(db_path)
        try:
            rows = conn.execute("SELECT sequence_number, investigation_id, event_type FROM audit_events ORDER BY sequence_number ASC;").fetchall()
            seqs = [r["sequence_number"] for r in rows]
            invs = [r["investigation_id"] for r in rows]
            assert seqs == [0, 1, 2, 3, 4]
            assert invs == ["inv-A", "inv-B", "inv-A", "inv-B", "inv-A"]
        finally:
            conn.close()

    def test_ti2_global_chain_verifies_across_interleaved_records(self):
        """TI2: Global chain verifies cleanly across interleaved records."""
        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        recorder = AuditRecorder(AuditStore(db_path))
        consumption.ensure_consumption_table(db_path)

        for i in range(4):
            inv = f"inv-ti2-{i}"
            recorder.emit(
                event_type=AuditEventType.INVESTIGATION_STARTED,
                timestamp=f"2026-11-14T11:00:0{i}Z",
                investigation_id=inv,
                component="supervisor",
                actor="supervisor",
                actor_type="system_component",
                outcome="SUCCESS",
                payload=InvestigationStartedPayload(trigger_type=f"type-{i}", selected_specialists=["threat_intel"], priority="normal"),
            )

        query = AuditQuery(db_path)
        res = query.verify_global_chain()
        assert res.verified is True
        assert res.total_events == 4
        assert len(res.violations) == 0

    def test_ti3_get_investigation_trail_extracts_target_events_only(self):
        """TI3: get_investigation_trail() extracts only events matching target investigation_id."""
        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        recorder = AuditRecorder(AuditStore(db_path))
        consumption.ensure_consumption_table(db_path)

        recorder.emit(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp="2026-11-14T12:00:00Z",
            investigation_id="inv-Target",
            component="supervisor",
            actor="supervisor",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=InvestigationStartedPayload(trigger_type="target-1", selected_specialists=["threat_intel"], priority="normal"),
        )
        recorder.emit(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp="2026-11-14T12:00:01Z",
            investigation_id="inv-Other",
            component="supervisor",
            actor="supervisor",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=InvestigationStartedPayload(trigger_type="other-1", selected_specialists=["phishing_analyst"], priority="normal"),
        )
        recorder.emit(
            event_type=AuditEventType.RISK_ASSESSED,
            timestamp="2026-11-14T12:00:02Z",
            investigation_id="inv-Target",
            component="synthesizer",
            actor="synthesizer",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=RiskAssessedPayload(scoring_version="1.0", risk_score=50.0, risk_level="medium", base_score=50.0, corroboration_boost=0.0, degraded=False, conflict_flag=False, findings_count=1),
            scoring_version="1.0",
        )

        query = AuditQuery(db_path)
        trail_target = query.get_investigation_trail("inv-Target")
        assert trail_target.event_count == 2
        for ev in trail_target.events:
            assert ev.investigation_id == "inv-Target"

        trail_other = query.get_investigation_trail("inv-Other")
        assert trail_other.event_count == 1
        assert trail_other.events[0].investigation_id == "inv-Other"

    def test_ti4_tamper_isolation_breaks_verification_for_other_investigations(self):
        """TI4: Corruption in Investigation A breaks global chain verification when querying Investigation B."""
        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        recorder = AuditRecorder(AuditStore(db_path))
        consumption.ensure_consumption_table(db_path)

        # Record event for Inv A
        recorder.emit(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp="2026-11-14T13:00:00Z",
            investigation_id="inv-A",
            component="supervisor",
            actor="supervisor",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=InvestigationStartedPayload(trigger_type="triage", selected_specialists=["threat_intel"], priority="normal"),
        )
        # Record event for Inv B
        recorder.emit(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp="2026-11-14T13:00:01Z",
            investigation_id="inv-B",
            component="supervisor",
            actor="supervisor",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=InvestigationStartedPayload(trigger_type="triage", selected_specialists=["phishing_analyst"], priority="normal"),
        )

        # Corrupt Inv A's row bypassing trigger
        raw_conn = sqlite3.connect(db_path)
        try:
            raw_conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
            raw_conn.execute(
                "UPDATE audit_events SET payload = ? WHERE sequence_number = 0;",
                (json.dumps({"event_type": "INVESTIGATION_STARTED", "trigger_type": "tampered", "selected_specialists": [], "priority": "low"}),)
            )
            raw_conn.commit()
        finally:
            raw_conn.close()

        # Querying Inv B MUST fail because global verification runs first inside the read snapshot (P10-I5)
        query = AuditQuery(db_path)
        with pytest.raises(AuditIntegrityError, match="Global hash chain verification failed"):
            query.get_investigation_trail("inv-B")


# ═══════════════════════════════════════════════════════════════════════
#  CATEGORY 8: PUBLIC QUERY API TESTS (TQ1–TQ4)
# ═══════════════════════════════════════════════════════════════════════


class TestPublicQueryAPI:
    """TQ1–TQ4: Structured audit query operations under consistent read transaction snapshots."""

    def test_tq1_get_investigation_trail_aborts_on_broken_chain(self):
        """TQ1: get_investigation_trail calls verify_global_chain() and aborts with AuditIntegrityError if broken."""
        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        recorder = AuditRecorder(AuditStore(db_path))
        consumption.ensure_consumption_table(db_path)

        ev = recorder.emit(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp="2026-11-14T14:00:00Z",
            investigation_id="inv-tq1",
            component="supervisor",
            actor="supervisor",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=InvestigationStartedPayload(trigger_type="alert", selected_specialists=["threat_intel"], priority="normal"),
        )

        query = AuditQuery(db_path)
        trail = query.get_investigation_trail("inv-tq1")
        assert trail.event_count == 1
        assert trail.events[0].event_id == ev.event_id

        # Tamper payload
        raw_conn = sqlite3.connect(db_path)
        try:
            raw_conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
            raw_conn.execute("UPDATE audit_events SET payload = '{}' WHERE sequence_number = 0;")
            raw_conn.commit()
        finally:
            raw_conn.close()

        with pytest.raises(AuditIntegrityError):
            query.get_investigation_trail("inv-tq1")

    def test_tq2_get_verification_mismatches(self):
        """TQ2: get_verification_mismatches() retrieves mismatch events inside verified snapshot."""
        from backend.app.audit.schemas import ActionVerificationMismatchPayload

        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        recorder = AuditRecorder(AuditStore(db_path))
        consumption.ensure_consumption_table(db_path)
        query = AuditQuery(db_path)

        # Empty initially
        assert query.get_verification_mismatches() == []

        # Emit an ACTION_VERIFICATION_MISMATCH event
        recorder.emit(
            event_type=AuditEventType.ACTION_VERIFICATION_MISMATCH,
            timestamp="2026-11-14T14:10:00Z",
            investigation_id="inv-tq2",
            component="execution_engine",
            actor="execution_engine",
            actor_type="system_component",
            outcome="MISMATCH",
            payload=ActionVerificationMismatchPayload(
                action_index=1,
                attempt_index=0,
                action_type="recommend_indicator_block",
                executor_claimed=True,
                observer_found=False,
                target_identifier="phish.invalid",
                details_summary="State unchanged",
            ),
            execution_id="exec-tq2",
            action_index=1,
            attempt_index=0,
        )

        mismatches = query.get_verification_mismatches()
        assert len(mismatches) == 1
        assert mismatches[0].event_type == AuditEventType.ACTION_VERIFICATION_MISMATCH
        assert mismatches[0].investigation_id == "inv-tq2"

        # If chain corrupted, aborts
        raw_conn = sqlite3.connect(db_path)
        try:
            raw_conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
            raw_conn.execute("UPDATE audit_events SET payload = '{}' WHERE sequence_number = 0;")
            raw_conn.commit()
        finally:
            raw_conn.close()

        with pytest.raises(AuditIntegrityError):
            query.get_verification_mismatches()

    def test_tq3_get_event_by_id(self):
        """TQ3: get_event_by_id() retrieves single event by ID inside verified snapshot."""
        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        recorder = AuditRecorder(AuditStore(db_path))
        consumption.ensure_consumption_table(db_path)

        event = recorder.emit(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp="2026-11-14T14:20:00Z",
            investigation_id="inv-tq3",
            component="supervisor",
            actor="supervisor",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=InvestigationStartedPayload(trigger_type="tq3", selected_specialists=["threat_intel"], priority="normal"),
        )

        query = AuditQuery(db_path)
        fetched = query.get_event_by_id(event.event_id)
        assert fetched is not None
        assert fetched.event_id == event.event_id
        assert fetched.investigation_id == "inv-tq3"

        # Missing ID returns None
        assert query.get_event_by_id("non-existent-id") is None

        # Corrupted chain raises AuditIntegrityError
        raw_conn = sqlite3.connect(db_path)
        try:
            raw_conn.execute("DROP TRIGGER IF EXISTS trg_audit_events_no_update;")
            raw_conn.execute("UPDATE audit_events SET payload = '{}' WHERE sequence_number = 0;")
            raw_conn.commit()
        finally:
            raw_conn.close()

        with pytest.raises(AuditIntegrityError):
            query.get_event_by_id(event.event_id)

    def test_tq4_consistent_read_snapshot_isolates_concurrent_appends(self):
        """TQ4: Consistent read snapshot isolates query execution from concurrent appends."""
        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        recorder = AuditRecorder(AuditStore(db_path))
        consumption.ensure_consumption_table(db_path)

        # Enable WAL mode so read snapshots and write transactions do not block each other
        wal_conn = create_audit_connection(db_path)
        wal_conn.execute("PRAGMA journal_mode = WAL;")
        wal_conn.close()

        # Seed row 0
        recorder.emit(
            event_type=AuditEventType.INVESTIGATION_STARTED,
            timestamp="2026-11-14T14:30:00Z",
            investigation_id="inv-tq4",
            component="supervisor",
            actor="supervisor",
            actor_type="system_component",
            outcome="SUCCESS",
            payload=InvestigationStartedPayload(trigger_type="initial", selected_specialists=["threat_intel"], priority="normal"),
        )

        # Open read snapshot connection
        snap_conn = create_audit_connection(db_path)
        try:
            snap_conn.execute("BEGIN;")
            cursor1 = snap_conn.execute("SELECT COUNT(*) FROM audit_events;")
            count1 = cursor1.fetchone()[0]
            assert count1 == 1

            # Concurrently append row 1 via another connection
            recorder.emit(
                event_type=AuditEventType.INVESTIGATION_STARTED,
                timestamp="2026-11-14T14:30:01Z",
                investigation_id="inv-tq4-concurrent",
                component="supervisor",
                actor="supervisor",
                actor_type="system_component",
                outcome="SUCCESS",
                payload=InvestigationStartedPayload(trigger_type="concurrent", selected_specialists=["attack_surface"], priority="normal"),
            )

            # Inside the open read snapshot, row 1 is isolated
            cursor2 = snap_conn.execute("SELECT COUNT(*) FROM audit_events;")
            count2 = cursor2.fetchone()[0]
            assert count2 == 1, "Snapshot transaction must not see un-snapshotted rows"

            snap_conn.rollback()
        finally:
            snap_conn.close()


# ═══════════════════════════════════════════════════════════════════════
#  PROOF GATE PG1: END-TO-END TRACEABILITY DEMONSTRATION
# ═══════════════════════════════════════════════════════════════════════


class TestProofGatePG1:
    """Proof Gate PG1: Complete end-to-end incident run through compiled LangGraph topology."""

    def test_pg1_end_to_end_traceability_proof_gate(self):
        """PG1: Full sample incident end-to-end:
        Triage -> Risk -> Response Plan -> Approval (Interrupt/Resume) -> Execution
        with simulated verification mismatch on action 1.
        Reconstruct trail via AuditQuery, verify unbroken global chain, first-class mismatch,
        and PARTIALLY_EXECUTED final execution decision.
        """
        db_path = consumption.DEFAULT_CONSUMPTION_DB_PATH
        graph = create_investigation_graph()

        # Step 1: Configure mock targets with Action 1 verification mismatch simulation
        fw = MockFirewall()
        fw.set_false_success(True)  # Action 1 (recommend_indicator_block) will claim success but fail verification
        notification = MockNotification()

        # Step 2: Prepare mocked response plan with 2 actions:
        # Action 0: notify_analyst (ROLE: soc_analyst) -> verifies successfully
        # Action 1: recommend_indicator_block (INDICATOR: phish-pg1.invalid) -> verification mismatch!
        planned_actions = [
            {
                "action_type": "notify_analyst",
                "target_namespace": "ROLE",
                "targets": ["soc_analyst"],
                "indicator_type": None,
                "rationale": "Notify SOC team of phishing domain detection",
                "priority": "medium",
            },
            {
                "action_type": "recommend_indicator_block",
                "target_namespace": "INDICATOR",
                "targets": ["http://mock-threat-url.invalid"],
                "indicator_type": "URL",
                "rationale": "Block malicious URL at network firewall",
                "priority": "high",
            },
        ]

        def _mock_planner_chat(messages, **kwargs):
            return {
                "message": {
                    "role": "assistant",
                    "content": json.dumps({
                        "investigation_id": "inv-pg1-full",
                        "actions": planned_actions,
                    }),
                },
                "done": True,
            }

        # Initial graph input state
        initial_state: SecOpsInvestigationState = {
            "investigation_id": "inv-pg1-full",
            "event_type": "url",
            "raw_payload": {
                "url": "http://mock-threat-url.invalid",
                "domain": "mock-threat-url.invalid",
            },
            "findings": [],
            "status": "received",
        }

        config = {"configurable": {"thread_id": "thread-pg1-full"}}

        with patch("backend.app.graph.nodes.response_planner.call_ollama_chat", side_effect=_mock_planner_chat), \
             patch("backend.app.execution.engine._default_targets", return_value={
                 "notify_analyst": notification,
                 "recommend_indicator_block": fw,
             }):

            # Step 3: Run graph until interrupt at approval_gate
            for _ in graph.stream(initial_state, config):
                pass

            # Step 4: Verify graph interrupted at approval_gate
            snapshot = graph.get_state(config)
            assert snapshot.next == ("approval_gate",)

            # Retrieve generated plan from state
            plan_in_state = snapshot.values.get("response_plan")
            assert plan_in_state is not None
            plan = plan_in_state if isinstance(plan_in_state, ResponsePlan) else ResponsePlan(**plan_in_state)
            assert plan.overall_decision == "VALIDATED"
            assert len(plan.actions) == 2

            # Step 5: Resume with human approval decision
            approval_input = {
                "decision": "APPROVED",
                "plan_id": plan.plan_id,
                "content_hash": plan.content_hash,
                "reviewer_id": "lead-analyst-42",
                "reviewer_comment": "Authorized execution under incident response protocol",
            }

            for _ in graph.stream(Command(resume=approval_input), config):
                pass

        # Step 6: Verify final graph state
        final_snapshot = graph.get_state(config)
        assert final_snapshot.next == ()  # Graph reached END

        exec_result = final_snapshot.values.get("execution_result")
        assert exec_result is not None
        decision = exec_result.decision if hasattr(exec_result, "decision") else exec_result["decision"]
        action_results = exec_result.action_results if hasattr(exec_result, "action_results") else exec_result["action_results"]

        # Final decision is PARTIALLY_EXECUTED (Action 0 verified, Action 1 mismatched)
        assert decision == "PARTIALLY_EXECUTED"
        assert len(action_results) == 2
        # Check action statuses
        ar0 = action_results[0] if isinstance(action_results[0], dict) else action_results[0].model_dump()
        ar1 = action_results[1] if isinstance(action_results[1], dict) else action_results[1].model_dump()
        assert ar0["status"] == "EXECUTED_VERIFIED"
        assert ar1["status"] == "VERIFICATION_MISMATCH"

        # Step 7: Forensic Audit Trail Reconstruction via AuditQuery
        query = AuditQuery(db_path)
        trail = query.get_investigation_trail("inv-pg1-full")

        # (1) Global hash chain verified across entire table
        assert trail.event_count == 14
        assert trail.verified_global_head.startswith("sha256:")

        # (2) Complete decision sequence is present in exact order
        event_types = [e.event_type for e in trail.events]
        expected_sequence = [
            AuditEventType.INVESTIGATION_STARTED,          # 0: supervisor
            AuditEventType.RISK_ASSESSED,                  # 1: synthesizer
            AuditEventType.PLAN_VALIDATED,                  # 2: response_planner
            AuditEventType.APPROVAL_REQUESTED,              # 3: approval_gate (interrupt)
            AuditEventType.APPROVAL_GRANTED,                # 4: approval_gate (resume)
            AuditEventType.EXECUTION_AUTHORIZED,            # 5: execution_engine (co-transactional)
            AuditEventType.EXECUTION_STARTED,               # 6: execution_engine (entry)
            AuditEventType.ACTION_DISPATCH_STARTED,         # 7: action 0 dispatch started
            AuditEventType.ACTION_EXECUTED,                 # 8: action 0 executed
            AuditEventType.ACTION_VERIFIED,                 # 9: action 0 verified
            AuditEventType.ACTION_DISPATCH_STARTED,         # 10: action 1 dispatch started
            AuditEventType.ACTION_EXECUTED,                 # 11: action 1 executed
            AuditEventType.ACTION_VERIFICATION_MISMATCH,    # 12: action 1 mismatch
            AuditEventType.EXECUTION_COMPLETED,             # 13: execution completed (PARTIALLY_EXECUTED)
        ]
        assert event_types == expected_sequence

        # (3) ACTION_VERIFICATION_MISMATCH visible as distinct first-class event
        mismatch_event = trail.events[12]
        assert mismatch_event.event_type == AuditEventType.ACTION_VERIFICATION_MISMATCH
        assert mismatch_event.outcome == "MISMATCH"
        assert mismatch_event.payload.action_index == 1
        assert mismatch_event.payload.executor_claimed is True
        assert mismatch_event.payload.observer_found is False

        # Query mismatches directly via public API
        mismatches = query.get_verification_mismatches()
        assert len(mismatches) == 1
        assert mismatches[0].event_id == mismatch_event.event_id

        # (4) Final completion event records PARTIALLY_EXECUTED
        completion_event = trail.events[13]
        assert completion_event.event_type == AuditEventType.EXECUTION_COMPLETED
        assert completion_event.payload.decision == "PARTIALLY_EXECUTED"
        assert completion_event.payload.verified_count == 1
        assert completion_event.payload.total_actions == 2

        # (5) Sequence numbers are contiguous from 0 to 13
        seqs = [e.sequence_number for e in trail.events]
        assert seqs == list(range(14))

        # (6) Every hash links to previous hash
        assert trail.events[0].previous_event_hash == "sha256:genesis"
        for i in range(1, len(trail.events)):
            assert trail.events[i].previous_event_hash == trail.events[i - 1].event_hash
