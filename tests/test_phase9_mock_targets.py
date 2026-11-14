"""
Phase 9 mock target systems tests — Slice 3.

Covers for each mutating target:
  - Successful state mutation and independent observation.
  - False-success detection: mutator claims success, observer disagrees (P9-I8).
  - Verification unavailability: observer raises VerificationUnavailableError (P9-I9).
  - State isolation: each test uses a fresh instance.

Covers for MockNoOp:
  - Execute and verify both return True unconditionally.

Covers TARGET_REGISTRY:
  - All 9 action types mapped.
  - Correct target class for each action type.

No LLM, no network, no subprocess.
"""
from __future__ import annotations

import pytest

from backend.app.execution.mock_targets import (
    TARGET_REGISTRY,
    MockAssetRegistry,
    MockEDR,
    MockFirewall,
    MockIAM,
    MockNoOp,
    MockNotification,
    MockTicketSystem,
    MockWatchlist,
    VerificationUnavailableError,
)


# ═══════════════════════════════════════════════════════════════════════
# MockFirewall — recommend_indicator_block
# ═══════════════════════════════════════════════════════════════════════


class TestMockFirewall:
    def test_block_and_verify(self):
        fw = MockFirewall()
        assert fw.is_indicator_blocked("192.168.1.1") is False
        assert fw.block_indicator("192.168.1.1") is True
        assert fw.is_indicator_blocked("192.168.1.1") is True

    def test_unblocked_indicator_stays_false(self):
        fw = MockFirewall()
        fw.block_indicator("10.0.0.1")
        assert fw.is_indicator_blocked("10.0.0.2") is False

    def test_false_success_detection(self):
        fw = MockFirewall()
        fw.set_false_success(True)
        result = fw.block_indicator("malicious.com")
        assert result is True  # Claims success
        assert fw.is_indicator_blocked("malicious.com") is False  # State unchanged

    def test_false_success_toggle_off(self):
        fw = MockFirewall()
        fw.set_false_success(True)
        fw.block_indicator("192.168.1.1")
        fw.set_false_success(False)
        fw.block_indicator("10.0.0.1")
        assert fw.is_indicator_blocked("192.168.1.1") is False
        assert fw.is_indicator_blocked("10.0.0.1") is True

    def test_verification_unavailable(self):
        fw = MockFirewall()
        fw.block_indicator("1.2.3.4")
        fw.set_verification_unavailable(True)
        with pytest.raises(VerificationUnavailableError, match="Firewall"):
            fw.is_indicator_blocked("1.2.3.4")

    def test_verification_unavailable_toggle_off(self):
        fw = MockFirewall()
        fw.block_indicator("1.2.3.4")
        fw.set_verification_unavailable(True)
        fw.set_verification_unavailable(False)
        assert fw.is_indicator_blocked("1.2.3.4") is True


# ═══════════════════════════════════════════════════════════════════════
# MockIAM — recommend_credential_reset
# ═══════════════════════════════════════════════════════════════════════


class TestMockIAM:
    def test_reset_and_verify(self):
        iam = MockIAM()
        assert iam.is_credential_revoked("alice") is False
        assert iam.reset_credentials("alice") is True
        assert iam.is_credential_revoked("alice") is True

    def test_other_user_unaffected(self):
        iam = MockIAM()
        iam.reset_credentials("alice")
        assert iam.is_credential_revoked("bob") is False

    def test_false_success_detection(self):
        iam = MockIAM()
        iam.set_false_success(True)
        assert iam.reset_credentials("alice") is True
        assert iam.is_credential_revoked("alice") is False

    def test_verification_unavailable(self):
        iam = MockIAM()
        iam.set_verification_unavailable(True)
        with pytest.raises(VerificationUnavailableError, match="IAM"):
            iam.is_credential_revoked("alice")


# ═══════════════════════════════════════════════════════════════════════
# MockEDR — recommend_endpoint_isolation
# ═══════════════════════════════════════════════════════════════════════


class TestMockEDR:
    def test_isolate_and_verify(self):
        edr = MockEDR()
        assert edr.is_endpoint_isolated("host-001") is False
        assert edr.isolate_endpoint("host-001") is True
        assert edr.is_endpoint_isolated("host-001") is True

    def test_other_endpoint_unaffected(self):
        edr = MockEDR()
        edr.isolate_endpoint("host-001")
        assert edr.is_endpoint_isolated("host-002") is False

    def test_false_success_detection(self):
        edr = MockEDR()
        edr.set_false_success(True)
        assert edr.isolate_endpoint("host-001") is True
        assert edr.is_endpoint_isolated("host-001") is False

    def test_verification_unavailable(self):
        edr = MockEDR()
        edr.set_verification_unavailable(True)
        with pytest.raises(VerificationUnavailableError, match="EDR"):
            edr.is_endpoint_isolated("host-001")


# ═══════════════════════════════════════════════════════════════════════
# MockAssetRegistry — tag_asset
# ═══════════════════════════════════════════════════════════════════════


class TestMockAssetRegistry:
    def test_tag_and_verify(self):
        reg = MockAssetRegistry()
        assert reg.has_tag("asset-1", "compromised") is False
        assert reg.apply_tag("asset-1", "compromised") is True
        assert reg.has_tag("asset-1", "compromised") is True

    def test_different_tag_unaffected(self):
        reg = MockAssetRegistry()
        reg.apply_tag("asset-1", "compromised")
        assert reg.has_tag("asset-1", "clean") is False

    def test_different_asset_unaffected(self):
        reg = MockAssetRegistry()
        reg.apply_tag("asset-1", "compromised")
        assert reg.has_tag("asset-2", "compromised") is False

    def test_false_success_detection(self):
        reg = MockAssetRegistry()
        reg.set_false_success(True)
        assert reg.apply_tag("asset-1", "compromised") is True
        assert reg.has_tag("asset-1", "compromised") is False

    def test_verification_unavailable(self):
        reg = MockAssetRegistry()
        reg.set_verification_unavailable(True)
        with pytest.raises(VerificationUnavailableError, match="Asset registry"):
            reg.has_tag("asset-1", "compromised")


# ═══════════════════════════════════════════════════════════════════════
# MockTicketSystem — open_ticket
# ═══════════════════════════════════════════════════════════════════════


class TestMockTicketSystem:
    def test_create_and_verify(self):
        ts = MockTicketSystem()
        result = ts.create_ticket({"subject": "incident"})
        assert result["created"] is True
        ticket_id = result["ticket_id"]
        assert ts.ticket_exists(ticket_id) is True

    def test_nonexistent_ticket(self):
        ts = MockTicketSystem()
        assert ts.ticket_exists("TICKET-999") is False

    def test_sequential_ids(self):
        ts = MockTicketSystem()
        r1 = ts.create_ticket({"subject": "a"})
        r2 = ts.create_ticket({"subject": "b"})
        assert r1["ticket_id"] == "TICKET-1"
        assert r2["ticket_id"] == "TICKET-2"

    def test_false_success_detection(self):
        ts = MockTicketSystem()
        ts.set_false_success(True)
        result = ts.create_ticket({"subject": "incident"})
        assert result["created"] is True
        assert ts.ticket_exists(result["ticket_id"]) is False

    def test_verification_unavailable(self):
        ts = MockTicketSystem()
        ts.set_verification_unavailable(True)
        with pytest.raises(VerificationUnavailableError, match="Ticket"):
            ts.ticket_exists("TICKET-1")


# ═══════════════════════════════════════════════════════════════════════
# MockNotification — notify_analyst
# ═══════════════════════════════════════════════════════════════════════


class TestMockNotification:
    def test_send_and_verify(self):
        ns = MockNotification()
        assert ns.alert_logged("critical event") is False
        assert ns.send_alert("critical event") is True
        assert ns.alert_logged("critical event") is True

    def test_different_message_unlogged(self):
        ns = MockNotification()
        ns.send_alert("alert A")
        assert ns.alert_logged("alert B") is False

    def test_false_success_detection(self):
        ns = MockNotification()
        ns.set_false_success(True)
        assert ns.send_alert("critical event") is True
        assert ns.alert_logged("critical event") is False

    def test_verification_unavailable(self):
        ns = MockNotification()
        ns.set_verification_unavailable(True)
        with pytest.raises(VerificationUnavailableError, match="Notification"):
            ns.alert_logged("any message")


# ═══════════════════════════════════════════════════════════════════════
# MockWatchlist — monitor_indicator
# ═══════════════════════════════════════════════════════════════════════


class TestMockWatchlist:
    def test_add_and_verify(self):
        wl = MockWatchlist()
        assert wl.is_on_watchlist("evil.com") is False
        assert wl.add_watchlist("evil.com") is True
        assert wl.is_on_watchlist("evil.com") is True

    def test_other_indicator_unaffected(self):
        wl = MockWatchlist()
        wl.add_watchlist("evil.com")
        assert wl.is_on_watchlist("good.com") is False

    def test_false_success_detection(self):
        wl = MockWatchlist()
        wl.set_false_success(True)
        assert wl.add_watchlist("evil.com") is True
        assert wl.is_on_watchlist("evil.com") is False

    def test_verification_unavailable(self):
        wl = MockWatchlist()
        wl.set_verification_unavailable(True)
        with pytest.raises(VerificationUnavailableError, match="Watchlist"):
            wl.is_on_watchlist("evil.com")


# ═══════════════════════════════════════════════════════════════════════
# MockNoOp — no_action_recommended / enrich_investigation
# ═══════════════════════════════════════════════════════════════════════


class TestMockNoOp:
    def test_execute_returns_true(self):
        noop = MockNoOp()
        assert noop.execute() is True

    def test_verify_returns_true(self):
        noop = MockNoOp()
        assert noop.verify() is True

    def test_execute_and_verify_idempotent(self):
        noop = MockNoOp()
        for _ in range(5):
            assert noop.execute() is True
            assert noop.verify() is True

    def test_no_false_success_mode(self):
        """MockNoOp has no false-success mode — verification never mismatches."""
        noop = MockNoOp()
        assert not hasattr(noop, "set_false_success")

    def test_no_verification_unavailable_mode(self):
        """MockNoOp has no verification-unavailable mode."""
        noop = MockNoOp()
        assert not hasattr(noop, "set_verification_unavailable")


# ═══════════════════════════════════════════════════════════════════════
# TARGET_REGISTRY
# ═══════════════════════════════════════════════════════════════════════


class TestTargetRegistry:
    def test_all_nine_action_types_present(self):
        expected = {
            "recommend_indicator_block",
            "recommend_credential_reset",
            "recommend_endpoint_isolation",
            "tag_asset",
            "open_ticket",
            "notify_analyst",
            "monitor_indicator",
            "no_action_recommended",
            "enrich_investigation",
        }
        assert set(TARGET_REGISTRY.keys()) == expected

    def test_correct_class_mapping(self):
        assert TARGET_REGISTRY["recommend_indicator_block"] is MockFirewall
        assert TARGET_REGISTRY["recommend_credential_reset"] is MockIAM
        assert TARGET_REGISTRY["recommend_endpoint_isolation"] is MockEDR
        assert TARGET_REGISTRY["tag_asset"] is MockAssetRegistry
        assert TARGET_REGISTRY["open_ticket"] is MockTicketSystem
        assert TARGET_REGISTRY["notify_analyst"] is MockNotification
        assert TARGET_REGISTRY["monitor_indicator"] is MockWatchlist
        assert TARGET_REGISTRY["no_action_recommended"] is MockNoOp
        assert TARGET_REGISTRY["enrich_investigation"] is MockNoOp

    def test_noop_shared_class_for_two_action_types(self):
        """no_action_recommended and enrich_investigation share MockNoOp."""
        assert (
            TARGET_REGISTRY["no_action_recommended"]
            is TARGET_REGISTRY["enrich_investigation"]
        )


# ═══════════════════════════════════════════════════════════════════════
# State Isolation — fresh instance per test
# ═══════════════════════════════════════════════════════════════════════


class TestStateIsolation:
    """Verify that state does not leak between separate instances."""

    def test_firewall_instances_isolated(self):
        fw1 = MockFirewall()
        fw2 = MockFirewall()
        fw1.block_indicator("1.2.3.4")
        assert fw2.is_indicator_blocked("1.2.3.4") is False

    def test_ticket_counters_isolated(self):
        ts1 = MockTicketSystem()
        ts2 = MockTicketSystem()
        ts1.create_ticket({"a": 1})
        r = ts2.create_ticket({"b": 2})
        assert r["ticket_id"] == "TICKET-1"  # ts2 has its own counter

    def test_notification_instances_isolated(self):
        ns1 = MockNotification()
        ns2 = MockNotification()
        ns1.send_alert("msg-1")
        assert ns2.alert_logged("msg-1") is False
