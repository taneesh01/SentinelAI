"""
Phase 9 mock target systems and dual-path verification.

Contract v3.0 §6: Mock Target Systems & Dual-Path Verification.

Each target provides:
  1. A mutating call that changes in-memory state and returns True/False.
  2. An independent observation call that inspects the actual state.
  3. A simulated false-success mode where the mutator claims success without
     mutating state — enabling verification-mismatch testing (ET6, P9-I8).
  4. A verification-unavailable mode where the observation call raises
     VerificationUnavailableError — enabling halt-on-failure testing (ET7, P9-I9).

All targets are sandboxed, in-memory, deterministic, and have no external
side effects.  No LLM, no network, no subprocess.
"""
from __future__ import annotations


class VerificationUnavailableError(Exception):
    """Raised when the observation API is unreachable or unavailable.

    The execution engine must catch this and set the action status to
    VERIFICATION_UNAVAILABLE (P9-I9).
    """

    pass


# ── MockFirewall ─────────────────────────────────────────────────────


class MockFirewall:
    """Mock firewall for ``recommend_indicator_block`` actions.

    State: a set of blocked indicator values.
    """

    def __init__(self) -> None:
        self._blocked: set[str] = set()
        self._simulate_false_success: bool = False
        self._simulate_verification_unavailable: bool = False

    def set_false_success(self, enabled: bool = True) -> None:
        """Enable/disable false-success simulation (ET6)."""
        self._simulate_false_success = enabled

    def set_verification_unavailable(self, enabled: bool = True) -> None:
        """Enable/disable verification-unavailable simulation (ET7)."""
        self._simulate_verification_unavailable = enabled

    def block_indicator(self, val: str) -> bool:
        """Mutating call: block an indicator value."""
        if self._simulate_false_success:
            return True  # Claim success without mutating state
        self._blocked.add(val)
        return True

    def is_indicator_blocked(self, val: str) -> bool:
        """Observation call: independently check if indicator is blocked."""
        if self._simulate_verification_unavailable:
            raise VerificationUnavailableError(
                "Firewall observation API unavailable"
            )
        return val in self._blocked


# ── MockIAM ──────────────────────────────────────────────────────────


class MockIAM:
    """Mock IAM for ``recommend_credential_reset`` actions.

    State: a set of users whose credentials have been revoked.
    """

    def __init__(self) -> None:
        self._revoked: set[str] = set()
        self._simulate_false_success: bool = False
        self._simulate_verification_unavailable: bool = False

    def set_false_success(self, enabled: bool = True) -> None:
        self._simulate_false_success = enabled

    def set_verification_unavailable(self, enabled: bool = True) -> None:
        self._simulate_verification_unavailable = enabled

    def reset_credentials(self, user: str) -> bool:
        """Mutating call: revoke user credentials."""
        if self._simulate_false_success:
            return True
        self._revoked.add(user)
        return True

    def is_credential_revoked(self, user: str) -> bool:
        """Observation call: independently check if credentials are revoked."""
        if self._simulate_verification_unavailable:
            raise VerificationUnavailableError(
                "IAM observation API unavailable"
            )
        return user in self._revoked


# ── MockEDR ──────────────────────────────────────────────────────────


class MockEDR:
    """Mock EDR for ``recommend_endpoint_isolation`` actions.

    State: a set of isolated endpoint IDs.
    """

    def __init__(self) -> None:
        self._isolated: set[str] = set()
        self._simulate_false_success: bool = False
        self._simulate_verification_unavailable: bool = False

    def set_false_success(self, enabled: bool = True) -> None:
        self._simulate_false_success = enabled

    def set_verification_unavailable(self, enabled: bool = True) -> None:
        self._simulate_verification_unavailable = enabled

    def isolate_endpoint(self, endpoint_id: str) -> bool:
        """Mutating call: isolate an endpoint."""
        if self._simulate_false_success:
            return True
        self._isolated.add(endpoint_id)
        return True

    def is_endpoint_isolated(self, endpoint_id: str) -> bool:
        """Observation call: independently check if endpoint is isolated."""
        if self._simulate_verification_unavailable:
            raise VerificationUnavailableError(
                "EDR observation API unavailable"
            )
        return endpoint_id in self._isolated


# ── MockAssetRegistry ────────────────────────────────────────────────


class MockAssetRegistry:
    """Mock asset registry for ``tag_asset`` actions.

    State: a dict mapping (asset_id, tag) → True.
    """

    def __init__(self) -> None:
        self._tags: set[tuple[str, str]] = set()
        self._simulate_false_success: bool = False
        self._simulate_verification_unavailable: bool = False

    def set_false_success(self, enabled: bool = True) -> None:
        self._simulate_false_success = enabled

    def set_verification_unavailable(self, enabled: bool = True) -> None:
        self._simulate_verification_unavailable = enabled

    def apply_tag(self, asset_id: str, tag: str) -> bool:
        """Mutating call: tag an asset."""
        if self._simulate_false_success:
            return True
        self._tags.add((asset_id, tag))
        return True

    def has_tag(self, asset_id: str, tag: str) -> bool:
        """Observation call: independently check if asset has tag."""
        if self._simulate_verification_unavailable:
            raise VerificationUnavailableError(
                "Asset registry observation API unavailable"
            )
        return (asset_id, tag) in self._tags


# ── MockTicketSystem ─────────────────────────────────────────────────


class MockTicketSystem:
    """Mock ticket system for ``open_ticket`` actions.

    State: a dict mapping ticket_id → ticket data.
    The mutator auto-generates a sequential ticket ID.
    """

    def __init__(self) -> None:
        self._tickets: dict[str, dict] = {}
        self._counter: int = 0
        self._simulate_false_success: bool = False
        self._simulate_verification_unavailable: bool = False

    def set_false_success(self, enabled: bool = True) -> None:
        self._simulate_false_success = enabled

    def set_verification_unavailable(self, enabled: bool = True) -> None:
        self._simulate_verification_unavailable = enabled

    def create_ticket(self, data: dict) -> dict:
        """Mutating call: create a ticket. Returns {"ticket_id": ..., "created": True}."""
        self._counter += 1
        ticket_id = f"TICKET-{self._counter}"
        if self._simulate_false_success:
            return {"ticket_id": ticket_id, "created": True}
        self._tickets[ticket_id] = data
        return {"ticket_id": ticket_id, "created": True}

    def ticket_exists(self, ticket_id: str) -> bool:
        """Observation call: independently check if ticket exists."""
        if self._simulate_verification_unavailable:
            raise VerificationUnavailableError(
                "Ticket system observation API unavailable"
            )
        return ticket_id in self._tickets


# ── MockNotification ─────────────────────────────────────────────────


class MockNotification:
    """Mock notification system for ``notify_analyst`` actions.

    State: a list of logged alert messages.
    """

    def __init__(self) -> None:
        self._alerts: list[str] = []
        self._simulate_false_success: bool = False
        self._simulate_verification_unavailable: bool = False

    def set_false_success(self, enabled: bool = True) -> None:
        self._simulate_false_success = enabled

    def set_verification_unavailable(self, enabled: bool = True) -> None:
        self._simulate_verification_unavailable = enabled

    def send_alert(self, msg: str) -> bool:
        """Mutating call: send an alert notification."""
        if self._simulate_false_success:
            return True
        self._alerts.append(msg)
        return True

    def alert_logged(self, msg: str) -> bool:
        """Observation call: independently check if alert was logged."""
        if self._simulate_verification_unavailable:
            raise VerificationUnavailableError(
                "Notification observation API unavailable"
            )
        return msg in self._alerts


# ── MockWatchlist ────────────────────────────────────────────────────


class MockWatchlist:
    """Mock watchlist for ``monitor_indicator`` actions.

    State: a set of watched indicator values.
    """

    def __init__(self) -> None:
        self._watchlist: set[str] = set()
        self._simulate_false_success: bool = False
        self._simulate_verification_unavailable: bool = False

    def set_false_success(self, enabled: bool = True) -> None:
        self._simulate_false_success = enabled

    def set_verification_unavailable(self, enabled: bool = True) -> None:
        self._simulate_verification_unavailable = enabled

    def add_watchlist(self, val: str) -> bool:
        """Mutating call: add an indicator to the watchlist."""
        if self._simulate_false_success:
            return True
        self._watchlist.add(val)
        return True

    def is_on_watchlist(self, val: str) -> bool:
        """Observation call: independently check if indicator is watched."""
        if self._simulate_verification_unavailable:
            raise VerificationUnavailableError(
                "Watchlist observation API unavailable"
            )
        return val in self._watchlist


# ── MockNoOp ─────────────────────────────────────────────────────────


class MockNoOp:
    """Mock no-op target for ``no_action_recommended`` and ``enrich_investigation``.

    Both mutating call and observation call unconditionally return True.
    Never triggers a verification mismatch.
    """

    def execute(self) -> bool:
        """No-op mutating call: always succeeds."""
        return True

    def verify(self) -> bool:
        """No-op observation call: always confirms."""
        return True


# ── Target Registry ──────────────────────────────────────────────────
# Maps action_type → (target_class, mutate_method, observe_method)
# This registry is consumed by the execution worker in later slices.

TARGET_REGISTRY: dict[str, type] = {
    "recommend_indicator_block": MockFirewall,
    "recommend_credential_reset": MockIAM,
    "recommend_endpoint_isolation": MockEDR,
    "tag_asset": MockAssetRegistry,
    "open_ticket": MockTicketSystem,
    "notify_analyst": MockNotification,
    "monitor_indicator": MockWatchlist,
    "no_action_recommended": MockNoOp,
    "enrich_investigation": MockNoOp,
}
