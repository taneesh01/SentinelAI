"""
Timeout and deadline management for LLM specialist agents and end-to-end investigations.

Phase 14.3.3:
- End-to-end investigation deadline (180s wall-clock budget across all nodes, queue waits, retries)
- Specialist deadline (90s wall-clock budget per specialist)
- Remaining time tracking for individual LLM and tool operations
- Absolute UTC timestamp persistence for restart-durable deadline enforcement
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

INVESTIGATION_DEADLINE_SECONDS: float = 180.0
SPECIALIST_DEADLINE_SECONDS: float = 90.0


class DeadlineTracker:
    """Tracks wall-clock deadline for specialist execution budget."""

    def __init__(self, deadline_seconds: float = SPECIALIST_DEADLINE_SECONDS) -> None:
        self.deadline_seconds = float(deadline_seconds)
        self._start = time.monotonic()
        self._deadline = self._start + self.deadline_seconds

    @property
    def remaining(self) -> float:
        """Remaining wall-clock seconds before the deadline expires."""
        return max(0.0, self._deadline - time.monotonic())

    @property
    def expired(self) -> bool:
        """True if the deadline has been reached or exceeded."""
        return time.monotonic() >= self._deadline

    @property
    def elapsed(self) -> float:
        """Elapsed wall-clock seconds since tracker creation."""
        return time.monotonic() - self._start

    def get_operation_timeout(self, requested_timeout: float) -> float:
        """Bound a requested operation timeout by remaining specialist budget."""
        return max(0.0, min(float(requested_timeout), self.remaining))


class InvestigationDeadlineTracker:
    """Tracks wall-clock deadline for the overall investigation across all specialists and nodes.

    Can be initialized from persisted ISO-8601 UTC strings to ensure that
    checkpointer restoration or process restarts do not reset the original deadline.
    """

    def __init__(
        self,
        start_utc: str | None = None,
        deadline_utc: str | None = None,
        deadline_seconds: float = INVESTIGATION_DEADLINE_SECONDS,
    ) -> None:
        now = datetime.now(timezone.utc)
        if start_utc:
            try:
                self.start_dt = datetime.fromisoformat(start_utc)
            except Exception:
                self.start_dt = now
        else:
            self.start_dt = now

        if deadline_utc:
            try:
                self.deadline_dt = datetime.fromisoformat(deadline_utc)
            except Exception:
                self.deadline_dt = self.start_dt + timedelta(seconds=deadline_seconds)
        else:
            self.deadline_dt = self.start_dt + timedelta(seconds=deadline_seconds)

        self._start_mono = time.monotonic()
        initial_remaining = (self.deadline_dt - now).total_seconds()
        self._deadline_mono = self._start_mono + max(0.0, initial_remaining)

    @property
    def start_utc(self) -> str:
        """ISO-8601 UTC string for investigation admission timestamp."""
        return self.start_dt.isoformat()

    @property
    def deadline_utc(self) -> str:
        """ISO-8601 UTC string for investigation deadline timestamp."""
        return self.deadline_dt.isoformat()

    @property
    def remaining(self) -> float:
        """Remaining wall-clock seconds before the investigation deadline expires."""
        mono_remaining = self._deadline_mono - time.monotonic()
        wall_remaining = (self.deadline_dt - datetime.now(timezone.utc)).total_seconds()
        return max(0.0, min(mono_remaining, wall_remaining))

    @property
    def expired(self) -> bool:
        """True if the investigation deadline has been reached or exceeded."""
        return self.remaining <= 0.0

    @property
    def elapsed(self) -> float:
        """Elapsed wall-clock seconds since investigation start."""
        return max(0.0, (datetime.now(timezone.utc) - self.start_dt).total_seconds())

    def get_operation_timeout(self, requested_timeout: float) -> float:
        """Bound a requested operation timeout by remaining investigation budget."""
        return max(0.0, min(float(requested_timeout), self.remaining))
