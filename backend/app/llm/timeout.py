"""
Timeout and deadline management for LLM specialist agents.

Enforces:
- Overall specialist deadline (wall-clock budget)
- Remaining time tracking for individual LLM and tool operations
"""
from __future__ import annotations

import time


class DeadlineTracker:
    """Tracks wall-clock deadline for specialist execution budget."""

    def __init__(self, deadline_seconds: float) -> None:
        self._start = time.monotonic()
        self._deadline = self._start + deadline_seconds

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
