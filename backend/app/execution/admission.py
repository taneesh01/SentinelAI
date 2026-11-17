"""
Admission Control & Investigation Queue Backpressure.

Phase 14.3.5:
- MAX_ACTIVE_INVESTIGATIONS = 4
- MAX_QUEUED_INVESTIGATIONS = 8
- MAX_ADMITTED_INVESTIGATIONS = 12 (MAX_ACTIVE + MAX_QUEUED)
- Fast-fail with HTTP 429 Too Many Requests and Retry-After: 30 on saturation.
- Bounded concurrency preventing unbounded asyncio tasks or worker threads.
- Thread-safe and async-safe FIFO admission queue.
- Re-entrant cleanup on success, failure, cancellation, or shutdown.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import logging
import threading
import time
from typing import Any, AsyncGenerator

from fastapi import HTTPException, status as http_status

logger = logging.getLogger(__name__)

# Target configuration bounds
MAX_ACTIVE_INVESTIGATIONS: int = 4
MAX_QUEUED_INVESTIGATIONS: int = 8
MAX_ADMITTED_INVESTIGATIONS: int = 12  # MAX_ACTIVE + MAX_QUEUED
RETRY_AFTER_SECONDS: int = 30
SYSTEM_SATURATED_DETAIL: str = (
    "SYSTEM_SATURATED: Active investigation capacity reached. Please retry later."
)


class InvestigationSaturationError(HTTPException):
    """Raised when admitted investigation capacity (active + queued) is saturated."""

    def __init__(
        self,
        detail: str = SYSTEM_SATURATED_DETAIL,
        retry_after: int = RETRY_AFTER_SECONDS,
    ) -> None:
        super().__init__(
            status_code=http_status.HTTP_429_TOO_MANY_REQUESTS,
            detail=detail,
            headers={"Retry-After": str(retry_after)},
        )


class DuplicateAdmissionError(HTTPException):
    """Raised when an investigation is already admitted or executing."""

    def __init__(self, investigation_id: str) -> None:
        super().__init__(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=f"INVESTIGATION_EXECUTION_IN_PROGRESS: Investigation '{investigation_id}' is already admitted or executing.",
        )


class InvestigationAdmissionController:
    """Thread-safe and async-safe admission controller for SecOps investigations."""

    def __init__(
        self,
        max_active: int = MAX_ACTIVE_INVESTIGATIONS,
        max_queued: int = MAX_QUEUED_INVESTIGATIONS,
    ) -> None:
        self._max_active = max_active
        self._max_queued = max_queued
        self._max_admitted = max_active + max_queued
        self._lock = threading.RLock()

        # Set of all currently admitted investigation IDs (active + queued)
        self._admitted: set[str] = set()

        # Set of currently active investigation IDs
        self._active: set[str] = set()

        # FIFO queue of waiting investigations: list of (investigation_id, asyncio.Event, asyncio.AbstractEventLoop)
        self._queued: list[tuple[str, asyncio.Event, asyncio.AbstractEventLoop]] = []

        # Flag indicating whether admission controller is shutting down
        self._shutting_down: bool = False

    @property
    def max_active(self) -> int:
        return self._max_active

    @property
    def max_queued(self) -> int:
        return self._max_queued

    @property
    def max_admitted(self) -> int:
        return self._max_admitted

    @property
    def active_count(self) -> int:
        with self._lock:
            return len(self._active)

    @property
    def queued_count(self) -> int:
        with self._lock:
            return len(self._queued)

    @property
    def admitted_count(self) -> int:
        with self._lock:
            return len(self._admitted)

    @property
    def is_saturated(self) -> bool:
        with self._lock:
            return len(self._admitted) >= self._max_admitted

    @property
    def is_shutting_down(self) -> bool:
        with self._lock:
            return self._shutting_down

    def is_admitted(self, investigation_id: str) -> bool:
        """Return True if an investigation ID is currently admitted (active or queued)."""
        with self._lock:
            return investigation_id in self._admitted

    def can_admit(self, investigation_id: str | None = None) -> bool:
        """Return True if an investigation can currently be admitted."""
        with self._lock:
            if self._shutting_down:
                return False
            if investigation_id and investigation_id in self._admitted:
                return False
            return len(self._admitted) < self._max_admitted

    def snapshot_metrics(self) -> dict[str, Any]:
        """Snapshot current admission metrics for telemetry and health monitoring."""
        with self._lock:
            act = len(self._active)
            q = len(self._queued)
            adm = len(self._admitted)
            cap = round(adm / self._max_admitted, 4) if self._max_admitted > 0 else 0.0
            return {
                "active": act,
                "queued": q,
                "admitted": adm,
                "active_count": act,
                "queued_count": q,
                "admitted_count": adm,
                "max_active": self._max_active,
                "max_queued": self._max_queued,
                "max_admitted": self._max_admitted,
                "capacity_utilization": cap,
                "is_saturated": adm >= self._max_admitted,
                "is_shutting_down": self._shutting_down,
            }

    def get_stats(self) -> dict[str, Any]:
        """Snapshot current admission metrics for telemetry and health monitoring."""
        return self.snapshot_metrics()

    @asynccontextmanager
    async def admit(self, investigation_id: str) -> AsyncGenerator[str, None]:
        """Asynchronously admit an investigation into the execution pipeline.

        - If active capacity (< 4) is available, enters active state immediately.
        - If active capacity is full but queued capacity (< 8) is available, suspends
          in FIFO queue until an active slot is released.
        - If total admitted capacity (>= 12) is reached, raises InvestigationSaturationError (429).
        - If investigation_id is already admitted, raises DuplicateAdmissionError (409).
        - If server is shutting down, raises HTTPException(503).
        - Upon context exit (success, failure, or cancellation), capacity is released
          and the next queued investigation is promoted.
        """
        if not investigation_id or not isinstance(investigation_id, str):
            raise ValueError("investigation_id must be a non-empty string.")

        loop = asyncio.get_running_loop()
        event = asyncio.Event()
        is_immediate = False

        with self._lock:
            if self._shutting_down:
                raise HTTPException(
                    status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="SERVER_SHUTTING_DOWN: Server is shutting down and cannot accept new investigations.",
                )

            if investigation_id in self._admitted:
                raise DuplicateAdmissionError(investigation_id)

            if len(self._admitted) >= self._max_admitted:
                try:
                    from backend.app.observability.metrics import SUBMISSIONS_REJECTED_TOTAL
                    SUBMISSIONS_REJECTED_TOTAL.inc(labels={"reason": "capacity"})
                except Exception:
                    pass
                raise InvestigationSaturationError()

            self._admitted.add(investigation_id)

            if len(self._active) < self._max_active:
                self._active.add(investigation_id)
                is_immediate = True
            else:
                self._queued.append((investigation_id, event, loop))

            try:
                from backend.app.observability.metrics import (
                    ADMISSION_CAPACITY_UTILIZATION,
                    INVESTIGATIONS_ACTIVE,
                    INVESTIGATIONS_QUEUED,
                )
                INVESTIGATIONS_ACTIVE.set(len(self._active))
                INVESTIGATIONS_QUEUED.set(len(self._queued))
                util = round(len(self._admitted) / self._max_admitted, 4) if self._max_admitted > 0 else 0.0
                ADMISSION_CAPACITY_UTILIZATION.set(util)
            except Exception:
                pass

        if not is_immediate:
            q_start = time.perf_counter()
            try:
                await event.wait()
                q_wait = time.perf_counter() - q_start
                try:
                    from backend.app.observability.metrics import QUEUE_WAIT_DURATION_SECONDS
                    QUEUE_WAIT_DURATION_SECONDS.observe(q_wait)
                except Exception:
                    pass
            except asyncio.CancelledError:
                with self._lock:
                    if investigation_id in self._active:
                        self._active.remove(investigation_id)
                        self._promote_next_locked()
                    else:
                        self._queued = [
                            item for item in self._queued if item[0] != investigation_id
                        ]
                    self._admitted.discard(investigation_id)
                raise

            with self._lock:
                if self._shutting_down:
                    if investigation_id in self._active:
                        self._active.remove(investigation_id)
                    self._admitted.discard(investigation_id)
                    raise HTTPException(
                        status_code=http_status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="SERVER_SHUTTING_DOWN: Server is shutting down and cannot accept new investigations.",
                    )

        try:
            yield investigation_id
        finally:
            with self._lock:
                self.release_locked(investigation_id)

    def release_locked(self, investigation_id: str) -> None:
        """Release admission for an investigation and activate next queued item (must hold self._lock)."""
        was_active = investigation_id in self._active
        if was_active:
            self._active.remove(investigation_id)
        else:
            self._queued = [
                item for item in self._queued if item[0] != investigation_id
            ]

        self._admitted.discard(investigation_id)

        if was_active and not self._shutting_down:
            self._promote_next_locked()

        try:
            from backend.app.observability.metrics import (
                ADMISSION_CAPACITY_UTILIZATION,
                INVESTIGATIONS_ACTIVE,
                INVESTIGATIONS_QUEUED,
            )
            INVESTIGATIONS_ACTIVE.set(len(self._active))
            INVESTIGATIONS_QUEUED.set(len(self._queued))
            util = round(len(self._admitted) / self._max_admitted, 4) if self._max_admitted > 0 else 0.0
            ADMISSION_CAPACITY_UTILIZATION.set(util)
        except Exception:
            pass

    def _promote_next_locked(self) -> None:
        """Promote the head of the FIFO queue to active if capacity permits (must hold self._lock)."""
        while self._queued and len(self._active) < self._max_active:
            next_id, next_event, next_loop = self._queued.pop(0)
            self._active.add(next_id)
            if next_loop is not None and not next_loop.is_closed():
                next_loop.call_soon_threadsafe(next_event.set)
            else:
                next_event.set()

    def release(self, investigation_id: str) -> None:
        """Public thread-safe release method."""
        with self._lock:
            self.release_locked(investigation_id)

    def shutdown(self) -> None:
        """Trigger graceful shutdown, unblocking all queued investigations with 503."""
        with self._lock:
            self._shutting_down = True
            queued_items = list(self._queued)
            self._queued.clear()
            for inv_id, event, loop in queued_items:
                if loop is not None and not loop.is_closed():
                    loop.call_soon_threadsafe(event.set)
                else:
                    event.set()

    def reset(self) -> None:
        """Reset admission controller state (for test isolation)."""
        with self._lock:
            self._admitted.clear()
            self._active.clear()
            self._queued.clear()
            self._shutting_down = False


# Module-level singleton
_global_admission_controller: InvestigationAdmissionController | None = None
_admission_lock = threading.RLock()


def get_admission_controller() -> InvestigationAdmissionController:
    """Retrieve or allocate the global InvestigationAdmissionController singleton."""
    global _global_admission_controller
    if _global_admission_controller is None:
        with _admission_lock:
            if _global_admission_controller is None:
                _global_admission_controller = InvestigationAdmissionController()
    return _global_admission_controller


def reset_admission_controller() -> None:
    """Reset the global InvestigationAdmissionController singleton (test isolation)."""
    global _global_admission_controller
    with _admission_lock:
        if _global_admission_controller is not None:
            _global_admission_controller.reset()
        else:
            _global_admission_controller = InvestigationAdmissionController()
