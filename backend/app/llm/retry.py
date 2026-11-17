"""
Bounded retry policy, exponential backoff, and jitter for local LLM inference.

Phase 14.3.3:
- Maximum 2 transport retries per LLM operation.
- Maximum 4 transport retries per investigation across all specialists.
- Exponential backoff beginning at 1.0s, doubling up to 8.0s maximum.
- Random jitter of ±25% (delay multiplier between 0.75 and 1.25).
- Fail-fast on connection refusal, authentication errors, and non-transient failures.
- Strict lock discipline: NEVER sleep while holding the InferenceGate lock.
- Cross-specialist and restart-durable retry accounting.
"""
from __future__ import annotations

import errno
import logging
import random
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable, TypeVar

logger = logging.getLogger(__name__)

# Retry configuration constants
MAX_TRANSPORT_RETRIES_PER_OPERATION: int = 2
MAX_TRANSPORT_RETRIES_PER_INVESTIGATION: int = 4
INITIAL_BACKOFF_SECONDS: float = 1.0
MAX_BACKOFF_SECONDS: float = 8.0
BACKOFF_FACTOR: float = 2.0
JITTER_RATIO: float = 0.25  # ±25%

T = TypeVar("T")


def is_transient_transport_error(exc: Exception) -> bool:
    """Determine if an exception is an eligible transient transport error for retry.

    Eligible:
    - Inference timeout (socket.timeout, TimeoutError)
    - Temporary connection reset (ConnectionResetError, ECONNRESET, EPIPE)

    Ineligible (Fail Fast):
    - Connection refused (ConnectionRefusedError, ECONNREFUSED)
    - HTTP 4xx client errors (e.g. 400 Bad Request, 401 Unauthorized, 403, 404, 422)
    - Schema validation errors (handled independently by schema correction)
    - Policy rejections
    """
    # Fail fast on circuit breaker open
    from backend.app.llm.circuit_breaker import CircuitBreakerOpenError
    if isinstance(exc, CircuitBreakerOpenError):
        return False

    # Fail fast on connection refused
    if isinstance(exc, ConnectionRefusedError):
        return False
    if isinstance(exc, OSError) and getattr(exc, "errno", None) == errno.ECONNREFUSED:
        return False

    # Timeouts are transient & retryable
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return True

    # Connection resets are transient & retryable
    if isinstance(exc, ConnectionResetError):
        return True
    if isinstance(exc, BrokenPipeError):
        return True
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (
        errno.ECONNRESET,
        getattr(errno, "ETIMEDOUT", 60),
        getattr(errno, "EPIPE", 32),
    ):
        return True

    msg = str(exc).lower()
    # Check for HTTP 4xx errors - never retry
    if "http 4" in msg or "status: 4" in msg or "status 4" in msg:
        return False

    if "connection reset" in msg or "broken pipe" in msg:
        return True

    return False


def calculate_backoff(
    attempt: int,
    jitter: float | None = None,
    initial_backoff: float = INITIAL_BACKOFF_SECONDS,
    max_backoff: float = MAX_BACKOFF_SECONDS,
    factor: float = BACKOFF_FACTOR,
) -> float:
    """Calculate exponential backoff delay with ±25% random or deterministic jitter.

    Parameters:
        attempt: 1-based retry attempt number (1 for first retry, 2 for second).
        jitter: Optional fixed jitter offset in [-0.25, 0.25] for deterministic testing.
                If None, a random uniform value in [-0.25, 0.25] is generated.
        initial_backoff: Base delay for attempt 1 (default: 1.0s).
        max_backoff: Upper bound for base delay (default: 8.0s).
        factor: Exponential multiplier (default: 2.0).

    Returns:
        Delay in seconds, bounded and jittered.
    """
    if attempt < 1:
        attempt = 1

    base = min(max_backoff, initial_backoff * (factor ** (attempt - 1)))

    if jitter is not None:
        delta = max(-JITTER_RATIO, min(JITTER_RATIO, float(jitter)))
    else:
        delta = random.uniform(-JITTER_RATIO, JITTER_RATIO)

    delay = base * (1.0 + delta)
    return max(0.01, delay)


class InvestigationRetryTracker:
    """Thread-safe tracker for investigation-wide transport retry accounting.

    Enforces that across all specialists and nested operations in a single
    investigation, at most MAX_TRANSPORT_RETRIES_PER_INVESTIGATION (4) retries
    are consumed.
    """

    def __init__(
        self,
        investigation_id: str,
        initial_retries: int = 0,
        max_investigation_retries: int = MAX_TRANSPORT_RETRIES_PER_INVESTIGATION,
    ) -> None:
        self.investigation_id = investigation_id
        self._lock = threading.Lock()
        self._retries_used: int = initial_retries
        self._max_retries: int = max_investigation_retries
        self._retry_records: list[dict[str, Any]] = []

    @property
    def retries_used(self) -> int:
        with self._lock:
            return self._retries_used

    @property
    def retries_remaining(self) -> int:
        with self._lock:
            return max(0, self._max_retries - self._retries_used)

    def can_retry_investigation(self) -> bool:
        """True if the investigation has remaining retry budget."""
        with self._lock:
            return self._retries_used < self._max_retries

    def record_retry(
        self,
        caller: str,
        attempt: int,
        error_type: str,
        error_detail: str,
        backoff_seconds: float,
    ) -> dict[str, Any]:
        """Record an in-process retry attempt and increment global counter."""
        with self._lock:
            self._retries_used += 1
            record = {
                "investigation_id": self.investigation_id,
                "caller": caller,
                "attempt": attempt,
                "error_type": error_type,
                "error_detail": error_detail[:256],
                "backoff_seconds": round(backoff_seconds, 3),
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "total_investigation_retries": self._retries_used,
            }
            self._retry_records.append(record)
            return record

    def get_records(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._retry_records)


_ACTIVE_RETRY_TRACKERS: dict[str, InvestigationRetryTracker] = {}
_TRACKERS_LOCK = threading.Lock()


def get_investigation_retry_tracker(
    investigation_id: str,
    initial_retries: int = 0,
) -> InvestigationRetryTracker:
    """Retrieve or create the active in-process InvestigationRetryTracker for an investigation."""
    with _TRACKERS_LOCK:
        if investigation_id not in _ACTIVE_RETRY_TRACKERS:
            _ACTIVE_RETRY_TRACKERS[investigation_id] = InvestigationRetryTracker(
                investigation_id=investigation_id,
                initial_retries=initial_retries,
            )
        else:
            # If loaded from checkpoint with higher retries, synchronize
            tracker = _ACTIVE_RETRY_TRACKERS[investigation_id]
            if initial_retries > tracker.retries_used:
                with tracker._lock:
                    tracker._retries_used = max(tracker._retries_used, initial_retries)
        return _ACTIVE_RETRY_TRACKERS[investigation_id]


def reset_investigation_retry_trackers() -> None:
    """Clear all active in-process retry trackers (test isolation)."""
    with _TRACKERS_LOCK:
        _ACTIVE_RETRY_TRACKERS.clear()


def execute_with_retry(
    operation: Callable[[float], T],
    caller: str,
    investigation_id: str,
    deadline_tracker: Any = None,
    investigation_deadline_tracker: Any = None,
    max_operation_retries: int = MAX_TRANSPORT_RETRIES_PER_OPERATION,
    retry_tracker: InvestigationRetryTracker | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    jitter: float | None = None,
) -> tuple[T, list[dict[str, Any]]]:
    """Execute a callable operation with bounded retries and exponential backoff.

    Guarantees:
    - Never sleeps while holding the InferenceGate lock.
    - Obeys per-operation retry limit (max 2 retries = 3 attempts total).
    - Obeys investigation-wide retry limit (max 4 retries total across all nodes).
    - Never retries if operation or investigation deadline does not permit.
    - Fails fast on non-transient errors (e.g. ConnectionRefusedError).

    Parameters:
        operation: Callable taking timeout (float seconds) and returning result T.
        caller: Identifier of the invoking specialist/node.
        investigation_id: Investigation ID for accounting.
        deadline_tracker: Specialist DeadlineTracker or None.
        investigation_deadline_tracker: InvestigationDeadlineTracker or None.
        max_operation_retries: Maximum transport retries for this operation (default: 2).
        retry_tracker: Optional pre-configured InvestigationRetryTracker.
        sleep_fn: Sleep function (injectable for testing).
        jitter: Deterministic jitter offset for testing.

    Returns:
        Tuple of (result, list_of_new_retry_records).

    Raises:
        Exception: The final exception when retries are exhausted or on non-transient error.
    """
    tracker = retry_tracker or get_investigation_retry_tracker(investigation_id)
    new_records: list[dict[str, Any]] = []
    operation_attempts = 0
    actual_sleep = sleep_fn if sleep_fn is not None else time.sleep

    while True:
        operation_attempts += 1

        # Compute remaining time for this attempt
        rem = 120.0
        if deadline_tracker:
            rem = min(rem, getattr(deadline_tracker, "remaining", rem))
        if investigation_deadline_tracker:
            rem = min(rem, getattr(investigation_deadline_tracker, "remaining", rem))

        if rem <= 0.0:
            if investigation_deadline_tracker and getattr(investigation_deadline_tracker, "expired", False):
                raise TimeoutError(f"Investigation deadline expired (remaining: {rem:.2f}s)")
            raise TimeoutError(f"Specialist deadline expired (remaining: {rem:.2f}s)")

        # Check deadlines before retry attempts (preserves caller initial deadline check count)
        if operation_attempts > 1:
            if deadline_tracker and getattr(deadline_tracker, "expired", False):
                raise TimeoutError(f"Specialist deadline expired before attempt {operation_attempts}")
            if investigation_deadline_tracker and getattr(investigation_deadline_tracker, "expired", False):
                raise TimeoutError(f"Investigation deadline expired before attempt {operation_attempts}")

        try:
            result = operation(rem)
            return result, new_records
        except Exception as exc:
            # Check eligibility for retry
            if not is_transient_transport_error(exc):
                # Non-transient failure -> fail fast
                logger.info(
                    "Non-transient error (%s: %s) for %s; failing fast without retry",
                    type(exc).__name__, exc, caller,
                )
                raise exc

            # Check per-operation retry budget (operation_attempts - 1 is current retries)
            retries_attempted = operation_attempts - 1
            if retries_attempted >= max_operation_retries:
                logger.warning(
                    "Per-operation retry limit reached for %s (%d retries exhausted)",
                    caller, max_operation_retries,
                )
                raise exc

            # Check investigation-wide retry budget
            if not tracker.can_retry_investigation():
                logger.warning(
                    "Investigation retry budget exhausted (%d/%d used) for %s",
                    tracker.retries_used, MAX_TRANSPORT_RETRIES_PER_INVESTIGATION, caller,
                )
                raise exc

            # Compute backoff with jitter
            retry_index = retries_attempted + 1  # 1 for 1st retry, 2 for 2nd retry
            backoff = calculate_backoff(retry_index, jitter=jitter)

            # Check if deadline permits sleeping + minimal execution
            cur_rem = rem
            if deadline_tracker:
                cur_rem = min(cur_rem, getattr(deadline_tracker, "remaining", cur_rem))
            if investigation_deadline_tracker:
                cur_rem = min(cur_rem, getattr(investigation_deadline_tracker, "remaining", cur_rem))

            if cur_rem <= backoff:
                logger.warning(
                    "Deadline does not permit backoff sleep (remaining: %.2fs, backoff: %.2fs) for %s",
                    cur_rem, backoff, caller,
                )
                raise exc

            # Record retry attempt
            record = tracker.record_retry(
                caller=caller,
                attempt=retry_index,
                error_type=type(exc).__name__,
                error_detail=str(exc),
                backoff_seconds=backoff,
            )
            new_records.append(record)
            try:
                from backend.app.observability.metrics import INFERENCE_TRANSPORT_RETRIES_TOTAL
                c = caller.lower()
                spec = (
                    "phishing" if "phish" in c
                    else ("malware" if "malware" in c
                    else ("network" if "network" in c
                    else ("response_planner" if "planner" in c else "unknown")))
                )
                INFERENCE_TRANSPORT_RETRIES_TOTAL.inc(labels={"specialist": spec})
            except Exception:
                pass

            logger.info(
                "Transient error (%s) on %s. Sleeping %.2fs (op retry %d/%d, inv total %d/%d) before retry",
                type(exc).__name__, caller, backoff, retry_index, max_operation_retries,
                tracker.retries_used, MAX_TRANSPORT_RETRIES_PER_INVESTIGATION,
            )

            # Sleep OUTSIDE the inference gate
            actual_sleep(backoff)
