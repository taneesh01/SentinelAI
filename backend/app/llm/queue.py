"""
Controlled inference queue and concurrency gate for local LLM execution.

Phase 13.1 §2:
- Enforces strict serial access to local Ollama inference slots.
- Prevents concurrent requests from competing for a single Ollama execution slot.
- Tracks queue depth, queue wait latency, and active caller identity.
- Thread-safe and compatible with both LangGraph synchronous workers and async FastAPI.
"""
from __future__ import annotations

import logging
import threading
import time
from contextlib import contextmanager
from typing import Generator

logger = logging.getLogger(__name__)


class InferenceGate:
    """Thread-safe mutual exclusion gate for local Ollama inference."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._queue_lock = threading.Lock()
        self._active_caller: str | None = None
        self._active_start_time: float | None = None
        self._waiting_count: int = 0
        self._total_requests: int = 0
        self._total_queue_wait_ms: float = 0.0

    @property
    def is_busy(self) -> bool:
        """True if an inference call is currently occupying the slot."""
        return self._active_caller is not None

    @property
    def waiting_count(self) -> int:
        """Number of requests currently waiting in queue for the inference slot."""
        with self._queue_lock:
            return self._waiting_count

    @property
    def active_caller(self) -> str | None:
        """Identifier of the caller currently holding the inference slot."""
        return self._active_caller

    def get_stats(self) -> dict[str, int | float | str | None]:
        """Snapshot operational metrics for telemetry reporting."""
        with self._queue_lock:
            waiting = self._waiting_count
            total = self._total_requests
            avg_wait = (self._total_queue_wait_ms / total) if total > 0 else 0.0

        return {
            "is_busy": self.is_busy,
            "active_caller": self._active_caller,
            "waiting_requests": waiting,
            "total_requests": total,
            "avg_queue_wait_ms": round(avg_wait, 2),
            "active_duration_s": round(time.monotonic() - self._active_start_time, 2)
            if self._active_start_time is not None
            else 0.0,
        }

    @contextmanager
    def acquire(
        self,
        caller: str = "unknown",
        timeout: float = 180.0,
    ) -> Generator[float, None, None]:
        """Acquire exclusive access to the single Ollama inference slot.

        Yields:
            wait_duration_ms: Float milliseconds spent waiting in the queue before acquisition.

        Raises:
            TimeoutError: If waiting in queue exceeds the specified timeout.
        """
        enqueue_time = time.monotonic()
        with self._queue_lock:
            self._waiting_count += 1
            queue_position = self._waiting_count

        if queue_position > 1:
            logger.info(
                "Inference queue: '%s' queued at position #%d (active: '%s')",
                caller,
                queue_position,
                self._active_caller,
            )

        acquired = False
        try:
            # Blocking acquire with timeout
            acquired = self._lock.acquire(blocking=True, timeout=timeout)
            if not acquired:
                elapsed_s = time.monotonic() - enqueue_time
                raise TimeoutError(
                    f"Inference queue timeout: '{caller}' waited {elapsed_s:.1f}s for inference slot without acquisition."
                )

            wait_duration_ms = (time.monotonic() - enqueue_time) * 1000.0
            self._active_caller = caller
            self._active_start_time = time.monotonic()

            with self._queue_lock:
                self._total_requests += 1
                self._total_queue_wait_ms += wait_duration_ms

            if wait_duration_ms > 100.0:
                logger.info(
                    "Inference queue: '%s' acquired slot after waiting %.1fms",
                    caller,
                    wait_duration_ms,
                )

            yield wait_duration_ms
        finally:
            with self._queue_lock:
                self._waiting_count = max(0, self._waiting_count - 1)

            if acquired:
                self._active_caller = None
                self._active_start_time = None
                self._lock.release()


# Global singleton inference gate across the process
_GLOBAL_INFERENCE_GATE = InferenceGate()


def get_inference_gate() -> InferenceGate:
    """Return the global process-wide InferenceGate."""
    return _GLOBAL_INFERENCE_GATE


@contextmanager
def acquire_inference_slot(
    caller: str = "unknown",
    timeout: float = 180.0,
) -> Generator[float, None, None]:
    """Convenience context manager for acquiring the global inference slot."""
    gate = get_inference_gate()
    with gate.acquire(caller=caller, timeout=timeout) as wait_ms:
        yield wait_ms
