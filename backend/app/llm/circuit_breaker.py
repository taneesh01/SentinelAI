"""
Ollama Inference Circuit Breaker.

Phase 14.3.4:
- In-process, thread-safe circuit breaker protecting local Ollama inference.
- Circuit states: CLOSED, OPEN, HALF_OPEN.
- Thresholds:
  - 3 consecutive connection failures trigger OPEN.
  - >50% inference timeouts within rolling 60-second window triggers OPEN (min 4 samples).
  - 30-second cooldown in OPEN state before transitioning to HALF_OPEN.
  - 2-second timeout on health recovery probe (/api/tags).
- Single-flight synchronization in HALF_OPEN: exactly one probe in flight at a time;
  competing inference requests fail fast.
- Lock discipline: never hold the breaker state lock during network calls, inference,
  probes, or sleep.
"""
from __future__ import annotations

import collections
import http.client
import logging
import threading
import time
from enum import Enum
from typing import Any, Callable
from urllib.parse import urlparse

from backend.app.core.config import get_settings

logger = logging.getLogger(__name__)

# Configurable threshold constants
CONSECUTIVE_CONNECTION_FAILURES_THRESHOLD: int = 3
TIMEOUT_RATIO_THRESHOLD: float = 0.50  # More than 50% timeouts
TIMEOUT_WINDOW_SECONDS: float = 60.0
MIN_SAMPLES_FOR_TIMEOUT_RATIO: int = 4  # Documented minimum sample requirement
OPEN_COOLDOWN_SECONDS: float = 30.0
HEALTH_PROBE_TIMEOUT_SECONDS: float = 2.0


def _emit_transition(from_st: CircuitState, to_st: CircuitState) -> None:
    """Record Prometheus transition metrics and update state gauges."""
    try:
        from backend.app.observability.metrics import (
            CIRCUIT_BREAKER_STATE,
            CIRCUIT_BREAKER_TRANSITIONS_TOTAL,
        )
        CIRCUIT_BREAKER_TRANSITIONS_TOTAL.inc(
            labels={"from_state": from_st.value.lower(), "to_state": to_st.value.lower()}
        )
        CIRCUIT_BREAKER_STATE.set(1.0, labels={"circuit_state": to_st.value.lower()})
        CIRCUIT_BREAKER_STATE.set(0.0, labels={"circuit_state": from_st.value.lower()})
    except Exception:
        pass


class CircuitState(str, Enum):
    """States of the Ollama inference circuit breaker."""
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreakerOpenError(RuntimeError):
    """Raised when an inference call is rejected because the circuit breaker is OPEN or busy probing."""

    def __init__(
        self,
        message: str = "Ollama circuit breaker is OPEN; request rejected to protect local runtime",
        state: CircuitState = CircuitState.OPEN,
    ) -> None:
        super().__init__(message)
        self.state = state


class OllamaCircuitBreaker:
    """Thread-safe, process-local circuit breaker for local Ollama inference."""

    def __init__(
        self,
        consecutive_failure_threshold: int = CONSECUTIVE_CONNECTION_FAILURES_THRESHOLD,
        timeout_ratio_threshold: float = TIMEOUT_RATIO_THRESHOLD,
        timeout_window_seconds: float = TIMEOUT_WINDOW_SECONDS,
        min_samples_for_timeout: int = MIN_SAMPLES_FOR_TIMEOUT_RATIO,
        cooldown_seconds: float = OPEN_COOLDOWN_SECONDS,
        probe_timeout_seconds: float = HEALTH_PROBE_TIMEOUT_SECONDS,
        time_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.consecutive_failure_threshold = consecutive_failure_threshold
        self.timeout_ratio_threshold = timeout_ratio_threshold
        self.timeout_window_seconds = timeout_window_seconds
        self.min_samples_for_timeout = min_samples_for_timeout
        self.cooldown_seconds = cooldown_seconds
        self.probe_timeout_seconds = probe_timeout_seconds
        self._time_fn = time_fn

        self._lock = threading.Lock()
        self._state: CircuitState = CircuitState.CLOSED
        self._consecutive_connection_failures: int = 0
        self._opened_at: float | None = None
        self._probing: bool = False
        # Rolling window storing (timestamp, outcome) where outcome in ("success", "timeout", "conn_failure")
        self._window: collections.deque[tuple[float, str]] = collections.deque()

    @property
    def state(self) -> CircuitState:
        with self._lock:
            self._evaluate_state_under_lock()
            return self._state

    @property
    def consecutive_failures(self) -> int:
        with self._lock:
            return self._consecutive_connection_failures

    @property
    def opened_at(self) -> float | None:
        with self._lock:
            return self._opened_at

    def _evaluate_state_under_lock(self) -> None:
        """Evaluate if OPEN has passed the cooldown window to allow HALF_OPEN."""
        now = self._time_fn()
        if self._state == CircuitState.OPEN:
            if self._opened_at is not None and (now - self._opened_at) >= self.cooldown_seconds:
                self._state = CircuitState.HALF_OPEN
                self._probing = False
                _emit_transition(CircuitState.OPEN, CircuitState.HALF_OPEN)
                logger.info(
                    "Circuit breaker cooldown elapsed (%.1fs). Transitioned from OPEN to HALF_OPEN",
                    self.cooldown_seconds,
                )

    def _prune_window_under_lock(self, now: float) -> None:
        """Evict outcomes outside the rolling time window."""
        cutoff = now - self.timeout_window_seconds
        while self._window and self._window[0][0] < cutoff:
            self._window.popleft()

    def _check_timeout_ratio_under_lock(self, now: float) -> bool:
        """Check if rolling window exceeds the timeout ratio threshold."""
        self._prune_window_under_lock(now)
        total = len(self._window)
        if total < self.min_samples_for_timeout:
            return False

        timeouts = sum(1 for _, outcome in self._window if outcome == "timeout")
        ratio = timeouts / total
        return ratio > self.timeout_ratio_threshold

    def record_success(self) -> None:
        """Record successful inference response."""
        now = self._time_fn()
        with self._lock:
            self._consecutive_connection_failures = 0
            self._window.append((now, "success"))
            self._prune_window_under_lock(now)
            if self._state == CircuitState.HALF_OPEN:
                self._state = CircuitState.CLOSED
                self._opened_at = None
                self._probing = False
                _emit_transition(CircuitState.HALF_OPEN, CircuitState.CLOSED)
                logger.info("Circuit breaker received successful inference in HALF_OPEN; transitioned to CLOSED")

    def record_connection_failure(self, exc: Exception | None = None) -> None:
        """Record a connection failure (e.g. ConnectionRefusedError, unreachable host)."""
        now = self._time_fn()
        with self._lock:
            self._consecutive_connection_failures += 1
            self._window.append((now, "conn_failure"))
            self._prune_window_under_lock(now)

            if self._state == CircuitState.HALF_OPEN:
                self._state = CircuitState.OPEN
                self._opened_at = now
                self._probing = False
                _emit_transition(CircuitState.HALF_OPEN, CircuitState.OPEN)
                logger.warning("Recovery probe or request failed in HALF_OPEN; returning to OPEN state")
            elif self._state == CircuitState.CLOSED:
                if self._consecutive_connection_failures >= self.consecutive_failure_threshold:
                    self._state = CircuitState.OPEN
                    self._opened_at = now
                    _emit_transition(CircuitState.CLOSED, CircuitState.OPEN)
                    logger.warning(
                        "Circuit breaker tripped to OPEN after %d consecutive connection failures",
                        self._consecutive_connection_failures,
                    )

    def record_timeout(self) -> None:
        """Record an inference timeout."""
        now = self._time_fn()
        with self._lock:
            self._window.append((now, "timeout"))
            if self._state == CircuitState.HALF_OPEN:
                self._state = CircuitState.OPEN
                self._opened_at = now
                self._probing = False
                _emit_transition(CircuitState.HALF_OPEN, CircuitState.OPEN)
                logger.warning("Request timed out in HALF_OPEN; returning circuit breaker to OPEN")
            elif self._state == CircuitState.CLOSED:
                if self._check_timeout_ratio_under_lock(now):
                    self._state = CircuitState.OPEN
                    self._opened_at = now
                    _emit_transition(CircuitState.CLOSED, CircuitState.OPEN)
                    total = len(self._window)
                    timeouts = sum(1 for _, outcome in self._window if outcome == "timeout")
                    logger.warning(
                        "Circuit breaker tripped to OPEN: %d/%d timeouts (%.1f%%) in rolling %ds window",
                        timeouts,
                        total,
                        (timeouts / total) * 100.0,
                        self.timeout_window_seconds,
                    )

    def before_request(
        self,
        probe_fn: Callable[[], bool] | None = None,
    ) -> None:
        """Gate check before acquiring the inference slot.

        Raises:
            CircuitBreakerOpenError: If the circuit is OPEN or in HALF_OPEN with probe in progress.
        """
        now = self._time_fn()
        must_probe = False

        with self._lock:
            self._evaluate_state_under_lock()

            if self._state == CircuitState.OPEN:
                cooldown_remaining = max(
                    0.0,
                    self.cooldown_seconds - (now - (self._opened_at or now)),
                )
                raise CircuitBreakerOpenError(
                    f"Ollama circuit breaker is OPEN; request rejected (cooldown remaining: {cooldown_remaining:.1f}s)",
                    state=CircuitState.OPEN,
                )

            elif self._state == CircuitState.HALF_OPEN:
                if not self._probing:
                    # Claim the single recovery probe flight
                    self._probing = True
                    must_probe = True
                else:
                    # Another thread is actively executing the recovery probe
                    raise CircuitBreakerOpenError(
                        "Ollama circuit breaker is HALF_OPEN and recovery probe is currently in-flight; competing request rejected",
                        state=CircuitState.HALF_OPEN,
                    )

        # If we claimed the probe flight, execute it OUTSIDE the lock
        if must_probe:
            effective_probe = probe_fn or self.default_health_probe
            probe_success = False
            try:
                probe_success = effective_probe()
            except Exception as exc:
                logger.warning("Ollama health recovery probe raised exception: %s", exc)
                probe_success = False

            now_after_probe = self._time_fn()
            with self._lock:
                self._probing = False
                if probe_success:
                    self._state = CircuitState.CLOSED
                    self._opened_at = None
                    self._consecutive_connection_failures = 0
                    self._window.clear()
                    logger.info("Ollama recovery probe succeeded; circuit breaker transitioned to CLOSED")
                else:
                    self._state = CircuitState.OPEN
                    self._opened_at = now_after_probe
                    logger.warning("Ollama recovery probe failed; circuit breaker restarted OPEN cooldown")
                    raise CircuitBreakerOpenError(
                        "Ollama recovery probe failed; circuit breaker remains OPEN",
                        state=CircuitState.OPEN,
                    )

    def default_health_probe(self) -> bool:
        """Perform a lightweight connectivity probe to Ollama /api/tags."""
        settings = get_settings()
        parsed = urlparse(settings.ollama_base_url)
        host = parsed.hostname or "localhost"
        port = parsed.port or 11434

        conn = http.client.HTTPConnection(host, port, timeout=self.probe_timeout_seconds)
        try:
            conn.request("GET", "/api/tags")
            resp = conn.getresponse()
            if resp.status == 200:
                resp.read()
                return True
            return False
        except Exception:
            return False
        finally:
            conn.close()

    def reset(self) -> None:
        """Reset the circuit breaker to clean CLOSED state (test isolation)."""
        with self._lock:
            self._state = CircuitState.CLOSED
            self._consecutive_connection_failures = 0
            self._opened_at = None
            self._probing = False
            self._window.clear()


# Global in-memory singleton
_GLOBAL_CIRCUIT_BREAKER = OllamaCircuitBreaker()


def get_circuit_breaker() -> OllamaCircuitBreaker:
    """Return the process-wide Ollama circuit breaker singleton."""
    return _GLOBAL_CIRCUIT_BREAKER


def reset_circuit_breaker() -> None:
    """Reset the global circuit breaker to CLOSED (test isolation)."""
    _GLOBAL_CIRCUIT_BREAKER.reset()
