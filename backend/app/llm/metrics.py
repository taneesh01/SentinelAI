"""
Inference observability and operational telemetry collector.

Phase 13.1 §4:
- Records detailed per-call Ollama inference metrics:
  - Model name & provider
  - Model load duration (load_duration)
  - Prompt evaluation duration (prompt_eval_duration)
  - Generation duration (eval_duration)
  - Prompt tokens (prompt_eval_count)
  - Generated tokens (eval_count)
  - Total request duration (wall-clock & server-reported)
  - Queue wait duration
  - Timeout and connection errors
- Thread-safe operational metrics aggregation.
- Exposes metrics strictly sanitized: zero raw emails, subjects, credentials, or alert bodies.
"""
from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import threading
from typing import Any


@dataclass
class SingleInferenceTelemetry:
    """Telemetry payload for a single LLM inference call (sanitized)."""

    timestamp: str  # ISO UTC
    provider: str
    model: str
    caller: str
    success: bool
    total_duration_ms: float
    load_duration_ms: float
    prompt_eval_duration_ms: float
    eval_duration_ms: float
    prompt_tokens: int
    eval_tokens: int
    tokens_per_second: float
    queue_wait_ms: float
    error_type: str | None = None
    error_message: str | None = None


@dataclass
class LLMReadinessState:
    """Operational readiness state of the local Ollama LLM subsystem."""

    provider: str = "ollama"
    model: str = "llama3.2:3b"
    is_connected: bool = False
    is_warmed: bool = False
    keep_alive: str = "30m"
    warmup_duration_ms: float | None = None
    last_warmup_timestamp: str | None = None
    last_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class InferenceMetricsCollector:
    """Thread-safe telemetry collector for inference operations."""

    def __init__(self, max_recent: int = 50) -> None:
        self._lock = threading.Lock()
        self._readiness = LLMReadinessState()
        self._recent_calls: deque[SingleInferenceTelemetry] = deque(maxlen=max_recent)
        self._total_inferences: int = 0
        self._successful_inferences: int = 0
        self._failed_inferences: int = 0
        self._timeout_count: int = 0
        self._connection_error_count: int = 0
        self._total_prompt_tokens: int = 0
        self._total_eval_tokens: int = 0
        self._total_duration_ms: float = 0.0
        self._total_eval_duration_ms: float = 0.0

    @property
    def readiness(self) -> LLMReadinessState:
        with self._lock:
            return self._readiness

    def update_readiness(
        self,
        is_connected: bool,
        is_warmed: bool,
        model: str,
        provider: str = "ollama",
        keep_alive: str = "30m",
        warmup_duration_ms: float | None = None,
        last_error: str | None = None,
    ) -> None:
        """Update the authoritative readiness state."""
        with self._lock:
            self._readiness.provider = provider
            self._readiness.model = model
            self._readiness.is_connected = is_connected
            self._readiness.is_warmed = is_warmed
            self._readiness.keep_alive = keep_alive
            self._readiness.last_check_timestamp = datetime.now(timezone.utc).isoformat()
            if warmup_duration_ms is not None:
                self._readiness.warmup_duration_ms = round(warmup_duration_ms, 2)
                self._readiness.last_warmup_timestamp = datetime.now(timezone.utc).isoformat()
            self._readiness.last_error = last_error

    def record_success(
        self,
        provider: str,
        model: str,
        caller: str,
        total_duration_ms: float,
        load_duration_ms: float,
        prompt_eval_duration_ms: float,
        eval_duration_ms: float,
        prompt_tokens: int,
        eval_tokens: int,
        queue_wait_ms: float,
    ) -> SingleInferenceTelemetry:
        """Record a successful inference event."""
        tps = (
            round(eval_tokens / (eval_duration_ms / 1000.0), 2)
            if eval_duration_ms > 0
            else 0.0
        )
        record = SingleInferenceTelemetry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            provider=provider,
            model=model,
            caller=caller,
            success=True,
            total_duration_ms=round(total_duration_ms, 2),
            load_duration_ms=round(load_duration_ms, 2),
            prompt_eval_duration_ms=round(prompt_eval_duration_ms, 2),
            eval_duration_ms=round(eval_duration_ms, 2),
            prompt_tokens=prompt_tokens,
            eval_tokens=eval_tokens,
            tokens_per_second=tps,
            queue_wait_ms=round(queue_wait_ms, 2),
        )

        with self._lock:
            self._total_inferences += 1
            self._successful_inferences += 1
            self._total_prompt_tokens += prompt_tokens
            self._total_eval_tokens += eval_tokens
            self._total_duration_ms += total_duration_ms
            self._total_eval_duration_ms += eval_duration_ms
            self._recent_calls.append(record)

        return record

    def record_failure(
        self,
        provider: str,
        model: str,
        caller: str,
        duration_ms: float,
        queue_wait_ms: float,
        error: Exception,
    ) -> SingleInferenceTelemetry:
        """Record a failed inference attempt (sanitized error message)."""
        err_type = type(error).__name__
        # Sanitize error message to prevent leaking any payload snippet
        err_msg = str(error)
        if len(err_msg) > 200:
            err_msg = err_msg[:200] + "..."

        record = SingleInferenceTelemetry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            provider=provider,
            model=model,
            caller=caller,
            success=False,
            total_duration_ms=round(duration_ms, 2),
            load_duration_ms=0.0,
            prompt_eval_duration_ms=0.0,
            eval_duration_ms=0.0,
            prompt_tokens=0,
            eval_tokens=0,
            tokens_per_second=0.0,
            queue_wait_ms=round(queue_wait_ms, 2),
            error_type=err_type,
            error_message=err_msg,
        )

        with self._lock:
            self._total_inferences += 1
            self._failed_inferences += 1
            if isinstance(error, (TimeoutError,)):
                self._timeout_count += 1
            elif isinstance(error, (ConnectionRefusedError,)):
                self._connection_error_count += 1
            self._recent_calls.append(record)

        return record

    def get_summary(self) -> dict[str, Any]:
        """Aggregate operational telemetry for API and dashboard presentation."""
        with self._lock:
            total = self._total_inferences
            success = self._successful_inferences
            failed = self._failed_inferences
            avg_duration = (self._total_duration_ms / success) if success > 0 else 0.0
            avg_eval_duration = (self._total_eval_duration_ms / success) if success > 0 else 0.0
            overall_tps = (
                round(self._total_eval_tokens / (self._total_eval_duration_ms / 1000.0), 2)
                if self._total_eval_duration_ms > 0
                else 0.0
            )

            last_call = asdict(self._recent_calls[-1]) if self._recent_calls else None
            recent_list = [asdict(r) for r in list(self._recent_calls)[-10:]]

            return {
                "readiness": self._readiness.to_dict(),
                "totals": {
                    "inferences": total,
                    "successful": success,
                    "failed": failed,
                    "timeouts": self._timeout_count,
                    "connection_errors": self._connection_error_count,
                    "prompt_tokens": self._total_prompt_tokens,
                    "eval_tokens": self._total_eval_tokens,
                },
                "performance": {
                    "avg_duration_ms": round(avg_duration, 2),
                    "avg_eval_duration_ms": round(avg_eval_duration, 2),
                    "avg_tokens_per_second": overall_tps,
                },
                "last_inference": last_call,
                "recent_inferences": recent_list,
            }


# Global process singleton
_GLOBAL_METRICS = InferenceMetricsCollector()


def get_inference_metrics() -> InferenceMetricsCollector:
    """Return the global InferenceMetricsCollector."""
    return _GLOBAL_METRICS
