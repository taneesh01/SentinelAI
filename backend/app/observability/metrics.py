"""
Prometheus Metrics Engine & Strict Cardinality Registry.

Phase 14.4:
- In-memory, thread-safe, zero-external-dependency Prometheus exposition engine.
- Supports Counter, Gauge, and Histogram metric primitives.
- Strict bounded label cardinality:
  - Whitelisted label names only.
  - Whitelisted/normalized label values only (rejects IPs, usernames, IDs, emails, raw evidence).
- Exposes canonical Prometheus text format (text/plain; version=0.0.4).
"""
from __future__ import annotations

import collections
import re
import threading
from typing import Any, Sequence

# Default histogram bucket boundaries
DEFAULT_HISTOGRAM_BUCKETS: tuple[float, ...] = (
    0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 180.0, float("inf")
)

# Label security whitelist
ALLOWED_LABEL_NAMES: set[str] = {
    "specialist",
    "operation",
    "outcome",
    "failure_type",
    "circuit_state",
    "from_state",
    "to_state",
    "decision",
    "status",
    "reason",
    "recovery_type",
}

# Strict enumeration whitelists for label values to prevent high cardinality / data leakage
LABEL_VALUE_WHITELISTS: dict[str, set[str]] = {
    "specialist": {"phishing", "malware", "network", "supervisor", "response_planner", "all", "unknown"},
    "operation": {"http_request", "read", "write", "claim", "checkpoint", "reconciliation", "probe", "inference", "unknown"},
    "outcome": {"success", "failure", "timeout", "completed", "inconclusive", "failed", "degraded", "indeterminate", "rejected", "unknown"},
    "failure_type": {"timeout", "connection_refused", "connection_reset", "circuit_open", "schema_error", "rate_limit", "unknown"},
    "circuit_state": {"closed", "open", "half_open", "unknown"},
    "from_state": {"closed", "open", "half_open", "unknown"},
    "to_state": {"closed", "open", "half_open", "unknown"},
    "decision": {"approved", "rejected", "unknown"},
    "status": {"queued", "processing", "completed", "failed", "corrupted", "indeterminate", "unknown"},
    "reason": {"capacity", "rate_limit", "validation", "unknown"},
    "recovery_type": {"startup_reconcile", "lease_reclaim", "unknown"},
}

_NAME_PATTERN = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")


def _sanitize_labels(
    allowed_label_names: tuple[str, ...],
    labels: dict[str, str] | None,
) -> tuple[tuple[str, str], ...]:
    """Validate and sanitize labels against whitelists, normalizing invalid values."""
    if not allowed_label_names:
        return ()

    if not labels:
        return tuple((k, "unknown") for k in allowed_label_names)

    sanitized: list[tuple[str, str]] = []
    for k in allowed_label_names:
        if k not in ALLOWED_LABEL_NAMES:
            continue
        raw_val = str(labels.get(k, "unknown")).lower().strip()
        val_whitelist = LABEL_VALUE_WHITELISTS.get(k)
        if val_whitelist and raw_val in val_whitelist:
            sanitized.append((k, raw_val))
        else:
            sanitized.append((k, "unknown"))

    return tuple(sorted(sanitized))


def _format_label_str(label_pairs: tuple[tuple[str, str], ...]) -> str:
    """Format label pairs into Prometheus label format {key="value",...}."""
    if not label_pairs:
        return ""
    inner = ",".join(f'{k}="{v}"' for k, v in label_pairs)
    return f"{{{inner}}}"


class Metric:
    """Base class for Prometheus metrics."""

    def __init__(
        self,
        name: str,
        help_text: str,
        label_names: Sequence[str] = (),
        labelnames: Sequence[str] | None = None,
    ) -> None:
        if not _NAME_PATTERN.match(name):
            raise ValueError(f"Invalid metric name: {name}")
        self.name = name
        self.help_text = help_text
        self.label_names = tuple(labelnames if labelnames is not None else label_names)
        for ln in self.label_names:
            if ln not in ALLOWED_LABEL_NAMES:
                raise ValueError(f"Disallowed label name '{ln}' violates cardinality policy.")
        self._lock = threading.Lock()

    def reset(self) -> None:
        raise NotImplementedError

    def export(self) -> list[str]:
        raise NotImplementedError


class Counter(Metric):
    """Monotonically increasing cumulative counter."""

    def __init__(
        self,
        name: str,
        help_text: str,
        label_names: Sequence[str] = (),
        labelnames: Sequence[str] | None = None,
    ) -> None:
        super().__init__(name, help_text, label_names, labelnames=labelnames)
        self._values: dict[tuple[tuple[str, str], ...], float] = collections.defaultdict(float)

    def inc(self, amount: float = 1.0, labels: dict[str, str] | None = None) -> None:
        if amount < 0:
            raise ValueError("Counter increments must be non-negative")
        key = _sanitize_labels(self.label_names, labels)
        with self._lock:
            self._values[key] += amount

    def get(self, labels: dict[str, str] | None = None) -> float:
        key = _sanitize_labels(self.label_names, labels)
        with self._lock:
            return self._values.get(key, 0.0)

    def reset(self) -> None:
        with self._lock:
            self._values.clear()

    def export(self) -> list[str]:
        with self._lock:
            lines = [
                f"# HELP {self.name} {self.help_text}",
                f"# TYPE {self.name} counter",
            ]
            if not self._values:
                # Output a zero baseline if empty and no labels
                if not self.label_names:
                    lines.append(f"{self.name} 0.0")
            else:
                for label_pairs, val in sorted(self._values.items()):
                    lbl_str = _format_label_str(label_pairs)
                    lines.append(f"{self.name}{lbl_str} {val}")
            return lines


class Gauge(Metric):
    """Arbitrarily fluctuating numerical gauge."""

    def __init__(
        self,
        name: str,
        help_text: str,
        label_names: Sequence[str] = (),
        labelnames: Sequence[str] | None = None,
    ) -> None:
        super().__init__(name, help_text, label_names, labelnames=labelnames)
        self._values: dict[tuple[tuple[str, str], ...], float] = collections.defaultdict(float)

    def set(self, value: float, labels: dict[str, str] | None = None) -> None:
        key = _sanitize_labels(self.label_names, labels)
        with self._lock:
            self._values[key] = float(value)

    def inc(self, amount: float = 1.0, labels: dict[str, str] | None = None) -> None:
        key = _sanitize_labels(self.label_names, labels)
        with self._lock:
            self._values[key] += float(amount)

    def dec(self, amount: float = 1.0, labels: dict[str, str] | None = None) -> None:
        key = _sanitize_labels(self.label_names, labels)
        with self._lock:
            self._values[key] -= float(amount)

    def get(self, labels: dict[str, str] | None = None) -> float:
        key = _sanitize_labels(self.label_names, labels)
        with self._lock:
            return self._values.get(key, 0.0)

    def reset(self) -> None:
        with self._lock:
            self._values.clear()

    def export(self) -> list[str]:
        with self._lock:
            lines = [
                f"# HELP {self.name} {self.help_text}",
                f"# TYPE {self.name} gauge",
            ]
            if not self._values:
                if not self.label_names:
                    lines.append(f"{self.name} 0.0")
            else:
                for label_pairs, val in sorted(self._values.items()):
                    lbl_str = _format_label_str(label_pairs)
                    lines.append(f"{self.name}{lbl_str} {val}")
            return lines


class Histogram(Metric):
    """Cumulative histogram tracking observation distributions."""

    def __init__(
        self,
        name: str,
        help_text: str,
        label_names: Sequence[str] = (),
        labelnames: Sequence[str] | None = None,
        buckets: Sequence[float] = DEFAULT_HISTOGRAM_BUCKETS,
    ) -> None:
        super().__init__(name, help_text, label_names, labelnames=labelnames)
        # Ensure buckets sorted and end with +Inf
        cleaned_buckets = sorted(set(buckets))
        if not cleaned_buckets or cleaned_buckets[-1] != float("inf"):
            cleaned_buckets.append(float("inf"))
        self.buckets = tuple(cleaned_buckets)

        # Map from label_pairs to (bucket_counts, sum, count)
        self._sums: dict[tuple[tuple[str, str], ...], float] = collections.defaultdict(float)
        self._counts: dict[tuple[tuple[str, str], ...], int] = collections.defaultdict(int)
        self._bucket_counts: dict[tuple[tuple[str, str], ...], list[int]] = collections.defaultdict(
            lambda: [0] * len(self.buckets)
        )

    def observe(self, value: float, labels: dict[str, str] | None = None) -> None:
        key = _sanitize_labels(self.label_names, labels)
        val = float(value)
        with self._lock:
            self._sums[key] += val
            self._counts[key] += 1
            b_counts = self._bucket_counts[key]
            for i, upper in enumerate(self.buckets):
                if val <= upper:
                    b_counts[i] += 1

    def get_count(self, labels: dict[str, str] | None = None) -> int:
        key = _sanitize_labels(self.label_names, labels)
        with self._lock:
            return self._counts.get(key, 0)

    def get_sum(self, labels: dict[str, str] | None = None) -> float:
        key = _sanitize_labels(self.label_names, labels)
        with self._lock:
            return self._sums.get(key, 0.0)

    def reset(self) -> None:
        with self._lock:
            self._sums.clear()
            self._counts.clear()
            self._bucket_counts.clear()

    def export(self) -> list[str]:
        with self._lock:
            lines = [
                f"# HELP {self.name} {self.help_text}",
                f"# TYPE {self.name} histogram",
            ]
            if not self._counts:
                # If no observations, emit empty count and sum
                if not self.label_names:
                    for upper in self.buckets:
                        le_str = "+Inf" if upper == float("inf") else str(upper)
                        lines.append(f'{self.name}_bucket{{le="{le_str}"}} 0')
                    lines.append(f"{self.name}_sum 0.0")
                    lines.append(f"{self.name}_count 0")
            else:
                for label_pairs in sorted(self._counts.keys()):
                    b_counts = self._bucket_counts[label_pairs]
                    base_labels = dict(label_pairs)

                    for i, upper in enumerate(self.buckets):
                        cumulative_count = b_counts[i]
                        le_str = "+Inf" if upper == float("inf") else str(upper)
                        merged = dict(base_labels)
                        merged["le"] = le_str
                        sorted_lbl = tuple(sorted(merged.items()))
                        lines.append(f"{self.name}_bucket{_format_label_str(sorted_lbl)} {cumulative_count}")

                    lines.append(f"{self.name}_sum{_format_label_str(label_pairs)} {self._sums[label_pairs]}")
                    lines.append(f"{self.name}_count{_format_label_str(label_pairs)} {self._counts[label_pairs]}")

            return lines


class MetricsRegistry:
    """Central registry for Prometheus metrics."""

    def __init__(self) -> None:
        self._metrics: dict[str, Metric] = {}
        self._lock = threading.Lock()

    def register(self, metric: Metric) -> Metric:
        with self._lock:
            self._metrics[metric.name] = metric
            return metric

    def get(self, name: str) -> Metric | None:
        with self._lock:
            return self._metrics.get(name)

    def reset(self) -> None:
        with self._lock:
            for m in self._metrics.values():
                m.reset()

    def generate_prometheus_text(self) -> str:
        with self._lock:
            metric_list = list(self._metrics.values())

        lines: list[str] = []
        for m in metric_list:
            lines.extend(m.export())
        lines.append("")  # Trailing newline required by Prometheus exposition format
        return "\n".join(lines)


# Canonical Global Registry Singleton
_REGISTRY = MetricsRegistry()


def get_metrics_registry() -> MetricsRegistry:
    """Return the global MetricsRegistry."""
    return _REGISTRY


# ============================================================================
# Canonical SentinelAI Prometheus Metrics Catalog (§2, §3)
# ============================================================================

# 1. Application Health
APP_READINESS = _REGISTRY.register(
    Gauge("sentinelai_app_readiness", "1 if application is ready to process investigations, 0 otherwise")
)
APP_STARTUP_TOTAL = _REGISTRY.register(
    Counter("sentinelai_app_startup_total", "Total application startup events")
)
APP_SHUTDOWN_TOTAL = _REGISTRY.register(
    Counter("sentinelai_app_shutdown_total", "Total application shutdown events")
)
WORKERS_ACTIVE = _REGISTRY.register(
    Gauge("sentinelai_workers_active", "Number of active execution worker threads")
)
DB_CONNECTED = _REGISTRY.register(
    Gauge("sentinelai_db_connected", "1 if SQLite database is accessible and writable, 0 otherwise")
)

# 2. Investigation Lifecycle
INVESTIGATIONS_STARTED_TOTAL = _REGISTRY.register(
    Counter("sentinelai_investigations_started_total", "Total investigations started")
)
INVESTIGATIONS_COMPLETED_TOTAL = _REGISTRY.register(
    Counter("sentinelai_investigations_completed_total", "Total investigations completed by outcome", label_names=("outcome",))
)
INVESTIGATION_DURATION_SECONDS = _REGISTRY.register(
    Histogram(
        "sentinelai_investigation_duration_seconds",
        "Investigation duration in seconds",
        buckets=(1.0, 5.0, 10.0, 30.0, 60.0, 120.0, 180.0, 300.0, float("inf")),
    )
)

# 3. Inference
INFERENCE_REQUESTS_TOTAL = _REGISTRY.register(
    Counter(
        "sentinelai_inference_requests_total",
        "Total inference requests by specialist and outcome",
        label_names=("specialist", "outcome"),
    )
)
INFERENCE_DURATION_SECONDS = _REGISTRY.register(
    Histogram(
        "sentinelai_inference_duration_seconds",
        "Inference duration in seconds",
        label_names=("specialist",),
        buckets=(0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 30.0, 60.0, float("inf")),
    )
)
INFERENCE_TIMEOUTS_TOTAL = _REGISTRY.register(
    Counter("sentinelai_inference_timeouts_total", "Total inference timeouts by specialist", label_names=("specialist",))
)
INFERENCE_TRANSPORT_RETRIES_TOTAL = _REGISTRY.register(
    Counter(
        "sentinelai_inference_transport_retries_total",
        "Total transport retries by specialist",
        label_names=("specialist",),
    )
)
INFERENCE_QUEUE_WAIT_SECONDS = _REGISTRY.register(
    Histogram(
        "sentinelai_inference_queue_wait_seconds",
        "Inference queue acquisition wait duration in seconds",
        buckets=(0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 10.0, 30.0, float("inf")),
    )
)
CIRCUIT_BREAKER_TRANSITIONS_TOTAL = _REGISTRY.register(
    Counter(
        "sentinelai_circuit_breaker_transitions_total",
        "Total circuit-breaker state transitions",
        label_names=("from_state", "to_state"),
    )
)
CIRCUIT_BREAKER_STATE = _REGISTRY.register(
    Gauge(
        "sentinelai_circuit_breaker_state",
        "Current circuit-breaker state (1 for active state, 0 otherwise)",
        label_names=("circuit_state",),
    )
)

# 4. Admission and Queue
INVESTIGATIONS_ACTIVE = _REGISTRY.register(
    Gauge("sentinelai_investigations_active", "Current active investigations running in execution slots")
)
INVESTIGATIONS_QUEUED = _REGISTRY.register(
    Gauge("sentinelai_investigations_queued", "Current investigations waiting in admission queue")
)
SUBMISSIONS_REJECTED_TOTAL = _REGISTRY.register(
    Counter("sentinelai_submissions_rejected_total", "Total submissions rejected before admission", label_names=("reason",))
)
ADMISSION_CAPACITY_UTILIZATION = _REGISTRY.register(
    Gauge("sentinelai_admission_capacity_utilization", "Current admission capacity utilization ratio (0.0 to 1.0)")
)
QUEUE_WAIT_DURATION_SECONDS = _REGISTRY.register(
    Histogram(
        "sentinelai_queue_wait_duration_seconds",
        "Admission queue wait duration in seconds",
        buckets=(0.1, 0.5, 1.0, 5.0, 10.0, 30.0, 60.0, float("inf")),
    )
)

# 5. Durable Ingestion
BUFFER_ITEMS = _REGISTRY.register(
    Gauge("sentinelai_buffer_items", "Current count of ingestion buffer items by status", label_names=("status",))
)
BUFFER_STORAGE_BYTES = _REGISTRY.register(
    Gauge("sentinelai_buffer_storage_bytes", "Current total size of buffered quarantine files in bytes")
)
INGESTION_TOTAL = _REGISTRY.register(
    Counter("sentinelai_ingestion_total", "Total evidence ingestion submissions by outcome", label_names=("outcome",))
)
CORRUPTED_EVIDENCE_TOTAL = _REGISTRY.register(
    Counter("sentinelai_corrupted_evidence_total", "Total corrupted evidence submissions detected")
)
BUFFER_DISPATCH_ATTEMPTS_TOTAL = _REGISTRY.register(
    Counter("sentinelai_buffer_dispatch_attempts_total", "Total buffer item dispatch attempts")
)
BUFFER_RECOVERY_EVENTS_TOTAL = _REGISTRY.register(
    Counter(
        "sentinelai_buffer_recovery_events_total",
        "Total buffer recovery events by recovery type",
        label_names=("recovery_type",),
    )
)
IDEMPOTENT_DUPLICATE_SUBMISSIONS_TOTAL = _REGISTRY.register(
    Counter(
        "sentinelai_idempotent_duplicate_submissions_total",
        "Total duplicate submissions recognized by idempotency key",
    )
)

# 6. Execution and Audit
APPROVAL_REQUESTS_TOTAL = _REGISTRY.register(
    Counter("sentinelai_approval_requests_total", "Total approval decisions processed", label_names=("decision",))
)
EXECUTIONS_TOTAL = _REGISTRY.register(
    Counter("sentinelai_executions_total", "Total consequential action execution outcomes", label_names=("outcome",))
)
AUDIT_CHAIN_VERIFICATION_FAILURES_TOTAL = _REGISTRY.register(
    Counter(
        "sentinelai_audit_chain_verification_failures_total",
        "Total audit chain cryptographic verification failures",
    )
)
SQLITE_BUSY_ERRORS_TOTAL = _REGISTRY.register(
    Counter("sentinelai_sqlite_busy_errors_total", "Total SQLite busy / locked errors observed", label_names=("operation",))
)
