"""
SentinelAI Observability Package.

Phase 14.4:
- Unified Prometheus metrics.
- Structured JSON logging.
- Correlation tracing and contextvars.
- Health and readiness diagnostics.
"""
from backend.app.observability.context import (
    CORRELATION_HEADER,
    generate_correlation_id,
    get_correlation_id,
    get_investigation_id,
    sanitize_correlation_id,
    set_correlation_id,
    set_investigation_id,
)
from backend.app.observability.logging import (
    StructuredJsonFormatter,
    log_event,
    redact_sensitive_text,
)
from backend.app.observability.metrics import (
    Counter,
    Gauge,
    Histogram,
    MetricsRegistry,
    get_metrics_registry,
)
from backend.app.observability.middleware import CorrelationMiddleware

__all__ = [
    "CORRELATION_HEADER",
    "generate_correlation_id",
    "get_correlation_id",
    "get_investigation_id",
    "sanitize_correlation_id",
    "set_correlation_id",
    "set_investigation_id",
    "StructuredJsonFormatter",
    "log_event",
    "redact_sensitive_text",
    "Counter",
    "Gauge",
    "Histogram",
    "MetricsRegistry",
    "get_metrics_registry",
    "CorrelationMiddleware",
]
