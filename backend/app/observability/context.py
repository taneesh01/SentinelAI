"""
Observability Context & Correlation Tracing.

Phase 14.4:
- Asynchronous task and thread-safe context propagation via contextvars.
- Tracks request correlation ID across FastAPI requests, workers, and specialist inference.
- Tracks investigation correlation ID across node transitions and recovery sweeps.
- Zero credential or payload leakage.
"""
from __future__ import annotations

import contextvars
import re
import uuid

# Thread-local / async task-local correlation identifiers
_CORRELATION_ID: contextvars.ContextVar[str] = contextvars.ContextVar(
    "correlation_id", default=""
)
_INVESTIGATION_ID: contextvars.ContextVar[str] = contextvars.ContextVar(
    "investigation_id", default=""
)

# Header constant
CORRELATION_HEADER: str = "X-Correlation-ID"

# Strict sanitizer: only alphanumeric characters, hyphen, underscore, up to 64 chars
_VALID_CORRELATION_PATTERN = re.compile(r"^[a-zA-Z0-9_\-]{1,64}$")


def generate_correlation_id() -> str:
    """Generate a high-entropy, unique correlation ID."""
    return f"corr-{uuid.uuid4().hex[:16]}"


def sanitize_correlation_id(raw_id: str | None) -> str:
    """Sanitize incoming correlation ID from HTTP headers or return a freshly generated ID."""
    if not raw_id or not isinstance(raw_id, str):
        return generate_correlation_id()
    cleaned = raw_id.strip()
    if _VALID_CORRELATION_PATTERN.match(cleaned):
        return cleaned
    return generate_correlation_id()


def get_correlation_id() -> str:
    """Get the current request correlation ID, or empty string if not in a request context."""
    return _CORRELATION_ID.get()


def set_correlation_id(correlation_id: str) -> None:
    """Set the current request correlation ID for the active async task/thread context."""
    _CORRELATION_ID.set(sanitize_correlation_id(correlation_id))


def get_investigation_id() -> str:
    """Get the current investigation ID, or empty string if not in an investigation context."""
    return _INVESTIGATION_ID.get()


def set_investigation_id(investigation_id: str) -> None:
    """Set the current investigation ID for the active context."""
    _INVESTIGATION_ID.set(investigation_id.strip() if investigation_id else "")
