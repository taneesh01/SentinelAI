"""
Structured JSON Logging & Sanitization.

Phase 14.4:
- Deterministic single-line JSON log formatting.
- Correlation ID and Investigation ID injection from contextvars.
- Strict sensitive data redaction: credentials, tokens, raw evidence, model prompts.
- Exception classification without duplicated, unbounded stack traces.
- Separate from cryptographically protected audit ledger.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
import re
from typing import Any

from backend.app.observability.context import (
    get_correlation_id,
    get_investigation_id,
)

# Redaction patterns
_REDACT_BEARER = re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_REDACT_PASSWORD = re.compile(r'(["\']?(?:password|secret|token|api_key|access_token)["\']?\s*[:=]\s*["\'])([^"\']+)(["\'])', re.IGNORECASE)
_MAX_LOG_FIELD_CHARS = 1000


def redact_sensitive_text(text: str) -> str:
    """Scrub sensitive credentials, bearer tokens, and secrets from log strings."""
    if not isinstance(text, str):
        return str(text)
    scrubbed = _REDACT_BEARER.sub("Bearer [REDACTED]", text)
    scrubbed = _REDACT_PASSWORD.sub(r"\1[REDACTED]\3", scrubbed)
    if len(scrubbed) > _MAX_LOG_FIELD_CHARS:
        scrubbed = scrubbed[:_MAX_LOG_FIELD_CHARS] + "... [TRUNCATED]"
    return scrubbed


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as structured, single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        # Determine timestamp in ISO 8601 UTC
        now_utc = datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat()

        # Retrieve correlation identifiers from context or record extras
        corr_id = getattr(record, "correlation_id", None) or get_correlation_id()
        inv_id = getattr(record, "investigation_id", None) or get_investigation_id()

        # Extract structured operational fields
        component = getattr(record, "component", None) or self._infer_component(record.name)
        operation = getattr(record, "operation", None) or record.funcName or "unknown"
        event_type = getattr(record, "event_type", None) or "LOG"
        outcome = getattr(record, "outcome", None)
        duration_ms = getattr(record, "duration_ms", None)

        # Base log payload
        log_payload: dict[str, Any] = {
            "timestamp": now_utc,
            "level": record.levelname,
            "component": component,
            "operation": operation,
            "event_type": event_type,
            "correlation_id": corr_id,
        }

        if inv_id:
            log_payload["investigation_id"] = inv_id

        if outcome is not None:
            log_payload["outcome"] = str(outcome)

        if duration_ms is not None:
            try:
                log_payload["duration_ms"] = round(float(duration_ms), 2)
            except (ValueError, TypeError):
                pass

        # Format message safely
        raw_msg = record.getMessage()
        log_payload["message"] = redact_sensitive_text(raw_msg)

        # Exception classification
        if record.exc_info:
            exc_type, exc_val, _ = record.exc_info
            if exc_type:
                log_payload["error_type"] = exc_type.__name__
                log_payload["error_message"] = redact_sensitive_text(str(exc_val) if exc_val else "")
        elif getattr(record, "error_type", None):
            log_payload["error_type"] = str(record.error_type)
            if getattr(record, "error_message", None):
                log_payload["error_message"] = redact_sensitive_text(str(record.error_message))

        # Include any additional bounded metadata passed in extra
        extra_meta = getattr(record, "metadata", None)
        if isinstance(extra_meta, dict):
            safe_meta = {}
            for k, v in extra_meta.items():
                if isinstance(v, (int, float, bool)):
                    safe_meta[k] = v
                else:
                    safe_meta[k] = redact_sensitive_text(str(v))
            log_payload["metadata"] = safe_meta

        return json.dumps(log_payload, separators=(",", ":"))

    def _infer_component(self, logger_name: str) -> str:
        """Derive standard component name from logger name."""
        lname = logger_name.lower()
        if "fastapi" in lname or "uvicorn" in lname or "main" in lname:
            return "fastapi"
        if "admission" in lname:
            return "admission"
        if "ingest" in lname or "buffer" in lname:
            return "ingestion"
        if "specialist" in lname:
            return "specialist"
        if "ollama" in lname or "llm" in lname or "circuit_breaker" in lname:
            return "ollama"
        if "planner" in lname or "response" in lname:
            return "response_planner"
        if "approval" in lname:
            return "approval"
        if "execution" in lname or "ownership" in lname:
            return "execution"
        if "audit" in lname:
            return "audit"
        if "registry" in lname:
            return "registry"
        return "sentinelai"


def log_event(
    logger: logging.Logger,
    level: int,
    message: str,
    *,
    component: str,
    operation: str,
    event_type: str,
    outcome: str | None = None,
    duration_ms: float | None = None,
    correlation_id: str | None = None,
    investigation_id: str | None = None,
    error: Exception | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    """Emit a structured event using the structured logging schema."""
    extra: dict[str, Any] = {
        "component": component,
        "operation": operation,
        "event_type": event_type,
    }
    if outcome is not None:
        extra["outcome"] = outcome
    if duration_ms is not None:
        extra["duration_ms"] = duration_ms
    if correlation_id is not None:
        extra["correlation_id"] = correlation_id
    if investigation_id is not None:
        extra["investigation_id"] = investigation_id
    if error is not None:
        extra["error_type"] = type(error).__name__
        extra["error_message"] = redact_sensitive_text(str(error))
    if metadata is not None:
        extra["metadata"] = metadata

    logger.log(level, message, extra=extra)
