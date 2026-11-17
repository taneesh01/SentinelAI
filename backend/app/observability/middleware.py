"""
FastAPI Observability & Correlation Tracing Middleware.

Phase 14.4:
- Injects and propagates X-Correlation-ID headers across all HTTP requests and responses.
- Injects correlation context into contextvars for downstream workers, LLM client, and specialists.
- Emits structured JSON access logs with precise duration and sanitized metadata.
- Excludes sensitive query parameters and credential payloads.
"""
from __future__ import annotations

import logging
import time
from typing import Any

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.observability.context import (
    CORRELATION_HEADER,
    generate_correlation_id,
    sanitize_correlation_id,
    set_correlation_id,
)
from backend.app.observability.logging import log_event

logger = logging.getLogger("sentinelai.http")


class CorrelationMiddleware(BaseHTTPMiddleware):
    """FastAPI middleware managing request correlation IDs and structured access logging."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        # Extract and sanitize or generate incoming correlation ID
        raw_header = request.headers.get(CORRELATION_HEADER)
        corr_id = sanitize_correlation_id(raw_header)
        set_correlation_id(corr_id)

        start_time = time.perf_counter()
        method = request.method
        path = request.url.path

        try:
            response: Response = await call_next(request)
            duration_ms = (time.perf_counter() - start_time) * 1000.0

            # Attach correlation ID to response headers
            response.headers[CORRELATION_HEADER] = corr_id

            status_code = response.status_code
            outcome = "success" if status_code < 400 else ("rejected" if status_code < 500 else "failure")

            # Structured access logging (excluding high-volume static UI asset noise)
            if not path.startswith(("/ui", "/assets")):
                log_event(
                    logger,
                    logging.INFO if status_code < 400 else (logging.WARNING if status_code < 500 else logging.ERROR),
                    f"{method} {path} -> {status_code}",
                    component="fastapi",
                    operation="http_request",
                    event_type="HTTP_RESPONSE",
                    outcome=outcome,
                    duration_ms=duration_ms,
                    correlation_id=corr_id,
                    metadata={"status_code": status_code, "method": method, "path": path},
                )

            return response
        except Exception as exc:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            log_event(
                logger,
                logging.ERROR,
                f"Unhandled exception during {method} {path}: {type(exc).__name__}",
                component="fastapi",
                operation="http_request",
                event_type="UNHANDLED_EXCEPTION",
                outcome="failure",
                duration_ms=duration_ms,
                correlation_id=corr_id,
                error=exc,
                metadata={"method": method, "path": path},
            )
            raise
