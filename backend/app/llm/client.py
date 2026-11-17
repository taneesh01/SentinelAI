"""
Ollama HTTP client using Python standard library (http.client).

Zero runtime dependencies: communicates directly with Ollama's REST API (/api/chat).
Provides per-call socket timeout enforcement, controlled inference slot queuing,
telemetry instrumentation, and robust model pre-warming with keep-alive.
"""
from __future__ import annotations

import http.client
import json
import logging
import socket
import time
from typing import Any
from urllib.parse import urlparse

from backend.app.core.config import get_settings
from backend.app.llm.circuit_breaker import get_circuit_breaker
from backend.app.llm.metrics import get_inference_metrics
from backend.app.llm.queue import acquire_inference_slot

logger = logging.getLogger(__name__)


def call_ollama_chat(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None = None,
    format_json: bool = False,
    format_schema: dict[str, Any] | None = None,
    timeout: float = 120.0,
    num_predict: int = 512,
    options: dict[str, Any] | None = None,
    caller: str = "specialist",
) -> dict[str, Any]:
    """Execute a single Ollama /api/chat call via standard library http.client.

    Acquires the exclusive process-wide inference slot to avoid Ollama concurrency bottlenecks.
    Instruments detailed evaluation, generation, and queue latency.

    Parameters:
        messages: List of message dictionaries with 'role' and 'content'.
        tools: Optional list of Ollama tool definitions.
        format_json: If True, sets "format": "json" in the request payload.
        format_schema: Optional JSON Schema dictionary for Ollama grammar-constrained
            structured output. Takes precedence over format_json when provided.
        timeout: Socket timeout in seconds.
        num_predict: Maximum tokens to generate (default: 512).
        options: Optional dictionary of Ollama options (e.g. temperature, num_ctx).
        caller: Identifier of the invoking node or specialist (e.g. 'phishing_analyst').

    Returns:
        Parsed JSON response dictionary from Ollama with attached telemetry metadata:
        '_inference_latency_ms', '_queue_wait_ms', '_provider', '_model',
        '_load_duration_ms', '_prompt_eval_duration_ms', '_eval_duration_ms',
        '_prompt_tokens', '_eval_tokens', '_tokens_per_second'.

    Raises:
        TimeoutError / socket.timeout: If request, queue wait, or generation exceeds timeout.
        ConnectionRefusedError: If the Ollama server is not running or unreachable.
        RuntimeError: If Ollama returns a non-200 HTTP status.
    """
    settings = get_settings()
    parsed = urlparse(settings.ollama_base_url)
    host = parsed.hostname or "localhost"
    port = parsed.port or 11434

    generation_options: dict[str, Any] = {
        "num_predict": num_predict,
        "num_ctx": getattr(settings, "ollama_num_ctx", 2048),
        "temperature": 0.0,
    }
    if options:
        generation_options.update(options)

    payload: dict[str, Any] = {
        "model": settings.ollama_model,
        "messages": messages,
        "stream": False,
        "keep_alive": getattr(settings, "ollama_keep_alive", "30m"),
        "options": generation_options,
    }
    if tools:
        payload["tools"] = tools
    if format_schema is not None:
        payload["format"] = format_schema
    elif format_json:
        payload["format"] = "json"

    body = json.dumps(payload).encode("utf-8")
    metrics_collector = get_inference_metrics()
    circuit_breaker = get_circuit_breaker()

    # Phase 14.3.4: Circuit breaker check BEFORE acquiring InferenceGate
    circuit_breaker.before_request()

    # Phase 13.1 §2: Controlled inference gate prevents slot contention
    with acquire_inference_slot(caller=caller, timeout=timeout) as queue_wait_ms:
        start_time = time.monotonic()
        # Phase 14.3.3: Queue waiting consumes deadline
        socket_timeout = max(0.1, timeout - (queue_wait_ms / 1000.0))
        conn = http.client.HTTPConnection(host, port, timeout=socket_timeout)
        try:
            conn.request(
                "POST",
                "/api/chat",
                body=body,
                headers={"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            elapsed_s = time.monotonic() - start_time
            elapsed_ms = elapsed_s * 1000.0

            if resp.status != 200:
                err = RuntimeError(f"Ollama API error (HTTP {resp.status}): {raw[:500]}")
                if resp.status >= 500:
                    circuit_breaker.record_connection_failure(err)
                metrics_collector.record_failure(
                    provider="ollama",
                    model=settings.ollama_model,
                    caller=caller,
                    duration_ms=elapsed_ms,
                    queue_wait_ms=queue_wait_ms,
                    error=err,
                )
                raise err

            data = json.loads(raw)

            # Extract Ollama's native nanosecond durations (converted to ms)
            load_ns = data.get("load_duration", 0)
            prompt_eval_ns = data.get("prompt_eval_duration", 0)
            eval_ns = data.get("eval_duration", 0)
            prompt_tokens = data.get("prompt_eval_count", 0)
            eval_tokens = data.get("eval_count", 0)

            load_ms = round(load_ns / 1e6, 2)
            prompt_eval_ms = round(prompt_eval_ns / 1e6, 2)
            eval_ms = round(eval_ns / 1e6, 2)
            tps = round(eval_tokens / (eval_ms / 1000.0), 2) if eval_ms > 0 else 0.0

            # Attach telemetry fields
            data["_inference_latency_ms"] = round(elapsed_ms, 2)
            data["_queue_wait_ms"] = round(queue_wait_ms, 2)
            data["_provider"] = "ollama"
            data["_model"] = settings.ollama_model
            data["_load_duration_ms"] = load_ms
            data["_prompt_eval_duration_ms"] = prompt_eval_ms
            data["_eval_duration_ms"] = eval_ms
            data["_prompt_tokens"] = prompt_tokens
            data["_eval_tokens"] = eval_tokens
            data["_tokens_per_second"] = tps

            # Record in global operational telemetry collector
            metrics_collector.record_success(
                provider="ollama",
                model=settings.ollama_model,
                caller=caller,
                total_duration_ms=elapsed_ms,
                load_duration_ms=load_ms,
                prompt_eval_duration_ms=prompt_eval_ms,
                eval_duration_ms=eval_ms,
                prompt_tokens=prompt_tokens,
                eval_tokens=eval_tokens,
                queue_wait_ms=queue_wait_ms,
            )

            # Phase 14.3.4: Record success in circuit breaker
            circuit_breaker.record_success()

            try:
                from backend.app.observability.metrics import (
                    INFERENCE_DURATION_SECONDS,
                    INFERENCE_QUEUE_WAIT_SECONDS,
                    INFERENCE_REQUESTS_TOTAL,
                )
                c_low = caller.lower()
                spec = (
                    "phishing" if "phish" in c_low
                    else ("malware" if "malware" in c_low
                    else ("network" if "network" in c_low
                    else ("supervisor" if "supervisor" in c_low
                    else ("response_planner" if "planner" in c_low else "unknown"))))
                )
                INFERENCE_REQUESTS_TOTAL.inc(labels={"specialist": spec, "outcome": "success"})
                INFERENCE_DURATION_SECONDS.observe(elapsed_s, labels={"specialist": spec})
                INFERENCE_QUEUE_WAIT_SECONDS.observe(queue_wait_ms / 1000.0)
            except Exception:
                pass

            return data
        except (socket.timeout, TimeoutError) as exc:
            # Phase 14.3.4: Record timeout in circuit breaker
            circuit_breaker.record_timeout()
            elapsed_s = time.monotonic() - start_time
            elapsed_ms = elapsed_s * 1000.0
            logger.warning(
                "Ollama call timed out after %.2fs (configured timeout: %.1fs, model: %s, caller: %s)",
                elapsed_s,
                timeout,
                settings.ollama_model,
                caller,
            )
            timeout_err = TimeoutError(
                f"Ollama call timed out after {timeout:.0f}s (model={settings.ollama_model}, elapsed={elapsed_s:.1f}s, caller={caller})"
            )
            metrics_collector.record_failure(
                provider="ollama",
                model=settings.ollama_model,
                caller=caller,
                duration_ms=elapsed_ms,
                queue_wait_ms=queue_wait_ms,
                error=timeout_err,
            )
            try:
                from backend.app.observability.metrics import (
                    INFERENCE_REQUESTS_TOTAL,
                    INFERENCE_TIMEOUTS_TOTAL,
                )
                c_low = caller.lower()
                spec = (
                    "phishing" if "phish" in c_low
                    else ("malware" if "malware" in c_low
                    else ("network" if "network" in c_low
                    else ("supervisor" if "supervisor" in c_low
                    else ("response_planner" if "planner" in c_low else "unknown"))))
                )
                INFERENCE_REQUESTS_TOTAL.inc(labels={"specialist": spec, "outcome": "failure"})
                INFERENCE_TIMEOUTS_TOTAL.inc(labels={"specialist": spec})
            except Exception:
                pass
            raise timeout_err from exc
        except (ConnectionRefusedError, OSError) as exc:
            # Phase 14.3.4: Record connection failure in circuit breaker
            circuit_breaker.record_connection_failure(exc)
            elapsed_ms = (time.monotonic() - start_time) * 1000.0
            metrics_collector.record_failure(
                provider="ollama",
                model=settings.ollama_model,
                caller=caller,
                duration_ms=elapsed_ms,
                queue_wait_ms=queue_wait_ms,
                error=exc,
            )
            try:
                from backend.app.observability.metrics import INFERENCE_REQUESTS_TOTAL
                c_low = caller.lower()
                spec = (
                    "phishing" if "phish" in c_low
                    else ("malware" if "malware" in c_low
                    else ("network" if "network" in c_low
                    else ("supervisor" if "supervisor" in c_low
                    else ("response_planner" if "planner" in c_low else "unknown"))))
                )
                INFERENCE_REQUESTS_TOTAL.inc(labels={"specialist": spec, "outcome": "failure"})
            except Exception:
                pass
            raise
        finally:
            conn.close()


def check_ollama_connectivity(timeout: float = 3.0) -> tuple[bool, list[str]]:
    """Quick check to see if Ollama is running and which models are installed.

    Returns:
        (is_connected, list_of_installed_model_names)
    """
    settings = get_settings()
    parsed = urlparse(settings.ollama_base_url)
    host = parsed.hostname or "localhost"
    port = parsed.port or 11434

    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", "/api/tags")
        resp = conn.getresponse()
        if resp.status == 200:
            data = json.loads(resp.read().decode("utf-8"))
            models = [m.get("name", "") for m in data.get("models", [])]
            return True, models
        return False, []
    except Exception:
        return False, []
    finally:
        conn.close()


def warmup_ollama(
    model: str | None = None,
    timeout: float | None = None,
    keep_alive: str | None = None,
) -> bool:
    """Pre-warm Ollama model into GPU/memory and set resident keep-alive.

    Phase 13.1 §1:
    - Verifies connectivity to Ollama service.
    - Verifies configured model existence in local repository.
    - Sends warm-up request with resident keep_alive (default: 30m).
    - Updates LLMReadinessState with accurate warm-up duration and error states.
    - Preserves fail-closed honesty: does NOT make unavailable model appear healthy.

    Returns:
        True if model was warmed successfully and is resident;
        False if Ollama service is unreachable, model missing, or warm-up timed out.
    """
    settings = get_settings()
    target_model = model or settings.ollama_model
    effective_timeout = timeout or getattr(settings, "ollama_warmup_timeout_seconds", 120.0)
    effective_keep_alive = keep_alive or getattr(settings, "ollama_keep_alive", "30m")
    parsed = urlparse(settings.ollama_base_url)
    host = parsed.hostname or "localhost"
    port = parsed.port or 11434
    metrics = get_inference_metrics()

    # Step 1: Verify connectivity & model library
    connected, installed_models = check_ollama_connectivity(timeout=4.0)
    if not connected:
        msg = f"Ollama daemon unreachable at {settings.ollama_base_url}"
        logger.warning("Ollama warmup aborted: %s", msg)
        metrics.update_readiness(
            is_connected=False,
            is_warmed=False,
            model=target_model,
            keep_alive=effective_keep_alive,
            last_error=msg,
        )
        return False

    # Check if target model (or tag prefix) is present
    model_found = any(
        m == target_model or m.startswith(f"{target_model}:") or target_model.startswith(f"{m}:")
        for m in installed_models
    )
    if not model_found and installed_models:
        msg = f"Model '{target_model}' not installed in local Ollama. Available: {', '.join(installed_models)}"
        logger.warning("Ollama warmup warning: %s", msg)
        metrics.update_readiness(
            is_connected=True,
            is_warmed=False,
            model=target_model,
            keep_alive=effective_keep_alive,
            last_error=msg,
        )
        return False

    # Step 2: Issue warm-up request with resident keep_alive
    payload = {
        "model": target_model,
        "messages": [{"role": "user", "content": "ping"}],
        "stream": False,
        "keep_alive": effective_keep_alive,
        "options": {
            "num_predict": 1,
            "num_ctx": getattr(settings, "ollama_num_ctx", 2048),
        },
    }
    body = json.dumps(payload).encode("utf-8")
    start_time = time.monotonic()
    conn = http.client.HTTPConnection(host, port, timeout=effective_timeout)
    try:
        conn.request(
            "POST",
            "/api/chat",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        resp.read()
        elapsed_ms = (time.monotonic() - start_time) * 1000.0

        if resp.status == 200:
            logger.info(
                "Ollama model '%s' successfully warmed in %.1fms (keep_alive: %s)",
                target_model,
                elapsed_ms,
                effective_keep_alive,
            )
            metrics.update_readiness(
                is_connected=True,
                is_warmed=True,
                model=target_model,
                keep_alive=effective_keep_alive,
                warmup_duration_ms=elapsed_ms,
                last_error=None,
            )
            return True
        else:
            msg = f"Ollama warmup returned HTTP {resp.status}"
            logger.warning("Ollama warmup failed: %s", msg)
            metrics.update_readiness(
                is_connected=True,
                is_warmed=False,
                model=target_model,
                keep_alive=effective_keep_alive,
                last_error=msg,
            )
            return False
    except Exception as exc:
        msg = f"Ollama warmup exception: {type(exc).__name__}: {exc}"
        logger.warning("%s", msg)
        metrics.update_readiness(
            is_connected=True,
            is_warmed=False,
            model=target_model,
            keep_alive=effective_keep_alive,
            last_error=msg,
        )
        return False
    finally:
        conn.close()
