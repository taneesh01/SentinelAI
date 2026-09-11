"""
Ollama HTTP client using Python standard library (http.client).

Zero runtime dependencies: communicates directly with Ollama's REST API (/api/chat).
Provides per-call socket timeout enforcement.
"""
from __future__ import annotations

import http.client
import json
from typing import Any
from urllib.parse import urlparse

from backend.app.core.config import get_settings


def call_ollama_chat(
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None = None,
    format_json: bool = False,
    timeout: float = 120.0,
    num_predict: int = 1024,
) -> dict[str, Any]:
    """Execute a single Ollama /api/chat call via standard library http.client.

    Parameters:
        messages: List of message dictionaries with 'role' and 'content'
                  (and optionally 'tool_calls' or other standard fields).
        tools: Optional list of Ollama tool definitions.
        format_json: If True, sets "format": "json" in the request payload.
        timeout: Socket timeout in seconds.
        num_predict: Maximum tokens to generate (default: 1024).

    Returns:
        Parsed JSON response dictionary from Ollama.

    Raises:
        TimeoutError / socket.timeout: If the request or generation exceeds timeout.
        ConnectionRefusedError: If the Ollama server is not running or unreachable.
        RuntimeError: If Ollama returns a non-200 HTTP status.
    """
    settings = get_settings()
    parsed = urlparse(settings.ollama_base_url)
    host = parsed.hostname or "localhost"
    port = parsed.port or 11434

    payload: dict[str, Any] = {
        "model": settings.ollama_model,
        "messages": messages,
        "stream": False,
        "options": {"num_predict": num_predict},
    }
    if tools:
        payload["tools"] = tools
    if format_json:
        payload["format"] = "json"

    body = json.dumps(payload).encode("utf-8")
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(
            "POST",
            "/api/chat",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        if resp.status != 200:
            raise RuntimeError(f"Ollama API error (HTTP {resp.status}): {raw[:500]}")
        return json.loads(raw)
    finally:
        conn.close()
