"""
Deterministic tool dispatch, allowlists, and execution validation for specialist agents.

Enforces:
- Fixed specialist-to-tool allowlist matrix
- Deterministic argument schema validation before any function execution
- Bounded serialization of tool observations (MAX_TOOL_RESULT_CHARS)
- No arbitrary Python, shell, filesystem, or unvalidated network execution
"""
from __future__ import annotations

import json
from typing import Any

from backend.app.rag.retriever import get_retriever
from backend.app.state.schemas import SpecialistType
from backend.app.tools.dns_ssl_inspector import inspect_dns_ssl
from backend.app.tools.header_auditor import audit_http_headers
from backend.app.tools.url_analyzer import analyze_url

# Maximum characters allowed for serialized tool results inserted into model context
MAX_TOOL_RESULT_CHARS: int = 4000

# Fixed specialist tool allowlists
SPECIALIST_TOOLS: dict[SpecialistType, tuple[str, ...]] = {
    "phishing_analyst": (
        "analyze_url",
        "audit_http_headers",
        "query_knowledge",
    ),
    "threat_intel": (
        "analyze_url",
        "inspect_dns_ssl",
        "query_knowledge",
    ),
    "attack_surface": (
        "inspect_dns_ssl",
        "audit_http_headers",
        "query_knowledge",
    ),
}

# Strict argument type and required-key schemas
TOOL_SCHEMAS: dict[str, dict[str, type]] = {
    "analyze_url": {"url": str},
    "inspect_dns_ssl": {"target": str},
    "audit_http_headers": {"url": str},
    "query_knowledge": {"query_text": str},
}

# Ollama tool definitions for supported tools
ALL_TOOL_DEFINITIONS: dict[str, dict[str, Any]] = {
    "analyze_url": {
        "type": "function",
        "function": {
            "name": "analyze_url",
            "description": "Perform structural and lexical analysis of a URL (subdomains, Shannon entropy, punycode). Does not make HTTP requests.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "The full URL to analyze (e.g. 'https://example.com/login').",
                    },
                },
                "required": ["url"],
            },
        },
    },
    "inspect_dns_ssl": {
        "type": "function",
        "function": {
            "name": "inspect_dns_ssl",
            "description": "Inspect DNS records and SSL/TLS certificate configuration for a hostname or IP address.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "description": "Target hostname or IP (e.g. 'example.com'). Do NOT include URL scheme.",
                    },
                },
                "required": ["target"],
            },
        },
    },
    "audit_http_headers": {
        "type": "function",
        "function": {
            "name": "audit_http_headers",
            "description": "Audit HTTP response headers, redirect chains, and security policies (HSTS, CSP, X-Frame-Options) for a URL.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "The URL to inspect (e.g. 'https://example.com').",
                    },
                },
                "required": ["url"],
            },
        },
    },
    "query_knowledge": {
        "type": "function",
        "function": {
            "name": "query_knowledge",
            "description": "Search the cybersecurity knowledge base for reference MITRE ATT&CK techniques, phishing indicators, or security header best practices.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query_text": {
                        "type": "string",
                        "description": "Keywords or concept to search (e.g. 'phishing credential harvest' or 'HSTS missing').",
                    },
                },
                "required": ["query_text"],
            },
        },
    },
}


def get_ollama_tool_definitions(specialist_type: SpecialistType) -> list[dict[str, Any]]:
    """Return tool schemas in Ollama format filtered to the specialist's authorized allowlist."""
    allowed_names = SPECIALIST_TOOLS.get(specialist_type, ())
    return [
        ALL_TOOL_DEFINITIONS[name]
        for name in allowed_names
        if name in ALL_TOOL_DEFINITIONS
    ]


def _execute_query_knowledge(query_text: str, top_k: int = 3) -> str:
    """Execute Okapi BM25 ranking against the seed corpus and return formatted results."""
    retriever = get_retriever()
    results = retriever.query(query_text, top_k=top_k)
    if not results:
        return "No relevant knowledge documents found for query."

    lines: list[str] = []
    for r in results:
        lines.append(f"[{r.document.doc_id}] {r.document.title} (score: {r.score:.2f})")
        lines.append(r.document.content)
        lines.append("")
    return "\n".join(lines).strip()


def execute_tool_call(
    specialist_type: SpecialistType,
    tool_name: str,
    tool_args: dict[str, Any],
) -> str:
    """Validate and execute a tool request from the model.

    Validation Pipeline:
    1. Validate tool_name is in specialist's fixed allowlist.
    2. Validate tool_args match expected schema and types.
    3. Execute the deterministic Phase 3 or Phase 4 function.
    4. Truncate result to MAX_TOOL_RESULT_CHARS.

    Returns the bounded string observation (never raises to caller).
    """
    allowed_tools = SPECIALIST_TOOLS.get(specialist_type, ())
    if tool_name not in allowed_tools:
        return (
            f"Error: Tool '{tool_name}' is not authorized for specialist '{specialist_type}'. "
            f"Authorized tools are: {list(allowed_tools)}"
        )

    expected_schema = TOOL_SCHEMAS.get(tool_name)
    if not expected_schema:
        return f"Error: Unknown tool schema for '{tool_name}'."

    # Validate argument presence and types
    for param_name, expected_type in expected_schema.items():
        if param_name not in tool_args:
            return f"Error: Missing required argument '{param_name}' for tool '{tool_name}'."
        val = tool_args[param_name]
        if not isinstance(val, expected_type):
            return (
                f"Error: Argument '{param_name}' for tool '{tool_name}' must be of type "
                f"{expected_type.__name__}, got {type(val).__name__}."
            )

    # Execute deterministic tool
    try:
        if tool_name == "analyze_url":
            result_obj = analyze_url(url=tool_args["url"])
            output_str = result_obj.model_dump_json(indent=2)
        elif tool_name == "inspect_dns_ssl":
            result_obj = inspect_dns_ssl(target=tool_args["target"])
            output_str = result_obj.model_dump_json(indent=2)
        elif tool_name == "audit_http_headers":
            result_obj = audit_http_headers(url=tool_args["url"])
            output_str = result_obj.model_dump_json(indent=2)
        elif tool_name == "query_knowledge":
            output_str = _execute_query_knowledge(query_text=tool_args["query_text"], top_k=3)
        else:
            output_str = f"Error: Unhandled tool implementation for '{tool_name}'."
    except Exception as exc:
        output_str = f"Error: Execution of tool '{tool_name}' failed with: {type(exc).__name__}: {exc}"

    # Bounded truncation
    if len(output_str) > MAX_TOOL_RESULT_CHARS:
        orig_len = len(output_str)
        output_str = (
            output_str[:MAX_TOOL_RESULT_CHARS]
            + f"\n[TRUNCATED — original length: {orig_len} chars]"
        )

    return output_str
