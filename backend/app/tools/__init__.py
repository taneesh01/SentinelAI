"""
Deterministic security tools for SentinelAI.

Phase 4: standalone observation tools with no LLM/RAG/policy integration.
These tools produce structured observations only — no risk verdicts,
no policy decisions, no "malicious"/"safe" conclusions.
"""
from backend.app.tools.dns_ssl_inspector import inspect_dns_ssl
from backend.app.tools.header_auditor import audit_http_headers
from backend.app.tools.schemas import ToolResult, ToolStatus
from backend.app.tools.ssrf_guard import is_safe_target, resolve_and_validate, validate_scheme
from backend.app.tools.url_analyzer import analyze_url

__all__ = [
    "ToolResult",
    "ToolStatus",
    "is_safe_target",
    "resolve_and_validate",
    "validate_scheme",
    "analyze_url",
    "inspect_dns_ssl",
    "audit_http_headers",
]
