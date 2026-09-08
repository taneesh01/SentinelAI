"""
Schemas for Phase 4 deterministic security tools.

These schemas define the uniform interface contract for all security tools.
Every tool returns a ToolResult with a ToolStatus indicating outcome category.
"""
from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ToolStatus(str, Enum):
    """Outcome categories for security tool execution.

    These are execution-status categories, not security verdicts.
    The tool layer never decides whether something is "malicious" or "safe".
    """

    SUCCESS = "success"
    BLOCKED_SSRF = "blocked_ssrf"
    BLOCKED_SCHEME = "blocked_scheme"
    TIMEOUT = "timeout"
    DNS_ERROR = "dns_error"
    NETWORK_ERROR = "network_error"
    ERROR = "error"


class ToolResult(BaseModel):
    """Uniform return type for all Phase 4 security tools.

    Fields:
        tool_name: Identifies which tool produced this result.
        target: The original input (URL, domain, etc.) the tool was given.
        status: Execution outcome — not a security verdict.
        data: Tool-specific observation payload. Structure varies by tool.
        error_message: Human-readable explanation when status != SUCCESS.
    """

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    target: str
    status: ToolStatus
    data: dict[str, Any] = Field(default_factory=dict)
    error_message: str | None = None
