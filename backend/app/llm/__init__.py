"""
LLM integration, prompt generation, tool dispatch, and timeout management for SentinelAI.
"""
from backend.app.llm.client import call_ollama_chat, warmup_ollama
from backend.app.llm.prompts import (
    build_corrective_prompt,
    build_specialist_prompt,
    build_tool_cap_final_prompt,
    format_untrusted_payload,
    format_untrusted_tool_result,
)
from backend.app.llm.timeout import DeadlineTracker
from backend.app.llm.tools import (
    MAX_TOOL_RESULT_CHARS,
    SPECIALIST_TOOLS,
    execute_tool_call,
    get_ollama_tool_definitions,
)

__all__ = [
    "call_ollama_chat",
    "warmup_ollama",
    "DeadlineTracker",
    "format_untrusted_payload",
    "format_untrusted_tool_result",
    "build_specialist_prompt",
    "build_corrective_prompt",
    "build_tool_cap_final_prompt",
    "SPECIALIST_TOOLS",
    "MAX_TOOL_RESULT_CHARS",
    "execute_tool_call",
    "get_ollama_tool_definitions",
]
