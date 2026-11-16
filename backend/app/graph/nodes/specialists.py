"""
Specialist agent nodes powered by local LLM reasoning (Phase 5).

Replaces Phase 2 deterministic stubs with real LLM reasoning nodes that:
- Call local Ollama via stdlib http.client
- Access Phase 4 deterministic security tools & Phase 3 RAG via strict allowlists
- Execute within bounded tool-call caps (5) and retry limits (2)
- Enforce wall-clock deadline budget (300s) and per-call timeouts (120s)
- Delimit all untrusted observations
- Produce schema-validated SpecialistFinding objects with deterministic identity ownership
- Gracefully fall back to structured, distinguishable fallback findings on failure

Function signatures and graph return shapes match Phase 2 exactly:
{"findings": [finding]}
"""
from __future__ import annotations

import json
import socket
from typing import Any

from pydantic import ValidationError

from backend.app.llm.client import call_ollama_chat
from backend.app.llm.prompts import (
    build_corrective_prompt,
    build_specialist_prompt,
    build_tool_cap_final_prompt,
    detect_injection_indicators,
    format_untrusted_tool_result,
)
from backend.app.llm.timeout import DeadlineTracker
from backend.app.llm.tools import (
    execute_tool_call,
    get_ollama_tool_definitions,
)
from backend.app.state.schemas import (
    SecOpsInvestigationState,
    SpecialistFinding,
    SpecialistType,
)

# Budget & boundary constants
SPECIALIST_DEADLINE_SECONDS: float = 300.0
LLM_CALL_TIMEOUT_SECONDS: float = 120.0
MAX_TOOL_CALLS: int = 5
MAX_SCHEMA_RETRIES: int = 2

# Closed controlled vocabulary for fallback classifications
FALLBACK_DEADLINE_EXCEEDED: str = "deadline_exceeded"
FALLBACK_LLM_CALL_TIMEOUT: str = "llm_call_timeout"
FALLBACK_LLM_CONNECTION_ERROR: str = "llm_connection_error"
FALLBACK_SCHEMA_VALIDATION_EXHAUSTED: str = "schema_validation_exhausted"
FALLBACK_TOOL_CAP_EXHAUSTED: str = "tool_cap_exhausted"


def _make_fallback_finding(
    specialist_type: SpecialistType,
    investigation_id: str,
    fallback_type: str,
    fallback_reason: str,
    partial_tool_results: dict[str, Any] | None = None,
    detected_injections: list[str] | None = None,
) -> SpecialistFinding:
    """Produce a degraded SpecialistFinding for an operational or schema failure.

    Invariants:
    - details['fallback_type'] is ALWAYS assigned by deterministic Python, never by LLM.
    - Uses strictly the closed controlled vocabulary.
    - severity is strictly 'info'.
    - confidence is strictly 0.0.
    """
    assert fallback_type in (
        FALLBACK_DEADLINE_EXCEEDED,
        FALLBACK_LLM_CALL_TIMEOUT,
        FALLBACK_LLM_CONNECTION_ERROR,
        FALLBACK_SCHEMA_VALIDATION_EXHAUSTED,
        FALLBACK_TOOL_CAP_EXHAUSTED,
    ), f"Invalid fallback_type: '{fallback_type}'"

    details: dict[str, Any] = {
        "fallback_type": fallback_type,
        "fallback_reason": fallback_reason,
    }
    if partial_tool_results:
        details["partial_tool_results"] = partial_tool_results
    if detected_injections:
        details["detected_injection_patterns"] = detected_injections

    return SpecialistFinding(
        specialist=specialist_type,
        finding_id=f"{investigation_id}-{specialist_type}-fallback",
        severity="info",
        summary=f"Analysis inconclusive: {fallback_reason}",
        indicators=[],
        details=details,
        confidence=0.0,
    )


def _clean_json_str(raw: str) -> str:
    """Strip markdown formatting or surrounding whitespace from JSON output."""
    s = raw.strip()
    if "```json" in s:
        try:
            start = s.index("```json") + 7
            end = s.index("```", start)
            return s[start:end].strip()
        except ValueError:
            pass
    elif "```" in s:
        try:
            start = s.index("```") + 3
            end = s.index("```", start)
            return s[start:end].strip()
        except ValueError:
            pass
    elif s.startswith("```"):
        lines = s.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        s = "\n".join(lines).strip()
    return s


def _validate_and_build_finding(
    content_str: str,
    specialist_type: SpecialistType,
    investigation_id: str,
    detected_injections: list[str] | None = None,
) -> tuple[SpecialistFinding | None, str]:
    """Parse JSON and validate against SpecialistFinding schema.

    Enforces deterministic ownership: Python sets 'specialist' and 'finding_id',
    overwriting any values the LLM might have hallucinated.
    """
    cleaned = _clean_json_str(content_str)
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        return None, f"JSON parse error: {exc}"

    if not isinstance(data, dict):
        return None, f"Expected JSON object, got {type(data).__name__}"

    # Python authoritatively owns identity fields
    data["specialist"] = specialist_type
    data["finding_id"] = f"{investigation_id}-{specialist_type}-001"

    # Ensure required default collections if missing
    if "indicators" not in data:
        data["indicators"] = []
    if "details" not in data:
        data["details"] = {}
    elif not isinstance(data["details"], dict):
        data["details"] = {"raw_details": data["details"]}

    # Attach detected injection patterns without altering risk score or original evidence
    if detected_injections:
        data["details"]["detected_injection_patterns"] = detected_injections

    try:
        finding = SpecialistFinding.model_validate(data)
        return finding, ""
    except ValidationError as exc:
        return None, f"Pydantic validation error: {exc}"


def _run_specialist(
    specialist_type: SpecialistType,
    state: SecOpsInvestigationState,
) -> dict[str, Any]:
    """Execute specialist reasoning loop under timeout, budget, and tool constraints."""
    investigation_id = state.get("investigation_id", "inv-default")
    raw_payload = state.get("raw_payload", {})
    event_type = state.get("event_type", "unknown")

    payload_str = (
        json.dumps(raw_payload, default=str)
        if isinstance(raw_payload, (dict, list))
        else str(raw_payload)
    )
    detected_injections = detect_injection_indicators(payload_str)

    deadline = DeadlineTracker(SPECIALIST_DEADLINE_SECONDS)
    collected_tool_metadata: list[dict[str, Any]] = []

    investigation_context = {
        "investigation_id": investigation_id,
        "event_type": event_type,
        "raw_payload": raw_payload,
    }

    messages = build_specialist_prompt(specialist_type, investigation_context)
    tool_definitions = get_ollama_tool_definitions(specialist_type)
    tool_call_count = 0
    final_content: str | None = None

    # Step 1: Tool-calling reasoning loop (up to MAX_TOOL_CALLS)
    while tool_call_count < MAX_TOOL_CALLS:
        if deadline.expired:
            return {
                "findings": [
                    _make_fallback_finding(
                        specialist_type=specialist_type,
                        investigation_id=investigation_id,
                        fallback_type=FALLBACK_DEADLINE_EXCEEDED,
                        fallback_reason=(
                            f"Specialist deadline of {SPECIALIST_DEADLINE_SECONDS}s exceeded "
                            f"after {deadline.elapsed:.1f}s"
                        ),
                        partial_tool_results={"completed_tools": collected_tool_metadata}
                        if collected_tool_metadata
                        else None,
                        detected_injections=detected_injections,
                    )
                ]
            }

        call_timeout = min(LLM_CALL_TIMEOUT_SECONDS, deadline.remaining)

        try:
            response = call_ollama_chat(
                messages=messages,
                tools=tool_definitions,
                format_json=False,
                timeout=call_timeout,
                num_predict=384,
                caller=specialist_type,
            )
        except (socket.timeout, TimeoutError):
            if deadline.expired:
                fb_type = FALLBACK_DEADLINE_EXCEEDED
                fb_reason = f"Specialist deadline of {SPECIALIST_DEADLINE_SECONDS}s exceeded"
            else:
                fb_type = FALLBACK_LLM_CALL_TIMEOUT
                fb_reason = f"LLM call timed out after {call_timeout:.0f}s"
            return {
                "findings": [
                    _make_fallback_finding(
                        specialist_type=specialist_type,
                        investigation_id=investigation_id,
                        fallback_type=fb_type,
                        fallback_reason=fb_reason,
                        partial_tool_results={"completed_tools": collected_tool_metadata}
                        if collected_tool_metadata
                        else None,
                        detected_injections=detected_injections,
                    )
                ]
            }
        except (ConnectionRefusedError, OSError, RuntimeError) as exc:
            return {
                "findings": [
                    _make_fallback_finding(
                        specialist_type=specialist_type,
                        investigation_id=investigation_id,
                        fallback_type=FALLBACK_LLM_CONNECTION_ERROR,
                        fallback_reason=f"LLM communication failed: {type(exc).__name__}: {exc}",
                        partial_tool_results={"completed_tools": collected_tool_metadata}
                        if collected_tool_metadata
                        else None,
                        detected_injections=detected_injections,
                    )
                ]
            }

        msg = response.get("message", {})
        tool_calls = msg.get("tool_calls")

        if tool_calls:
            messages.append(msg)
            for tc in tool_calls:
                if tool_call_count >= MAX_TOOL_CALLS:
                    break
                if deadline.expired:
                    return {
                        "findings": [
                            _make_fallback_finding(
                                specialist_type=specialist_type,
                                investigation_id=investigation_id,
                                fallback_type=FALLBACK_DEADLINE_EXCEEDED,
                                fallback_reason=(
                                    f"Specialist deadline of {SPECIALIST_DEADLINE_SECONDS}s exceeded "
                                    f"during tool execution after {deadline.elapsed:.1f}s"
                                ),
                                partial_tool_results={"completed_tools": collected_tool_metadata}
                                if collected_tool_metadata
                                else None,
                                detected_injections=detected_injections,
                            )
                        ]
                    }
                fn = tc.get("function", {})
                tool_name = fn.get("name", "")
                tool_args = fn.get("arguments", {})
                if isinstance(tool_args, str):
                    try:
                        tool_args = json.loads(tool_args)
                    except Exception:
                        tool_args = {}

                tool_call_count += 1
                observation = execute_tool_call(specialist_type, tool_name, tool_args)
                collected_tool_metadata.append(
                    {"tool": tool_name, "call_index": tool_call_count}
                )
                formatted_output = format_untrusted_tool_result(tool_name, observation)
                messages.append({"role": "tool", "content": formatted_output})
            continue
        else:
            # Model emitted non-tool-calling text
            final_content = msg.get("content", "")
            break

    # Step 2: Handle tool-call cap reached without final content
    if final_content is None or tool_call_count >= MAX_TOOL_CALLS:
        if deadline.expired:
            return {
                "findings": [
                    _make_fallback_finding(
                        specialist_type=specialist_type,
                        investigation_id=investigation_id,
                        fallback_type=FALLBACK_DEADLINE_EXCEEDED,
                        fallback_reason=(
                            f"Specialist deadline of {SPECIALIST_DEADLINE_SECONDS}s exceeded "
                            f"after {deadline.elapsed:.1f}s"
                        ),
                        partial_tool_results={"completed_tools": collected_tool_metadata}
                        if collected_tool_metadata
                        else None,
                        detected_injections=detected_injections,
                    )
                ]
            }

        call_timeout = min(LLM_CALL_TIMEOUT_SECONDS, deadline.remaining)
        messages.append({"role": "user", "content": build_tool_cap_final_prompt()})

        try:
            cap_response = call_ollama_chat(
                messages=messages,
                tools=None,
                format_json=True,
                timeout=call_timeout,
                num_predict=384,
                caller=f"{specialist_type}_cap",
            )
            final_content = cap_response.get("message", {}).get("content", "")
        except (socket.timeout, TimeoutError):
            if deadline.expired:
                fb_type = FALLBACK_DEADLINE_EXCEEDED
                fb_reason = f"Specialist deadline of {SPECIALIST_DEADLINE_SECONDS}s exceeded"
            else:
                fb_type = FALLBACK_LLM_CALL_TIMEOUT
                fb_reason = f"Final synthesis LLM call timed out after {call_timeout:.0f}s"
            return {
                "findings": [
                    _make_fallback_finding(
                        specialist_type=specialist_type,
                        investigation_id=investigation_id,
                        fallback_type=fb_type,
                        fallback_reason=fb_reason,
                        partial_tool_results={"completed_tools": collected_tool_metadata}
                        if collected_tool_metadata
                        else None,
                        detected_injections=detected_injections,
                    )
                ]
            }
        except (ConnectionRefusedError, OSError, RuntimeError) as exc:
            return {
                "findings": [
                    _make_fallback_finding(
                        specialist_type=specialist_type,
                        investigation_id=investigation_id,
                        fallback_type=FALLBACK_LLM_CONNECTION_ERROR,
                        fallback_reason=f"LLM communication failed: {type(exc).__name__}: {exc}",
                        partial_tool_results={"completed_tools": collected_tool_metadata}
                        if collected_tool_metadata
                        else None,
                        detected_injections=detected_injections,
                    )
                ]
            }

    # Step 3: Schema validation and retry loop (up to MAX_SCHEMA_RETRIES)
    finding, validation_error = _validate_and_build_finding(
        final_content or "",
        specialist_type,
        investigation_id,
        detected_injections=detected_injections,
    )

    retry_count = 0
    while finding is None and retry_count < MAX_SCHEMA_RETRIES:
        retry_count += 1
        if deadline.expired:
            return {
                "findings": [
                    _make_fallback_finding(
                        specialist_type=specialist_type,
                        investigation_id=investigation_id,
                        fallback_type=FALLBACK_DEADLINE_EXCEEDED,
                        fallback_reason=(
                            f"Specialist deadline of {SPECIALIST_DEADLINE_SECONDS}s exceeded "
                            f"during retry {retry_count}"
                        ),
                        partial_tool_results={"completed_tools": collected_tool_metadata}
                        if collected_tool_metadata
                        else None,
                        detected_injections=detected_injections,
                    )
                ]
            }

        call_timeout = min(LLM_CALL_TIMEOUT_SECONDS, deadline.remaining)
        messages.append(
            {"role": "user", "content": build_corrective_prompt(validation_error)}
        )

        try:
            retry_response = call_ollama_chat(
                messages=messages,
                tools=None,
                format_json=True,
                timeout=call_timeout,
                num_predict=384,
                caller=f"{specialist_type}_retry_{retry_count}",
            )
            retry_content = retry_response.get("message", {}).get("content", "")
            finding, validation_error = _validate_and_build_finding(
                retry_content,
                specialist_type,
                investigation_id,
                detected_injections=detected_injections,
            )
        except (socket.timeout, TimeoutError):
            if deadline.expired:
                fb_type = FALLBACK_DEADLINE_EXCEEDED
                fb_reason = f"Specialist deadline of {SPECIALIST_DEADLINE_SECONDS}s exceeded"
            else:
                fb_type = FALLBACK_LLM_CALL_TIMEOUT
                fb_reason = f"Retry LLM call timed out after {call_timeout:.0f}s"
            return {
                "findings": [
                    _make_fallback_finding(
                        specialist_type=specialist_type,
                        investigation_id=investigation_id,
                        fallback_type=fb_type,
                        fallback_reason=fb_reason,
                        partial_tool_results={"completed_tools": collected_tool_metadata}
                        if collected_tool_metadata
                        else None,
                        detected_injections=detected_injections,
                    )
                ]
            }
        except (ConnectionRefusedError, OSError, RuntimeError) as exc:
            return {
                "findings": [
                    _make_fallback_finding(
                        specialist_type=specialist_type,
                        investigation_id=investigation_id,
                        fallback_type=FALLBACK_LLM_CONNECTION_ERROR,
                        fallback_reason=f"LLM communication failed on retry: {type(exc).__name__}: {exc}",
                        partial_tool_results={"completed_tools": collected_tool_metadata}
                        if collected_tool_metadata
                        else None,
                        detected_injections=detected_injections,
                    )
                ]
            }

    # Step 4: Final resolution
    if finding is None:
        fallback_cat = (
            FALLBACK_TOOL_CAP_EXHAUSTED
            if tool_call_count >= MAX_TOOL_CALLS
            else FALLBACK_SCHEMA_VALIDATION_EXHAUSTED
        )
        return {
            "findings": [
                _make_fallback_finding(
                    specialist_type=specialist_type,
                    investigation_id=investigation_id,
                    fallback_type=fallback_cat,
                    fallback_reason=f"Schema validation failed after {retry_count} retries: {validation_error}",
                    partial_tool_results={"completed_tools": collected_tool_metadata}
                    if collected_tool_metadata
                    else None,
                    detected_injections=detected_injections,
                )
            ]
        }

    # Successfully validated normal finding (actual confidence, no fallback_type)
    return {"findings": [finding]}


def phishing_analyst_node(state: SecOpsInvestigationState) -> dict[str, Any]:
    """Phishing Analyst specialist node: real LLM reasoning with Phase 3/4 tools."""
    return _run_specialist("phishing_analyst", state)


def threat_intel_node(state: SecOpsInvestigationState) -> dict[str, Any]:
    """Threat Intelligence specialist node: real LLM reasoning with Phase 3/4 tools."""
    return _run_specialist("threat_intel", state)


def attack_surface_node(state: SecOpsInvestigationState) -> dict[str, Any]:
    """Attack Surface specialist node: real LLM reasoning with Phase 3/4 tools."""
    return _run_specialist("attack_surface", state)
