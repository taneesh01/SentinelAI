"""
URL structural analysis tool.

Phase 4 scope: deterministic structural observations ONLY.
No risk verdicts, no "malicious"/"safe" conclusions, no policy decisions.

Observations include: scheme, hostname, port, path/query characteristics,
Shannon entropy, subdomain count, and punycode presence.

This tool does NOT make HTTP connections.  It performs DNS resolution only
to validate the target against the SSRF guard.

PLACEHOLDER NOTE
================
The entropy thresholds (4.0) and subdomain threshold (3) used for the
boolean observation flags are placeholder heuristics for demonstration
and testing purposes.  They are NOT derived from any specification and
will be tuned or replaced by the Risk Engine in a later phase.
"""
from __future__ import annotations

import math
from collections import Counter
from urllib.parse import unquote, urlparse

from backend.app.tools.schemas import ToolResult, ToolStatus
from backend.app.tools.ssrf_guard import is_safe_target, validate_scheme


def _shannon_entropy(s: str) -> float:
    """Calculate Shannon entropy (bits per character) of a string.

    Returns 0.0 for empty strings.
    Higher values indicate more randomness / less structure.
    """
    if not s:
        return 0.0
    counts = Counter(s)
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _has_punycode(hostname: str) -> bool:
    """Check if any label in the hostname uses punycode encoding (xn--)."""
    return any(label.startswith("xn--") for label in hostname.lower().split("."))


def analyze_url(url: str) -> ToolResult:
    """Analyze URL structure and return deterministic observations.

    This tool performs structural analysis of the URL string and validates
    the target hostname against the SSRF guard.  It does NOT make HTTP
    connections or follow redirects.

    Returns a ToolResult with observations including:
    - scheme, hostname, port, path, query
    - path/query length and Shannon entropy
    - subdomain count
    - punycode presence

    The boolean observation flags (has_high_entropy_path, etc.) use
    placeholder thresholds — see module docstring.
    """
    tool_name = "url_analyzer"

    # Scheme validation
    scheme_valid, scheme = validate_scheme(url)
    if not scheme_valid:
        return ToolResult(
            tool_name=tool_name,
            target=url,
            status=ToolStatus.BLOCKED_SCHEME,
            error_message=(
                f"Scheme '{scheme or 'unknown'}' is not allowed. "
                "Only http/https permitted."
            ),
        )

    # Parse URL
    try:
        parsed = urlparse(url)
    except Exception as exc:
        return ToolResult(
            tool_name=tool_name,
            target=url,
            status=ToolStatus.ERROR,
            error_message=f"URL parse error: {type(exc).__name__}",
        )

    hostname = parsed.hostname or ""
    port = parsed.port
    path = parsed.path or "/"
    query = parsed.query or ""

    if not hostname:
        return ToolResult(
            tool_name=tool_name,
            target=url,
            status=ToolStatus.ERROR,
            error_message="No hostname in URL.",
        )

    # SSRF check — validates resolved addresses for this hostname.
    # For IP literals, validated directly without DNS resolution.
    # Distinguishes genuine SSRF (resolving to private IP) from DNS non-resolution (unavailable evidence).
    import ipaddress
    from backend.app.tools.ssrf_guard import _is_public_ip, resolve_and_validate

    try:
        addr = ipaddress.ip_address(hostname)
        if not _is_public_ip(addr):
            return ToolResult(
                tool_name=tool_name,
                target=url,
                status=ToolStatus.BLOCKED_SSRF,
                error_message=f"Target IP '{hostname}' is not a publicly routable address.",
            )
        dns_status = "resolved"
    except ValueError:
        first_ip, is_safe = resolve_and_validate(hostname)
        if not is_safe and first_ip:
            # Resolved to an actual private / loopback / disallowed IP address
            return ToolResult(
                tool_name=tool_name,
                target=url,
                status=ToolStatus.BLOCKED_SSRF,
                error_message=(
                    f"Target hostname '{hostname}' resolves to a disallowed address."
                ),
            )
        dns_status = "resolved" if is_safe else "unresolved"

    # --- Structural observations (no network I/O beyond DNS above) ---

    labels = hostname.split(".")
    # Convention: TLD and registered domain are the last 2 labels;
    # everything else counts as subdomains.
    subdomain_count = max(0, len(labels) - 2)

    path_decoded = unquote(path)
    query_decoded = unquote(query) if query else ""

    path_entropy = _shannon_entropy(path_decoded)
    query_entropy = _shannon_entropy(query_decoded)

    has_punycode = _has_punycode(hostname)

    # Placeholder heuristic thresholds — NOT spec-derived.
    # Will be replaced/tuned by the Risk Engine in later phases.
    high_entropy_threshold = 4.0
    excessive_subdomain_threshold = 3

    data = {
        "scheme": scheme,
        "hostname": hostname,
        "port": port,
        "path": path,
        "query": query if query else None,
        "path_length": len(path),
        "query_length": len(query),
        "path_entropy": round(path_entropy, 4),
        "query_entropy": round(query_entropy, 4),
        "dns_status": dns_status,
        "subdomain_count": subdomain_count,
        "has_punycode": has_punycode,
        "has_excessive_subdomains": subdomain_count > excessive_subdomain_threshold,
        "has_high_entropy_path": (
            path_entropy > high_entropy_threshold and len(path) > 10
        ),
        "has_high_entropy_query": (
            query_entropy > high_entropy_threshold and len(query) > 10
        ),
    }

    return ToolResult(
        tool_name=tool_name,
        target=url,
        status=ToolStatus.SUCCESS,
        data=data,
    )
