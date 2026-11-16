"""
HTTP Header Auditor security tool.

Phase 4 scope: deterministic HTTP response header inspection and security audit.
No risk verdicts, no "malicious"/"safe" conclusions, no policy decisions.

Key features:
- SSRF guard re-validated at every redirect hop.
- Strict redirect limit (max 3 hops).
- Connection directly to the validated IP with Host header to prevent DNS rebinding.
- Strict timeout enforcement (connect <= 5s, total <= 5s).
- Response body cap (1MB) to prevent resource exhaustion.
- No cookies, credentials, or custom auth sent.

Uses only Python standard library: http.client, urllib.parse, socket, ssl.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import time
from typing import Any
from urllib.parse import urljoin, urlparse

from backend.app.tools.schemas import ToolResult, ToolStatus
from backend.app.tools.ssrf_guard import resolve_and_validate, validate_scheme

MAX_REDIRECTS = 3
MAX_RESPONSE_BYTES = 1024 * 1024  # 1MB
DEFAULT_TIMEOUT = 5.0

# Known security headers to observe
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "x-xss-protection",
)


def _audit_headers(raw_headers: dict[str, str]) -> dict[str, Any]:
    """Extract and analyze standard security headers purely observationally."""
    lower_headers = {k.lower(): v for k, v in raw_headers.items()}

    present_headers: dict[str, str] = {}
    missing_headers: list[str] = []

    for header in SECURITY_HEADERS:
        if header in lower_headers:
            present_headers[header] = lower_headers[header]
        else:
            missing_headers.append(header)

    info_disclosure: dict[str, str] = {}
    for disclosure_hdr in ("server", "x-powered-by", "x-aspnet-version"):
        if disclosure_hdr in lower_headers:
            info_disclosure[disclosure_hdr] = lower_headers[disclosure_hdr]

    return {
        "security_headers_present": present_headers,
        "security_headers_missing": missing_headers,
        "hsts_present": "strict-transport-security" in lower_headers,
        "csp_present": "content-security-policy" in lower_headers,
        "x_frame_options_present": "x-frame-options" in lower_headers,
        "x_content_type_options_present": "x-content-type-options" in lower_headers,
        "information_disclosure_headers": info_disclosure,
    }


def audit_http_headers(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = MAX_REDIRECTS,
) -> ToolResult:
    """Perform HTTP header security audit on a URL.

    Follows redirects manually up to max_redirects hops, applying the SSRF
    guard on every single destination hop.

    Returns:
        ToolResult with status code, redirect history, raw headers,
        and security header observations.
    """
    tool_name = "header_auditor"
    current_url = url
    redirect_chain: list[dict[str, Any]] = []
    start_time = time.monotonic()

    for hop in range(max_redirects + 1):
        elapsed = time.monotonic() - start_time
        remaining_timeout = max(0.1, timeout - elapsed)
        if elapsed >= timeout:
            return ToolResult(
                tool_name=tool_name,
                target=url,
                status=ToolStatus.TIMEOUT,
                error_message=f"Total execution exceeded timeout of {timeout}s",
                data={"redirect_chain": redirect_chain},
            )

        # 1. Validate Scheme
        valid_scheme, scheme = validate_scheme(current_url)
        if not valid_scheme:
            return ToolResult(
                tool_name=tool_name,
                target=url,
                status=ToolStatus.BLOCKED_SCHEME,
                error_message=(
                    f"Scheme '{scheme or 'unknown'}' in hop {hop} is not allowed."
                ),
                data={"redirect_chain": redirect_chain},
            )

        # 2. Parse URL
        try:
            parsed = urlparse(current_url)
        except Exception as exc:
            return ToolResult(
                tool_name=tool_name,
                target=url,
                status=ToolStatus.ERROR,
                error_message=f"Failed to parse URL '{current_url}': {exc}",
                data={"redirect_chain": redirect_chain},
            )

        hostname = parsed.hostname
        if not hostname:
            return ToolResult(
                tool_name=tool_name,
                target=url,
                status=ToolStatus.ERROR,
                error_message=f"No hostname in URL '{current_url}'",
                data={"redirect_chain": redirect_chain},
            )

        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        # 3. SSRF Guard & Resolution
        # Check IP literal or hostname
        try:
            addr = ipaddress.ip_address(hostname)
            from backend.app.tools.ssrf_guard import _is_public_ip

            if not _is_public_ip(addr):
                return ToolResult(
                    tool_name=tool_name,
                    target=url,
                    status=ToolStatus.BLOCKED_SSRF,
                    error_message=f"Target IP '{hostname}' is not publicly routable (SSRF blocked).",
                    data={"redirect_chain": redirect_chain},
                )
            target_ip = str(addr)
        except ValueError:
            target_ip, is_safe = resolve_and_validate(hostname)
            if not is_safe:
                if target_ip:
                    return ToolResult(
                        tool_name=tool_name,
                        target=url,
                        status=ToolStatus.BLOCKED_SSRF,
                        error_message=(
                            f"Hostname '{hostname}' in hop {hop} resolved to non-public IP (SSRF blocked)."
                        ),
                        data={"redirect_chain": redirect_chain},
                    )
                else:
                    note = ""
                    if hostname.endswith(".invalid"):
                        note = " (RFC 2606/6761 reserved test domain; non-resolution is expected test fixture behavior)"
                    elif hostname.endswith(".local"):
                        note = " (RFC 6762 reserved link-local domain; resolution outside local network is inconclusive evidence, not SSRF)"
                    return ToolResult(
                        tool_name=tool_name,
                        target=url,
                        status=ToolStatus.DNS_ERROR,
                        error_message=(
                            f"DNS resolution failed for '{hostname}' in hop {hop}: Hostname could not be resolved.{note}"
                        ),
                        data={"redirect_chain": redirect_chain},
                    )

        # 4. HTTP Connection
        # SECURITY: We connect to target_ip (the validated address) to prevent
        # DNS rebinding.  For HTTPS, we wrap the raw socket with SSL using
        # server_hostname=hostname for SNI and certificate validation, then
        # inject the pre-connected socket into HTTPSConnection so .request()
        # never re-resolves DNS.
        conn = None
        raw_sock = None  # Track for cleanup if wrap_socket fails
        try:
            if scheme == "https":
                try:
                    import certifi

                    ssl_context = ssl.create_default_context(cafile=certifi.where())
                except ImportError:
                    ssl_context = ssl.create_default_context()

                # Connect to validated IP, wrap with SSL for proper SNI
                raw_sock = socket.create_connection(
                    (target_ip, port), timeout=remaining_timeout
                )
                ssl_sock = ssl_context.wrap_socket(
                    raw_sock, server_hostname=hostname
                )
                raw_sock = None  # Ownership transferred to ssl_sock
                conn = http.client.HTTPSConnection(
                    hostname,
                    port=port,
                    timeout=remaining_timeout,
                    context=ssl_context,
                )
                # Inject the pre-connected SSL socket so .request() skips
                # .connect() and never re-resolves DNS.
                conn.sock = ssl_sock
            else:
                conn = http.client.HTTPConnection(
                    target_ip,
                    port=port,
                    timeout=remaining_timeout,
                )

            # Send minimal GET request with Host header only (no cookies/auth)
            conn.request(
                "GET",
                path,
                headers={
                    "Host": f"{hostname}:{port}" if parsed.port else hostname,
                    "User-Agent": "SentinelAI-SecurityAuditor/1.0",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )

            response = conn.getresponse()
            status_code = response.status
            headers_dict = {k: v for k, v in response.getheaders()}

            # Read body with size cap to prevent resource exhaustion
            body_bytes = b""
            bytes_read = 0
            is_truncated = False
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                bytes_read += len(chunk)
                if bytes_read > MAX_RESPONSE_BYTES:
                    is_truncated = True
                    break
                body_bytes += chunk

            redirect_chain.append(
                {
                    "hop": hop,
                    "url": current_url,
                    "status_code": status_code,
                    "target_ip": target_ip,
                }
            )

            # Check for redirect status (301, 302, 303, 307, 308)
            if status_code in (301, 302, 303, 307, 308):
                location = headers_dict.get("Location") or headers_dict.get("location")
                if not location:
                    # Redirect without Location header — treat as final response
                    pass
                elif hop >= max_redirects:
                    return ToolResult(
                        tool_name=tool_name,
                        target=url,
                        status=ToolStatus.ERROR,
                        error_message=f"Exceeded maximum redirect limit of {max_redirects} hops.",
                        data={
                            "redirect_chain": redirect_chain,
                            "final_url": current_url,
                        },
                    )
                else:
                    # Resolve relative redirect URL
                    current_url = urljoin(current_url, location)
                    continue

            # Final response reached
            audit_findings = _audit_headers(headers_dict)
            return ToolResult(
                tool_name=tool_name,
                target=url,
                status=ToolStatus.SUCCESS,
                data={
                    "final_url": current_url,
                    "status_code": status_code,
                    "headers": headers_dict,
                    "audit": audit_findings,
                    "redirect_chain": redirect_chain,
                    "response_size_bytes": bytes_read,
                    "body_truncated": is_truncated,
                },
            )

        except (socket.timeout, TimeoutError):
            return ToolResult(
                tool_name=tool_name,
                target=url,
                status=ToolStatus.TIMEOUT,
                error_message=f"HTTP request to '{hostname}' timed out after {timeout}s",
                data={"redirect_chain": redirect_chain},
            )
        except (socket.gaierror, ConnectionRefusedError, ssl.SSLError, OSError) as exc:
            return ToolResult(
                tool_name=tool_name,
                target=url,
                status=ToolStatus.NETWORK_ERROR,
                error_message=f"Network error communicating with '{hostname}': {exc}",
                data={"redirect_chain": redirect_chain},
            )
        finally:
            if raw_sock:
                try:
                    raw_sock.close()
                except Exception:
                    pass
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

    return ToolResult(
        tool_name=tool_name,
        target=url,
        status=ToolStatus.ERROR,
        error_message="Unexpected loop termination in redirect handler.",
        data={"redirect_chain": redirect_chain},
    )
