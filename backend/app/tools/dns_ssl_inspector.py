"""
DNS and SSL/TLS inspection tool.

Phase 4 scope: deterministic DNS resolution and SSL certificate inspection ONLY.
No risk verdicts, no "malicious"/"safe" conclusions, no policy decisions.

Target input: Hostname or domain (e.g., "example.com" or "example.com:443").
Rejects URLs with schemes (e.g., "https://...").

Uses only Python standard library: socket, ssl, datetime, ipaddress.
"""
from __future__ import annotations

import datetime
import ipaddress
import socket
import ssl
from typing import Any

from backend.app.tools.schemas import ToolResult, ToolStatus
from backend.app.tools.ssrf_guard import resolve_and_validate


def inspect_dns_ssl(
    target: str,
    port: int = 443,
    timeout: float = 5.0,
) -> ToolResult:
    """Inspect DNS resolution and SSL/TLS certificate for a target hostname.

    Parameters:
        target: Hostname (e.g., "example.com" or "example.com:443").
                Must NOT include a scheme (http:// or https://).
        port: Default port for SSL inspection if not specified in target string.
        timeout: Socket timeout in seconds (default: 5.0s).

    Returns:
        ToolResult with DNS records and parsed SSL certificate observations.
    """
    tool_name = "dns_ssl_inspector"

    # Reject scheme prefixes
    if "://" in target:
        return ToolResult(
            tool_name=tool_name,
            target=target,
            status=ToolStatus.BLOCKED_SCHEME,
            error_message=(
                "Target must be a hostname (e.g., 'example.com'), not a URL with a scheme."
            ),
        )

    # Parse hostname and optional port
    hostname = target.strip()
    if not hostname:
        return ToolResult(
            tool_name=tool_name,
            target=target,
            status=ToolStatus.ERROR,
            error_message="Target hostname cannot be empty.",
        )

    # Handle IPv6 literal bracket notation or host:port
    target_port = port
    if hostname.startswith("[") and "]" in hostname:
        # IPv6 format e.g. [::1]:443 or [2606:2800:220:1:248:1893:25c8:1946]
        closing_idx = hostname.find("]")
        raw_host = hostname[1:closing_idx]
        remainder = hostname[closing_idx + 1 :]
        if remainder.startswith(":"):
            try:
                target_port = int(remainder[1:])
            except ValueError:
                return ToolResult(
                    tool_name=tool_name,
                    target=target,
                    status=ToolStatus.ERROR,
                    error_message=f"Invalid port in target: '{remainder[1:]}'",
                )
        hostname = raw_host
    elif ":" in hostname:
        parts = hostname.split(":")
        if len(parts) == 2:
            hostname = parts[0]
            try:
                target_port = int(parts[1])
            except ValueError:
                return ToolResult(
                    tool_name=tool_name,
                    target=target,
                    status=ToolStatus.ERROR,
                    error_message=f"Invalid port in target: '{parts[1]}'",
                )

    # SSRF Guard validation & DNS resolution
    # Check if direct IP literal first
    try:
        addr = ipaddress.ip_address(hostname)
        # Direct IP validation
        from backend.app.tools.ssrf_guard import _is_public_ip

        if not _is_public_ip(addr):
            return ToolResult(
                tool_name=tool_name,
                target=target,
                status=ToolStatus.BLOCKED_SSRF,
                error_message=f"IP target '{hostname}' is not a publicly routable address.",
            )
        resolved_ips = [str(addr)]
        first_ip = str(addr)
    except ValueError:
        # Hostname resolution
        try:
            addr_infos = socket.getaddrinfo(
                hostname,
                target_port,
                socket.AF_UNSPEC,
                socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            note = ""
            if hostname.endswith(".invalid"):
                note = " (Note: '.invalid' is an RFC 2606/6761 reserved test domain; non-resolution is expected test behavior, not infrastructure failure)"
            elif hostname.endswith(".local"):
                note = " (Note: '.local' is an RFC 6762 reserved link-local domain; resolution outside local network is inconclusive/unavailable evidence, not a threat)"
            return ToolResult(
                tool_name=tool_name,
                target=target,
                status=ToolStatus.DNS_ERROR,
                error_message=f"DNS resolution failed for '{hostname}': {exc}{note}",
            )
        except socket.timeout:
            return ToolResult(
                tool_name=tool_name,
                target=target,
                status=ToolStatus.TIMEOUT,
                error_message=f"DNS resolution timed out for '{hostname}'",
            )
        except Exception as exc:
            return ToolResult(
                tool_name=tool_name,
                target=target,
                status=ToolStatus.ERROR,
                error_message=f"DNS resolution error: {exc}",
            )

        if not addr_infos:
            return ToolResult(
                tool_name=tool_name,
                target=target,
                status=ToolStatus.DNS_ERROR,
                error_message=f"No DNS records found for '{hostname}'",
            )

        # Extract unique IPs
        seen_ips: set[str] = set()
        resolved_ips = []
        for _fam, _typ, _proto, _canon, sockaddr in addr_infos:
            ip_str = sockaddr[0]
            if ip_str not in seen_ips:
                seen_ips.add(ip_str)
                resolved_ips.append(ip_str)

        if not resolved_ips:
            return ToolResult(
                tool_name=tool_name,
                target=target,
                status=ToolStatus.DNS_ERROR,
                error_message=f"No DNS records found for '{hostname}'",
            )

        # Validate EVERY resolved address from this single resolution
        # (Defends against DNS TOCTOU by never re-resolving)
        from backend.app.tools.ssrf_guard import _is_public_ip

        for ip_str in resolved_ips:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
            except ValueError:
                return ToolResult(
                    tool_name=tool_name,
                    target=target,
                    status=ToolStatus.BLOCKED_SSRF,
                    error_message=f"Target '{hostname}' returned unparseable IP '{ip_str}'",
                )
            if not _is_public_ip(ip_obj):
                return ToolResult(
                    tool_name=tool_name,
                    target=target,
                    status=ToolStatus.BLOCKED_SSRF,
                    error_message=(
                        f"Target '{hostname}' resolved to disallowed or private address."
                    ),
                )

        first_ip = resolved_ips[0]

    dns_data: dict[str, Any] = {
        "hostname": hostname,
        "port": target_port,
        "resolved_ips": resolved_ips,
        "primary_ip": first_ip,
        "ip_count": len(resolved_ips),
    }

    # SSL/TLS inspection
    ssl_data: dict[str, Any] = {
        "ssl_supported": False,
        "certificate": None,
    }

    try:
        import certifi

        ssl_context = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ssl_context = ssl.create_default_context()

    try:
        with socket.create_connection((first_ip, target_port), timeout=timeout) as sock:
            with ssl_context.wrap_socket(sock, server_hostname=hostname) as sslobj:
                cert = sslobj.getpeercert()
                cipher = sslobj.cipher()
                tls_version = sslobj.version()

                ssl_data["ssl_supported"] = True
                ssl_data["tls_version"] = tls_version
                ssl_data["cipher"] = cipher[0] if cipher else None

                if cert:
                    # Parse dates
                    not_before_str = cert.get("notBefore")
                    not_after_str = cert.get("notAfter")
                    not_before_dt = None
                    not_after_dt = None
                    days_remaining = None
                    is_expired = None

                    date_fmt = "%b %d %H:%M:%S %Y %Z"
                    if not_after_str:
                        try:
                            not_after_dt = datetime.datetime.strptime(
                                not_after_str, date_fmt
                            ).replace(tzinfo=datetime.timezone.utc)
                            now = datetime.datetime.now(datetime.timezone.utc)
                            delta = not_after_dt - now
                            days_remaining = round(delta.total_seconds() / 86400, 1)
                            is_expired = delta.total_seconds() < 0
                        except Exception:
                            pass

                    if not_before_str:
                        try:
                            not_before_dt = datetime.datetime.strptime(
                                not_before_str, date_fmt
                            ).replace(tzinfo=datetime.timezone.utc)
                        except Exception:
                            pass

                    # Extract SANs
                    san_list = [
                        item[1]
                        for item in cert.get("subjectAltName", ())
                        if len(item) == 2
                    ]

                    # Extract Subject and Issuer
                    def _format_x509_name(
                        name_tuple: tuple[tuple[tuple[str, str], ...], ...]
                    ) -> dict[str, str]:
                        res = {}
                        for rdn in name_tuple:
                            for k, v in rdn:
                                res[k] = v
                        return res

                    subject_dict = _format_x509_name(cert.get("subject", ()))
                    issuer_dict = _format_x509_name(cert.get("issuer", ()))

                    ssl_data["certificate"] = {
                        "subject": subject_dict,
                        "issuer": issuer_dict,
                        "subject_alt_names": san_list,
                        "valid_from": not_before_str,
                        "valid_until": not_after_str,
                        "days_until_expiration": days_remaining,
                        "is_expired": is_expired,
                        "serial_number": cert.get("serialNumber"),
                        "version": cert.get("version"),
                    }
    except socket.timeout:
        # If SSL connection timed out
        return ToolResult(
            tool_name=tool_name,
            target=target,
            status=ToolStatus.TIMEOUT,
            error_message=f"Connection to '{hostname}:{target_port}' timed out after {timeout}s",
            data={"dns": dns_data, "ssl": ssl_data},
        )
    except (ssl.SSLError, ssl.CertificateError) as exc:
        ssl_data["ssl_error"] = str(exc)
        # DNS succeeded, SSL failed/unsupported
    except (ConnectionRefusedError, OSError) as exc:
        ssl_data["connection_error"] = str(exc)

    return ToolResult(
        tool_name=tool_name,
        target=target,
        status=ToolStatus.SUCCESS,
        data={
            "dns": dns_data,
            "ssl": ssl_data,
        },
    )
