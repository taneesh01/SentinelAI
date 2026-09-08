"""
SSRF (Server-Side Request Forgery) guard for SentinelAI security tools.

SECURITY-CRITICAL MODULE
========================
This module validates that network targets are publicly routable before any
connection attempt.  All resolved IP addresses must pass validation — if ANY
address is non-public, the target is rejected.

Key protections:
- IPv4 private ranges (10.x, 172.16-31.x, 192.168.x)
- Loopback (127.0.0.0/8, ::1)
- Link-local (169.254.x.x, fe80::/10) including cloud metadata endpoints
- IPv4-mapped IPv6 (::ffff:127.0.0.1)
- Multicast, reserved, and unspecified addresses
- Scheme restriction to http/https only

Uses only Python standard library: ipaddress, socket, urllib.parse.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

# Only these schemes are allowed for outbound requests.
ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})


def validate_scheme(url: str) -> tuple[bool, str]:
    """Validate that a URL uses an allowed scheme (http or https).

    Returns:
        (is_valid, scheme): is_valid is True if the scheme is allowed.
        scheme is the lowercased extracted scheme, or empty string on parse failure.
    """
    try:
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
    except Exception:
        return False, ""
    return scheme in ALLOWED_SCHEMES, scheme


def _is_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check if an IP address is publicly routable.

    Rejects: loopback, private, link-local, multicast, reserved, unspecified.

    SECURITY NOTE: Explicitly handles IPv4-mapped IPv6 addresses (e.g.
    ``::ffff:127.0.0.1``) by extracting and validating the embedded IPv4
    address.  Without this check, an attacker can bypass IPv4 denylist
    checks by encoding a private IPv4 address inside an IPv6 wrapper.
    """
    # Handle IPv4-mapped IPv6 (e.g., ::ffff:127.0.0.1 → 127.0.0.1)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    # Explicit rejection of every non-global category.
    # We list them individually rather than using `is_global` for clarity
    # and because `is_global` semantics changed across Python versions.
    if addr.is_loopback:
        return False
    if addr.is_private:
        return False
    if addr.is_link_local:
        return False
    if addr.is_multicast:
        return False
    if addr.is_reserved:
        return False
    if addr.is_unspecified:
        return False

    return True


def is_safe_target(hostname_or_ip: str) -> bool:
    """Check if a hostname or IP address is safe to connect to.

    For IP literals, validates directly without DNS resolution.
    For hostnames, resolves all addresses and validates every one.
    Returns False if ANY resolved address is non-public.
    """
    # Try parsing as an IP literal first (no DNS needed)
    try:
        addr = ipaddress.ip_address(hostname_or_ip)
        return _is_public_ip(addr)
    except ValueError:
        pass

    # It's a hostname — resolve and validate all addresses
    _first_ip, is_safe = resolve_and_validate(hostname_or_ip)
    return is_safe


def resolve_and_validate(hostname: str) -> tuple[str, bool]:
    """Resolve a hostname to IP addresses and validate all of them.

    Returns:
        (first_resolved_ip, is_safe)
        - first_resolved_ip: string of the first resolved address,
          or empty string if resolution fails.
        - is_safe: True only if ALL resolved addresses are publicly routable.
          False if any address is non-public, or if resolution fails.

    SECURITY NOTE: Every resolved address is checked, not just the first.
    An attacker-controlled DNS could return a mix of public and private
    addresses; if ANY is private, the entire target is rejected.
    """
    try:
        addr_infos = socket.getaddrinfo(
            hostname,
            None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM,
        )
    except socket.gaierror:
        return ("", False)
    except socket.timeout:
        return ("", False)
    except OSError:
        return ("", False)

    if not addr_infos:
        return ("", False)

    # Extract unique IP addresses (preserving first-seen order)
    seen_ips: set[str] = set()
    all_ips: list[str] = []
    for _family, _type, _proto, _canonname, sockaddr in addr_infos:
        ip_str = sockaddr[0]
        if ip_str not in seen_ips:
            seen_ips.add(ip_str)
            all_ips.append(ip_str)

    if not all_ips:
        return ("", False)

    first_ip = all_ips[0]

    # Validate EVERY resolved address
    for ip_str in all_ips:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return (first_ip, False)
        if not _is_public_ip(addr):
            return (first_ip, False)

    return (first_ip, True)
