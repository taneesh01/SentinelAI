"""
Automated SSRF Hardened Protections Regression Tests (Phase 13.3.1)
==================================================================

Explicitly validates SSRF boundaries against:
1. Multi-address DNS responses containing both public and private IP addresses.
2. DNS rebinding between initial resolution and connection time (TOCTOU).
3. HTTP redirects to loopback, private, and cloud metadata destinations.
4. IPv4-mapped IPv6 representations of restricted ranges.
5. Unresolvable hostname handling across all security tools.

Zero external network access. Strictly hermetic unit testing using mock DNS/sockets.
"""
from __future__ import annotations

import ipaddress
import socket
from typing import Any
from unittest.mock import MagicMock, patch
import pytest

from backend.app.tools.schemas import ToolStatus
from backend.app.tools.ssrf_guard import (
    _is_public_ip,
    is_safe_target,
    resolve_and_validate,
    validate_scheme,
)
from backend.app.tools.url_analyzer import analyze_url
from backend.app.tools.dns_ssl_inspector import inspect_dns_ssl
from backend.app.tools.header_auditor import audit_http_headers


class TestSSRFHardenedProtections:
    """Rigorous SSRF defense verification suite."""

    # 1. Multi-address DNS containing both public and private IP addresses
    def test_multi_address_dns_with_public_and_private_ips_blocks_all(self):
        """If ANY address in a multi-homed resolution is non-public, target must be rejected."""
        mock_addrinfo = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 80)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.1", 80)),
        ]

        with patch("socket.getaddrinfo", return_value=mock_addrinfo):
            first_ip, is_safe = resolve_and_validate("dual-homed.evil.com")
            assert first_ip == "93.184.216.34"
            assert is_safe is False, "Multi-address DNS containing private IP must fail validation"
            assert is_safe_target("dual-homed.evil.com") is False

            url_res = analyze_url("http://dual-homed.evil.com/login")
            assert url_res.status == ToolStatus.BLOCKED_SSRF

            dns_res = inspect_dns_ssl("dual-homed.evil.com")
            assert dns_res.status == ToolStatus.BLOCKED_SSRF

            hdr_res = audit_http_headers("http://dual-homed.evil.com/check")
            assert hdr_res.status == ToolStatus.BLOCKED_SSRF

    # 2. DNS rebinding between initial resolution and connection
    @patch("backend.app.tools.dns_ssl_inspector.socket.getaddrinfo")
    @patch("backend.app.tools.dns_ssl_inspector.ssl.create_default_context")
    @patch("backend.app.tools.dns_ssl_inspector.socket.create_connection")
    def test_dns_rebinding_prevention_connects_to_validated_ip(
        self,
        mock_create_conn: MagicMock,
        mock_ssl_ctx: MagicMock,
        mock_addrinfo: MagicMock,
    ):
        """Tools must connect to the pre-validated target_ip and never re-resolve hostname on connect."""
        validated_public_ip = "93.184.216.34"
        mock_addrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (validated_public_ip, 443))
        ]

        mock_raw_sock = MagicMock()
        mock_create_conn.return_value.__enter__.return_value = mock_raw_sock

        mock_ssl_sock = MagicMock()
        mock_ssl_ctx.return_value.wrap_socket.return_value.__enter__.return_value = mock_ssl_sock
        mock_ssl_sock.getpeercert.return_value = {}
        mock_ssl_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_ssl_sock.version.return_value = "TLSv1.3"

        res = inspect_dns_ssl("rebind.example.com", port=443, timeout=5.0)
        assert res.status == ToolStatus.SUCCESS

        mock_create_conn.assert_called_once()
        called_addr = mock_create_conn.call_args[0][0]
        assert called_addr == (validated_public_ip, 443), "Must connect to pre-validated IP to defeat rebinding"

    # 3. Redirects to loopback, private, and cloud metadata destinations
    @pytest.mark.parametrize("disallowed_target,resolves_to", [
        ("http://127.0.0.1:8000/admin", "127.0.0.1"),
        ("http://10.0.0.5/internal/status", "10.0.0.5"),
        ("http://172.16.0.1/config", "172.16.0.1"),
        ("http://192.168.1.1/router", "192.168.1.1"),
        ("http://169.254.169.254/latest/meta-data/", "169.254.169.254"),
        ("http://metadata.google.internal/computeMetadata/v1/", "169.254.169.254"),
    ])
    @patch("backend.app.tools.header_auditor.resolve_and_validate")
    @patch("backend.app.tools.header_auditor.socket.create_connection")
    @patch("backend.app.tools.header_auditor.http.client.HTTPConnection")
    def test_redirects_to_restricted_destinations_are_blocked(
        self,
        mock_http_conn: MagicMock,
        mock_create_conn: MagicMock,
        mock_resolve: MagicMock,
        disallowed_target: str,
        resolves_to: str,
    ):
        """Header auditor must validate each redirect hop and abort with BLOCKED_SSRF on restricted targets."""
        # Hop 0: public target
        # Hop 1: disallowed target
        mock_resolve.side_effect = [
            ("93.184.216.34", True),   # hop 0: safe public IP
            (resolves_to, False),      # hop 1: disallowed non-public IP
        ]

        mock_raw_sock = MagicMock()
        mock_create_conn.return_value = mock_raw_sock

        conn_instance = MagicMock()
        mock_http_conn.return_value = conn_instance

        mock_resp = MagicMock()
        mock_resp.status = 302
        mock_resp.getheaders.return_value = [("Location", disallowed_target)]
        mock_resp.read.return_value = b""
        conn_instance.getresponse.return_value = mock_resp

        result = audit_http_headers("http://initial-public.example.com/start", timeout=5.0)
        assert result.status == ToolStatus.BLOCKED_SSRF
        assert "SSRF blocked" in result.error_message or "disallowed" in result.error_message

    # 4. IPv4-mapped IPv6 addresses
    @pytest.mark.parametrize("mapped_ip", [
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:172.16.0.1",
        "::ffff:192.168.1.1",
        "::ffff:169.254.169.254",
    ])
    def test_ipv4_mapped_ipv6_addresses_are_rejected(self, mapped_ip: str):
        """IPv4-mapped IPv6 wrappers around private/loopback/metadata addresses must be rejected."""
        ip_obj = ipaddress.ip_address(mapped_ip)
        assert _is_public_ip(ip_obj) is False
        assert is_safe_target(mapped_ip) is False

        # Tools rejection
        url_res = analyze_url(f"http://[{mapped_ip}]/index")
        assert url_res.status == ToolStatus.BLOCKED_SSRF

        hdr_res = audit_http_headers(f"http://[{mapped_ip}]/check")
        assert hdr_res.status == ToolStatus.BLOCKED_SSRF

        dns_res = inspect_dns_ssl(f"[{mapped_ip}]")
        assert dns_res.status == ToolStatus.BLOCKED_SSRF

    # 5. Unresolvable hostname handling
    def test_unresolvable_hostname_handling(self):
        """Unresolvable hostnames must not crash or leak SSRF blocks; structural analysis continues."""
        unresolvable_host = "nonexistent.example.invalid"

        with patch("socket.getaddrinfo", side_effect=socket.gaierror(8, "nodename nor servname provided")):
            # url_analyzer proceeds with offline lexical analysis
            url_res = analyze_url(f"https://{unresolvable_host}/verify?case=DEMO-001")
            assert url_res.status == ToolStatus.SUCCESS
            assert url_res.data["dns_status"] == "unresolved"
            assert url_res.data["path"] == "/verify"

            # Network-connecting tools report DNS_ERROR
            dns_res = inspect_dns_ssl(unresolvable_host)
            assert dns_res.status == ToolStatus.DNS_ERROR
            assert "DNS resolution failed" in dns_res.error_message

            hdr_res = audit_http_headers(f"https://{unresolvable_host}/")
            assert hdr_res.status == ToolStatus.DNS_ERROR
            assert "DNS resolution failed" in hdr_res.error_message
