"""
Phase 4 — Tests for deterministic security tools.

All tests are fully offline (mocked network).  No real DNS resolution,
no real socket connections, no real HTTP requests.
"""
from __future__ import annotations

import ipaddress
import socket
from unittest.mock import patch

import pytest

from backend.app.tools.dns_ssl_inspector import inspect_dns_ssl
from backend.app.tools.header_auditor import _audit_headers, audit_http_headers
from backend.app.tools.schemas import ToolResult, ToolStatus
from backend.app.tools.ssrf_guard import (
    ALLOWED_SCHEMES,
    _is_public_ip,
    is_safe_target,
    resolve_and_validate,
    validate_scheme,
)
from backend.app.tools.url_analyzer import _shannon_entropy, analyze_url


# Helper for mocking DNS — returns a getaddrinfo result for a public IP
def _mock_public_dns(*args, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]


def _mock_private_dns(*args, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.1", 0))]


# ===================================================================
# Schema tests
# ===================================================================


class TestToolSchemas:
    """Verify ToolStatus and ToolResult interface contract."""

    def test_tool_status_values(self) -> None:
        assert ToolStatus.SUCCESS == "success"
        assert ToolStatus.BLOCKED_SSRF == "blocked_ssrf"
        assert ToolStatus.BLOCKED_SCHEME == "blocked_scheme"
        assert ToolStatus.TIMEOUT == "timeout"
        assert ToolStatus.DNS_ERROR == "dns_error"
        assert ToolStatus.NETWORK_ERROR == "network_error"
        assert ToolStatus.ERROR == "error"

    def test_tool_result_success(self) -> None:
        result = ToolResult(
            tool_name="test_tool",
            target="https://example.com",
            status=ToolStatus.SUCCESS,
            data={"key": "value"},
        )
        assert result.tool_name == "test_tool"
        assert result.target == "https://example.com"
        assert result.status == ToolStatus.SUCCESS
        assert result.data == {"key": "value"}
        assert result.error_message is None

    def test_tool_result_error(self) -> None:
        result = ToolResult(
            tool_name="test_tool",
            target="bad-input",
            status=ToolStatus.ERROR,
            error_message="Something went wrong",
        )
        assert result.status == ToolStatus.ERROR
        assert result.error_message == "Something went wrong"
        assert result.data == {}  # default_factory

    def test_tool_result_forbids_extra_fields(self) -> None:
        with pytest.raises(Exception):
            ToolResult(
                tool_name="t",
                target="t",
                status=ToolStatus.SUCCESS,
                extra_field="not allowed",
            )


# ===================================================================
# SSRF guard tests  — SECURITY-CRITICAL
# ===================================================================


class TestSchemeValidation:
    """Verify scheme allow/denylist."""

    def test_http_allowed(self) -> None:
        valid, scheme = validate_scheme("http://example.com/")
        assert valid is True
        assert scheme == "http"

    def test_https_allowed(self) -> None:
        valid, scheme = validate_scheme("https://example.com/")
        assert valid is True
        assert scheme == "https"

    @pytest.mark.parametrize(
        "url",
        [
            "file:///etc/passwd",
            "ftp://example.com/",
            "gopher://evil.com/",
            "data:text/html,<h1>hi</h1>",
            "javascript:alert(1)",
        ],
    )
    def test_dangerous_schemes_rejected(self, url: str) -> None:
        valid, _scheme = validate_scheme(url)
        assert valid is False

    def test_empty_scheme(self) -> None:
        valid, scheme = validate_scheme("://no-scheme")
        assert valid is False

    def test_allowed_schemes_frozenset(self) -> None:
        assert ALLOWED_SCHEMES == frozenset({"http", "https"})


class TestIsPublicIp:
    """Verify _is_public_ip against every non-public IP category."""

    def test_loopback_ipv4(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("127.0.0.1")) is False

    def test_loopback_ipv6(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("::1")) is False

    def test_private_10(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("10.0.0.1")) is False

    def test_private_172(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("172.16.0.1")) is False

    def test_private_192(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("192.168.1.1")) is False

    def test_link_local_ipv4(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("169.254.169.254")) is False

    def test_link_local_ipv6(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("fe80::1")) is False

    def test_multicast(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("224.0.0.1")) is False

    def test_unspecified_ipv4(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("0.0.0.0")) is False

    def test_unspecified_ipv6(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("::")) is False

    def test_ipv4_mapped_ipv6_loopback(self) -> None:
        """::ffff:127.0.0.1 must be rejected — core SSRF bypass vector."""
        assert _is_public_ip(ipaddress.ip_address("::ffff:127.0.0.1")) is False

    def test_ipv4_mapped_ipv6_private(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("::ffff:10.0.0.1")) is False

    def test_ipv4_mapped_ipv6_link_local(self) -> None:
        """::ffff:169.254.169.254 — cloud metadata via IPv4-mapped IPv6."""
        assert _is_public_ip(ipaddress.ip_address("::ffff:169.254.169.254")) is False

    def test_public_ipv4(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("93.184.216.34")) is True

    def test_public_ipv6(self) -> None:
        assert _is_public_ip(ipaddress.ip_address("2606:2800:220:1:248:1893:25c8:1946")) is True


class TestIsSafeTarget:
    """Verify is_safe_target for IP literals and mocked hostnames."""

    def test_loopback_ip_literal(self) -> None:
        """IP literal 127.0.0.1 — no DNS needed, directly blocked."""
        assert is_safe_target("127.0.0.1") is False

    def test_metadata_ip_literal(self) -> None:
        """Cloud metadata endpoint — direct IP rejection."""
        assert is_safe_target("169.254.169.254") is False

    def test_ipv6_loopback_literal(self) -> None:
        assert is_safe_target("::1") is False

    def test_ipv4_mapped_ipv6_literal(self) -> None:
        assert is_safe_target("::ffff:127.0.0.1") is False

    def test_public_ip_literal(self) -> None:
        assert is_safe_target("93.184.216.34") is True

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo")
    def test_hostname_resolving_to_public(self, mock_dns: object) -> None:
        mock_dns.return_value = [  # type: ignore[attr-defined]
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]
        assert is_safe_target("example.com") is True

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo")
    def test_hostname_resolving_to_loopback(self, mock_dns: object) -> None:
        mock_dns.return_value = [  # type: ignore[attr-defined]
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
        ]
        assert is_safe_target("evil.com") is False

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo")
    def test_multi_address_any_private_blocks_all(self, mock_dns: object) -> None:
        """If hostname resolves to BOTH public and private, reject."""
        mock_dns.return_value = [  # type: ignore[attr-defined]
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0)),
        ]
        assert is_safe_target("mixed.example.com") is False

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo")
    def test_dns_failure(self, mock_dns: object) -> None:
        mock_dns.side_effect = socket.gaierror("Name resolution failed")  # type: ignore[attr-defined]
        assert is_safe_target("nonexistent.invalid") is False


class TestResolveAndValidate:
    """Verify resolve_and_validate return contract."""

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo")
    def test_returns_first_ip_and_safety(self, mock_dns: object) -> None:
        mock_dns.return_value = [  # type: ignore[attr-defined]
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
        ]
        first_ip, is_safe = resolve_and_validate("example.com")
        assert first_ip == "93.184.216.34"
        assert is_safe is True

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo")
    def test_private_resolution_returns_unsafe(self, mock_dns: object) -> None:
        mock_dns.return_value = [  # type: ignore[attr-defined]
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.1", 0)),
        ]
        first_ip, is_safe = resolve_and_validate("internal.corp")
        assert first_ip == "192.168.1.1"
        assert is_safe is False

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo")
    def test_dns_failure_returns_empty(self, mock_dns: object) -> None:
        mock_dns.side_effect = socket.gaierror("fail")  # type: ignore[attr-defined]
        first_ip, is_safe = resolve_and_validate("nonexistent.invalid")
        assert first_ip == ""
        assert is_safe is False

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo")
    def test_empty_result_returns_unsafe(self, mock_dns: object) -> None:
        mock_dns.return_value = []  # type: ignore[attr-defined]
        first_ip, is_safe = resolve_and_validate("empty.example")
        assert first_ip == ""
        assert is_safe is False


# ===================================================================
# URL Analyzer tests
# ===================================================================


class TestUrlAnalyzer:
    """Verify URL structural analysis tool."""

    def test_scheme_rejection(self) -> None:
        result = analyze_url("ftp://evil.com/file.txt")
        assert result.status == ToolStatus.BLOCKED_SCHEME
        assert result.tool_name == "url_analyzer"

    def test_ssrf_loopback_ip_literal(self) -> None:
        """http://127.0.0.1/ — IP literal, no DNS mock needed."""
        result = analyze_url("http://127.0.0.1/")
        assert result.status == ToolStatus.BLOCKED_SSRF

    def test_ssrf_metadata_ip_literal(self) -> None:
        result = analyze_url("http://169.254.169.254/latest/meta-data/")
        assert result.status == ToolStatus.BLOCKED_SSRF

    def test_ssrf_ipv4_mapped_ipv6(self) -> None:
        """IPv4-mapped IPv6 loopback in URL bracket notation."""
        result = analyze_url("http://[::ffff:127.0.0.1]/")
        assert result.status == ToolStatus.BLOCKED_SSRF

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo", side_effect=_mock_public_dns)
    def test_ordinary_url(self, _mock: object) -> None:
        result = analyze_url("https://example.com/about")
        assert result.status == ToolStatus.SUCCESS
        assert result.data["scheme"] == "https"
        assert result.data["hostname"] == "example.com"
        assert result.data["subdomain_count"] == 0
        assert result.data["has_punycode"] is False
        assert result.data["has_excessive_subdomains"] is False
        # Low entropy for a short simple path
        assert result.data["path_entropy"] < 4.0

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo", side_effect=_mock_public_dns)
    def test_suspicious_url(self, _mock: object) -> None:
        """URL with many subdomains, punycode, and high-entropy path."""
        url = (
            "https://a.b.c.d.xn--e1afmapc.com"
            "/aZ9xK3mQ7pL2nR5wB8vT1yU4iO6hJ"
            "?token=f4a8b3c2d1e0f9a8b7c6d5e4f3a2b1"
        )
        result = analyze_url(url)
        assert result.status == ToolStatus.SUCCESS
        assert result.data["has_punycode"] is True
        assert result.data["subdomain_count"] > 3
        assert result.data["has_excessive_subdomains"] is True
        assert result.data["path_entropy"] > 4.0
        assert result.data["has_high_entropy_path"] is True

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo", side_effect=_mock_private_dns)
    def test_ssrf_hostname_resolves_private(self, _mock: object) -> None:
        """Hostname resolving to private IP is blocked."""
        result = analyze_url("https://internal.corp/")
        assert result.status == ToolStatus.BLOCKED_SSRF

    def test_no_hostname(self) -> None:
        result = analyze_url("http:///no-host")
        assert result.status == ToolStatus.ERROR
        assert "hostname" in (result.error_message or "").lower()

    def test_entropy_function(self) -> None:
        """Verify Shannon entropy calculation."""
        assert _shannon_entropy("") == 0.0
        assert _shannon_entropy("aaaa") == 0.0  # uniform
        # "ab" has 1 bit per char
        assert abs(_shannon_entropy("ab") - 1.0) < 0.001
        # Random-looking string has higher entropy
        random_str = "aZ9xK3mQ7pL2nR5w"
        assert _shannon_entropy(random_str) > 3.5

    @patch("backend.app.tools.ssrf_guard.socket.getaddrinfo", side_effect=_mock_public_dns)
    def test_url_with_port(self, _mock: object) -> None:
        result = analyze_url("https://example.com:8443/api")
        assert result.status == ToolStatus.SUCCESS
        assert result.data["port"] == 8443


# ===================================================================
# DNS / SSL Inspector tests
# ===================================================================


class TestDnsSslInspector:
    """Verify DNS resolution and SSL certificate inspection tool."""

    def test_scheme_rejection(self) -> None:
        result = inspect_dns_ssl("https://example.com")
        assert result.status == ToolStatus.BLOCKED_SCHEME
        assert result.tool_name == "dns_ssl_inspector"

    def test_empty_target(self) -> None:
        result = inspect_dns_ssl("")
        assert result.status == ToolStatus.ERROR

    def test_invalid_port(self) -> None:
        result = inspect_dns_ssl("example.com:invalid_port")
        assert result.status == ToolStatus.ERROR

    def test_ssrf_direct_private_ip(self) -> None:
        result = inspect_dns_ssl("127.0.0.1")
        assert result.status == ToolStatus.BLOCKED_SSRF

    def test_ssrf_direct_metadata_ip(self) -> None:
        result = inspect_dns_ssl("169.254.169.254")
        assert result.status == ToolStatus.BLOCKED_SSRF

    @patch("backend.app.tools.dns_ssl_inspector.socket.getaddrinfo")
    def test_dns_resolution_failure(self, mock_dns: object) -> None:
        mock_dns.side_effect = socket.gaierror("Resolution error")  # type: ignore[attr-defined]
        result = inspect_dns_ssl("nonexistent.invalid")
        assert result.status == ToolStatus.DNS_ERROR

    @patch("backend.app.tools.dns_ssl_inspector.socket.getaddrinfo")
    def test_dns_resolution_timeout(self, mock_dns: object) -> None:
        mock_dns.side_effect = socket.timeout("DNS timed out")  # type: ignore[attr-defined]
        result = inspect_dns_ssl("slow-dns.invalid")
        assert result.status == ToolStatus.TIMEOUT

    @patch("backend.app.tools.dns_ssl_inspector.socket.getaddrinfo", side_effect=_mock_private_dns)
    def test_ssrf_hostname_resolves_private(self, _mock: object) -> None:
        result = inspect_dns_ssl("internal.corp")
        assert result.status == ToolStatus.BLOCKED_SSRF

    @patch("backend.app.tools.dns_ssl_inspector.socket.getaddrinfo", side_effect=_mock_public_dns)
    @patch("backend.app.tools.dns_ssl_inspector.socket.create_connection")
    @patch("backend.app.tools.dns_ssl_inspector.ssl.create_default_context")
    def test_successful_dns_and_ssl_inspection(
        self,
        mock_ssl_ctx: object,
        mock_conn: object,
        _mock_dns: object,
    ) -> None:
        from unittest.mock import MagicMock

        # Mock socket context manager
        mock_sock = MagicMock()
        mock_conn.return_value.__enter__.return_value = mock_sock

        # Mock SSL wrapping and certificate
        mock_ssl_obj = MagicMock()
        mock_ssl_ctx.return_value.wrap_socket.return_value.__enter__.return_value = mock_ssl_obj

        mock_ssl_obj.getpeercert.return_value = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("commonName", "DigiCert Global Root CA"),), (("organizationName", "DigiCert Inc"),)),
            "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Dec 31 23:59:59 2026 GMT",
            "serialNumber": "0123456789ABCDEF",
            "version": 3,
        }
        mock_ssl_obj.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_ssl_obj.version.return_value = "TLSv1.3"

        result = inspect_dns_ssl("example.com")
        assert result.status == ToolStatus.SUCCESS
        assert result.data["dns"]["hostname"] == "example.com"
        assert result.data["dns"]["primary_ip"] == "93.184.216.34"
        assert result.data["ssl"]["ssl_supported"] is True
        assert result.data["ssl"]["tls_version"] == "TLSv1.3"
        assert result.data["ssl"]["certificate"]["subject"] == {"commonName": "example.com"}
        assert "www.example.com" in result.data["ssl"]["certificate"]["subject_alt_names"]

    @patch("backend.app.tools.dns_ssl_inspector.socket.getaddrinfo", side_effect=_mock_public_dns)
    @patch("backend.app.tools.dns_ssl_inspector.socket.create_connection")
    def test_ssl_connection_timeout(
        self,
        mock_conn: object,
        _mock_dns: object,
    ) -> None:
        mock_conn.side_effect = socket.timeout("Connect timed out")  # type: ignore[attr-defined]
        result = inspect_dns_ssl("slow-tls.example.com")
        assert result.status == ToolStatus.TIMEOUT

    @patch("backend.app.tools.dns_ssl_inspector.socket.getaddrinfo", side_effect=_mock_public_dns)
    @patch("backend.app.tools.dns_ssl_inspector.ssl.create_default_context")
    @patch("backend.app.tools.dns_ssl_inspector.socket.create_connection")
    def test_tls_connects_to_validated_ip_not_hostname(
        self,
        mock_create_conn: object,
        mock_ssl_ctx: object,
        _mock_dns: object,
    ) -> None:
        """Regression test for DNS/SSL inspector TOCTOU and DNS rebinding defense.

        Verify that socket.create_connection is called with the validated
        target IP ('93.184.216.34') rather than the hostname ('example.com'),
        and that wrap_socket preserves server_hostname for SNI and cert validation.
        """
        from unittest.mock import MagicMock

        mock_raw_sock = MagicMock()
        mock_create_conn.return_value.__enter__.return_value = mock_raw_sock

        mock_ssl_sock = MagicMock()
        mock_ssl_ctx.return_value.wrap_socket.return_value.__enter__.return_value = mock_ssl_sock
        mock_ssl_sock.getpeercert.return_value = {}
        mock_ssl_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_ssl_sock.version.return_value = "TLSv1.3"

        result = inspect_dns_ssl("example.com")
        assert result.status == ToolStatus.SUCCESS

        mock_create_conn.assert_called_once()
        target_address = mock_create_conn.call_args[0][0]
        assert target_address[0] == "93.184.216.34", (
            f"TOCTOU / DNS rebinding gap: connection went to '{target_address[0]}' "
            f"instead of validated IP '93.184.216.34'"
        )

        mock_ssl_ctx.return_value.wrap_socket.assert_called_once_with(
            mock_raw_sock, server_hostname="example.com"
        )


# ===================================================================
# HTTP Header Auditor tests
# ===================================================================


class TestHeaderAuditor:
    """Verify HTTP Header Auditor tool."""

    def test_audit_headers_helper(self) -> None:
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "Server": "nginx/1.18.0",
        }
        findings = _audit_headers(headers)
        assert findings["hsts_present"] is True
        assert findings["csp_present"] is True
        assert findings["x_frame_options_present"] is True
        assert findings["x_content_type_options_present"] is False
        assert "strict-transport-security" in findings["security_headers_present"]
        assert "x-content-type-options" in findings["security_headers_missing"]
        assert findings["information_disclosure_headers"]["server"] == "nginx/1.18.0"

    def test_scheme_rejection(self) -> None:
        result = audit_http_headers("file:///etc/passwd")
        assert result.status == ToolStatus.BLOCKED_SCHEME

    def test_ssrf_direct_private_ip(self) -> None:
        result = audit_http_headers("http://127.0.0.1/admin")
        assert result.status == ToolStatus.BLOCKED_SSRF

    @patch("backend.app.tools.header_auditor.resolve_and_validate")
    def test_ssrf_hostname_resolving_private(self, mock_resolve: object) -> None:
        mock_resolve.return_value = ("10.0.0.1", False)  # type: ignore[attr-defined]
        result = audit_http_headers("https://internal.corp/")
        assert result.status == ToolStatus.BLOCKED_SSRF

    @patch("backend.app.tools.header_auditor.resolve_and_validate")
    @patch("backend.app.tools.header_auditor.ssl.create_default_context")
    @patch("backend.app.tools.header_auditor.socket.create_connection")
    @patch("backend.app.tools.header_auditor.http.client.HTTPSConnection")
    def test_successful_header_audit(
        self,
        mock_http_conn: object,
        mock_create_conn: object,
        mock_ssl_ctx: object,
        mock_resolve: object,
    ) -> None:
        from unittest.mock import MagicMock

        mock_resolve.return_value = ("93.184.216.34", True)  # type: ignore[attr-defined]

        # Mock raw socket → SSL socket
        mock_raw_sock = MagicMock()
        mock_create_conn.return_value = mock_raw_sock
        mock_ssl_sock = MagicMock()
        mock_ssl_ctx.return_value.wrap_socket.return_value = mock_ssl_sock

        conn_instance = MagicMock()
        mock_http_conn.return_value = conn_instance

        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.getheaders.return_value = [
            ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
            ("Content-Security-Policy", "default-src 'none'"),
            ("X-Frame-Options", "DENY"),
            ("X-Content-Type-Options", "nosniff"),
            ("Server", "cloudflare"),
        ]
        mock_resp.read.side_effect = [b"<!doctype html><html>OK</html>", b""]
        conn_instance.getresponse.return_value = mock_resp

        result = audit_http_headers("https://example.com/login")
        assert result.status == ToolStatus.SUCCESS
        assert result.data["status_code"] == 200
        assert result.data["audit"]["hsts_present"] is True
        assert result.data["audit"]["csp_present"] is True
        assert result.data["audit"]["x_frame_options_present"] is True
        assert result.data["audit"]["x_content_type_options_present"] is True
        assert result.data["body_truncated"] is False

    @patch("backend.app.tools.header_auditor.resolve_and_validate")
    @patch("backend.app.tools.header_auditor.ssl.create_default_context")
    @patch("backend.app.tools.header_auditor.socket.create_connection")
    @patch("backend.app.tools.header_auditor.http.client.HTTPSConnection")
    def test_redirect_handling_with_ssrf_check_per_hop(
        self,
        mock_http_conn: object,
        mock_create_conn: object,
        mock_ssl_ctx: object,
        mock_resolve: object,
    ) -> None:
        from unittest.mock import MagicMock

        # First hop resolves to public IP, returns 301 to internal IP
        mock_resolve.side_effect = [
            ("93.184.216.34", True),  # hop 0 public
            ("192.168.1.1", False),   # hop 1 private (SSRF attempt)
        ]

        # Mock raw socket → SSL socket for hop 0
        mock_raw_sock = MagicMock()
        mock_create_conn.return_value = mock_raw_sock
        mock_ssl_sock = MagicMock()
        mock_ssl_ctx.return_value.wrap_socket.return_value = mock_ssl_sock

        conn_instance = MagicMock()
        mock_http_conn.return_value = conn_instance

        mock_resp_redirect = MagicMock()
        mock_resp_redirect.status = 301
        mock_resp_redirect.getheaders.return_value = [
            ("Location", "https://internal-admin.corp/dashboard"),
        ]
        mock_resp_redirect.read.return_value = b""
        conn_instance.getresponse.return_value = mock_resp_redirect

        result = audit_http_headers("https://example.com/redirect")
        assert result.status == ToolStatus.BLOCKED_SSRF
        assert "hop 1" in (result.error_message or "").lower()

    @patch("backend.app.tools.header_auditor.resolve_and_validate")
    @patch("backend.app.tools.header_auditor.ssl.create_default_context")
    @patch("backend.app.tools.header_auditor.socket.create_connection")
    @patch("backend.app.tools.header_auditor.http.client.HTTPSConnection")
    def test_timeout_caught_cleanly(
        self,
        mock_http_conn: object,
        mock_create_conn: object,
        mock_ssl_ctx: object,
        mock_resolve: object,
    ) -> None:
        from unittest.mock import MagicMock

        mock_resolve.return_value = ("93.184.216.34", True)  # type: ignore[attr-defined]

        mock_raw_sock = MagicMock()
        mock_create_conn.return_value = mock_raw_sock
        mock_ssl_sock = MagicMock()
        mock_ssl_ctx.return_value.wrap_socket.return_value = mock_ssl_sock

        conn_instance = MagicMock()
        mock_http_conn.return_value = conn_instance
        conn_instance.request.side_effect = socket.timeout("Read timed out")  # type: ignore[attr-defined]

        result = audit_http_headers("https://example.com/slow")
        assert result.status == ToolStatus.TIMEOUT

    @patch("backend.app.tools.header_auditor.resolve_and_validate")
    @patch("backend.app.tools.header_auditor.ssl.create_default_context")
    @patch("backend.app.tools.header_auditor.socket.create_connection")
    def test_https_connects_to_validated_ip_not_hostname(
        self,
        mock_create_conn: object,
        mock_ssl_ctx: object,
        mock_resolve: object,
    ) -> None:
        """Regression test for DNS rebinding defense.

        Verify that for HTTPS, socket.create_connection is called with
        the validated target_ip ('93.184.216.34'), NOT the hostname
        ('example.com').  This prevents DNS rebinding attacks where the
        attacker's DNS returns a different IP between the SSRF validation
        and the actual connection.
        """
        from unittest.mock import MagicMock, call

        mock_resolve.return_value = ("93.184.216.34", True)  # type: ignore[attr-defined]

        mock_ssl_sock = MagicMock()
        mock_raw_sock = MagicMock()
        mock_create_conn.return_value = mock_raw_sock
        mock_ssl_ctx.return_value.wrap_socket.return_value = mock_ssl_sock

        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.getheaders.return_value = [
            ("Content-Type", "text/html"),
        ]
        mock_resp.read.side_effect = [b"<html>OK</html>", b""]

        # We need to mock HTTPSConnection to capture the injected socket
        with patch("backend.app.tools.header_auditor.http.client.HTTPSConnection") as mock_https:
            conn_instance = MagicMock()
            mock_https.return_value = conn_instance
            conn_instance.getresponse.return_value = mock_resp

            result = audit_http_headers("https://example.com/test")

        assert result.status == ToolStatus.SUCCESS

        # KEY ASSERTION: socket.create_connection was called with the
        # validated IP, not the hostname
        mock_create_conn.assert_called_once()
        connect_args = mock_create_conn.call_args
        target_address = connect_args[0][0]  # first positional arg is (host, port)
        assert target_address[0] == "93.184.216.34", (
            f"DNS rebinding vulnerability: connection went to '{target_address[0]}' "
            f"instead of validated IP '93.184.216.34'"
        )

        # Verify SSL wrap used server_hostname for SNI/cert validation
        mock_ssl_ctx.return_value.wrap_socket.assert_called_once_with(
            mock_raw_sock, server_hostname="example.com"
        )

        # Verify the pre-connected SSL socket was injected
        assert conn_instance.sock is mock_ssl_sock
