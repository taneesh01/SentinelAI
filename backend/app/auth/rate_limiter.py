"""
Phase 11 Sliding-Window Rate Limiter & Trusted Proxy Resolution.

Locked Contract v1.5 §7:
- Process-local thread-safe sliding-window rate limiting.
- Dual-key login protection: client IP (10/min) + IP-username pair (5/min).
- Investigation quota: authenticated user (20/min).
- Approval quota: authenticated approver (10/min).
- Trusted-proxy resolution supporting CIDR ranges and right-to-left X-Forwarded-For parsing.
- Active garbage collection sweeping inactive buckets and deleting empty keys.
"""
from __future__ import annotations

import collections
import ipaddress
import threading
import time
from typing import Any

from fastapi import HTTPException, Request, status

from backend.app.core.config import get_settings


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter with inactive bucket sweeping."""

    def __init__(self, default_window_seconds: float = 60.0):
        self.default_window_seconds = default_window_seconds
        self._buckets: dict[str, collections.deque[float]] = {}
        self._lock = threading.Lock()
        self._request_counter = 0

    def check_and_record(
        self,
        key: str,
        max_requests: int,
        window_seconds: float | None = None,
        now: float | None = None,
    ) -> tuple[bool, int, float]:
        """Check if request is allowed under rate quota.

        Returns:
            (allowed: bool, current_count: int, retry_after_seconds: float)
        """
        win = window_seconds or self.default_window_seconds
        now_ts = now if now is not None else time.time()
        cutoff = now_ts - win

        with self._lock:
            self._request_counter += 1
            if self._request_counter % 100 == 0:
                self._sweep_inactive_buckets_locked(now_ts)

            if key not in self._buckets:
                self._buckets[key] = collections.deque()

            dq = self._buckets[key]

            # Prune expired timestamps
            while dq and dq[0] < cutoff:
                dq.popleft()

            if len(dq) >= max_requests:
                earliest = dq[0]
                retry_after = max(1.0, round((earliest + win) - now_ts, 1))
                return False, len(dq), retry_after

            dq.append(now_ts)
            return True, len(dq), 0.0

    def sweep_inactive_buckets(self, current_time: float | None = None, now: float | None = None) -> int:
        """Explicitly sweep and prune all inactive buckets across the entire limiter.

        Removes expired timestamps in all buckets and deletes keys that become empty.
        Returns count of keys deleted.
        """
        now_ts = now if now is not None else (current_time if current_time is not None else time.time())
        with self._lock:
            return self._sweep_inactive_buckets_locked(now_ts)

    def _sweep_inactive_buckets_locked(self, now: float) -> int:
        """Internal sweep executed under self._lock."""
        cutoff = now - self.default_window_seconds
        keys_to_delete: list[str] = []

        for key, dq in self._buckets.items():
            while dq and dq[0] < cutoff:
                dq.popleft()
            if not dq:
                keys_to_delete.append(key)

        for key in keys_to_delete:
            del self._buckets[key]

        return len(keys_to_delete)

    def clear(self) -> None:
        """Reset all rate limiter state (testing support)."""
        with self._lock:
            self._buckets.clear()
            self._request_counter = 0


# Global process-local rate limiter instance
_global_rate_limiter = SlidingWindowRateLimiter()


def get_rate_limiter() -> SlidingWindowRateLimiter:
    return _global_rate_limiter


def _is_ip_in_network(ip_str: str, net_or_ip: str) -> bool:
    """Check if an IP string belongs to a trusted IP or CIDR network."""
    try:
        target_ip = ipaddress.ip_address(ip_str)
        # Check as network
        network = ipaddress.ip_network(net_or_ip, strict=False)
        return target_ip in network
    except ValueError:
        return False


def resolve_client_ip(request: Request, trusted_proxies: list[str] | None = None) -> str:
    """Extract and verify client IP using right-to-left X-Forwarded-For parsing.

    If peer socket IP is not in trusted_proxies, peer socket IP is strictly returned.
    If peer is trusted, parses X-Forwarded-For from right to left; returns first non-trusted IP.
    """
    settings = get_settings()
    trusted = trusted_proxies if trusted_proxies is not None else settings.trusted_proxies

    peer_ip = request.client.host if request.client else "127.0.0.1"

    # Check if peer socket IP is trusted
    peer_trusted = any(_is_ip_in_network(peer_ip, t) for t in trusted)
    if not peer_trusted:
        # Untrusted socket peer: ignore X-Forwarded-For completely (§7.4)
        return peer_ip

    xff = None
    if hasattr(request, "headers") and request.headers:
        for k, v in request.headers.items():
            if k.lower() == "x-forwarded-for":
                xff = v
                break
    if not xff:
        return peer_ip

    # Split header values, strip whitespace, and traverse from right to left
    parts = [p.strip() for p in xff.split(",") if p.strip()]
    for candidate in reversed(parts):
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue  # Invalid IP address representation

        is_trusted = any(_is_ip_in_network(candidate, t) for t in trusted)
        if not is_trusted:
            return candidate

    return peer_ip


def enforce_login_rate_limits(request: Request, username: str) -> None:
    """Enforce dual-key rate limits for login attempts.

    Key 1: Client IP limit (10 requests / 60 seconds)
    Key 2: IP + normalized username pair (5 requests / 60 seconds)
    """
    limiter = get_rate_limiter()
    client_ip = resolve_client_ip(request)
    user_key = username.strip().lower()

    # 1. IP-only check
    ip_allowed, _, retry_after_ip = limiter.check_and_record(
        key=f"rate_limit:ip:{client_ip}",
        max_requests=10,
        window_seconds=60.0,
    )
    if not ip_allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded: too many login attempts from this IP.",
            headers={"Retry-After": str(int(retry_after_ip))},
        )

    # 2. IP-user pair check
    pair_allowed, _, retry_after_pair = limiter.check_and_record(
        key=f"rate_limit:ip_user:{client_ip}:{user_key}",
        max_requests=5,
        window_seconds=60.0,
    )
    if not pair_allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded: too many login attempts for this user from this IP.",
            headers={"Retry-After": str(int(retry_after_pair))},
        )


def enforce_investigation_rate_limit(username: str) -> None:
    """Enforce rate limits on investigation creation (20 req / 60s per authenticated user)."""
    limiter = get_rate_limiter()
    allowed, _, retry_after = limiter.check_and_record(
        key=f"rate_limit:investigation_user:{username.strip().lower()}",
        max_requests=20,
        window_seconds=60.0,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded: investigation creation quota exceeded.",
            headers={"Retry-After": str(int(retry_after))},
        )


def enforce_approval_rate_limit(username: str) -> None:
    """Enforce rate limits on approval decisions (10 req / 60s per authenticated approver)."""
    limiter = get_rate_limiter()
    allowed, _, retry_after = limiter.check_and_record(
        key=f"rate_limit:approver:{username.strip().lower()}",
        max_requests=10,
        window_seconds=60.0,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded: approval decision quota exceeded.",
            headers={"Retry-After": str(int(retry_after))},
        )
