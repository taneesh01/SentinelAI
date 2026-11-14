"""
Phase 11 NIST SP 800-63B-4 Aligned Password Policy & PBKDF2 Hashing.

Locked Contract v1.5 §4.2:
- Length: 15 to 128 Unicode code points.
- Normalization: Unicode NFC (preserving canonical equivalence).
- No arbitrary character-class composition requirements.
- Full-password blocklist comparison (no substring rejection for passphrases).
- PBKDF2-HMAC-SHA256 with 600,000 iterations and 32-byte salt.
- Encoded format: pbkdf2_sha256$600000$<salt_hex>$<hash_hex>.
- Constant-time verification and pre-computed dummy timing hash.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import unicodedata

# 15+ character common, compromised, and predictable passwords
COMPROMISED_PASSWORD_BLOCKLIST: set[str] = {
    "passwordpassword",
    "password1234567",
    "administrator123",
    "changeme1234567",
    "qwertyuiop12345",
    "123456789012345",
    "welcome12345678",
    "letmein12345678",
    "correcthorsebatterystaple",
    "iloveyou1234567",
    "adminadminadmin",
    "securityapprover",
    "securityanalyst",
}

PBKDF2_ALGORITHM = "pbkdf2_sha256"
DEFAULT_ITERATIONS = 600000
SALT_BYTES = 32


class PasswordPolicyViolation(ValueError):
    """Raised when a password violates NIST SP 800-63B-4 policy rules."""

    pass


def validate_password(password: str, username_normalized: str | None = None) -> str:
    """Validate a candidate password against NIST SP 800-63B-4 requirements.

    1. Normalizes using Unicode NFC.
    2. Enforces length between 15 and 128 Unicode code points.
    3. Rejects exact matches against common/compromised password blocklist.
    4. Rejects candidate passwords matching the user's username.

    Returns:
        The NFC-normalized password string.

    Raises:
        PasswordPolicyViolation: If any policy condition is violated.
    """
    if not password or not isinstance(password, str):
        raise PasswordPolicyViolation("Password cannot be empty.")

    p_clean = unicodedata.normalize("NFC", password)
    code_point_length = len(p_clean)

    if code_point_length < 15:
        raise PasswordPolicyViolation(
            f"Password must be at least 15 characters long (got {code_point_length})."
        )
    if code_point_length > 128:
        raise PasswordPolicyViolation(
            f"Password cannot exceed 128 characters (got {code_point_length})."
        )

    # Full candidate comparison (case-insensitive)
    p_lower = p_clean.lower()
    if p_lower in COMPROMISED_PASSWORD_BLOCKLIST:
        raise PasswordPolicyViolation(
            "Password matches a known common or compromised value."
        )

    if username_normalized and p_lower == username_normalized.lower():
        raise PasswordPolicyViolation("Password cannot match your username.")

    return p_clean


def hash_password(password: str, iterations: int = DEFAULT_ITERATIONS) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a unique 32-byte salt.

    Returns:
        Versioned encoded string: pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>
    """
    p_clean = unicodedata.normalize("NFC", password)
    salt = os.urandom(SALT_BYTES)
    derived = hashlib.pbkdf2_hmac(
        "sha256", p_clean.encode("utf-8"), salt, iterations
    )
    return f"{PBKDF2_ALGORITHM}${iterations}${salt.hex()}${derived.hex()}"


def verify_password(password: str, encoded_hash: str) -> bool:
    """Verify a candidate password against an encoded PBKDF2-HMAC-SHA256 hash.

    Uses constant-time comparison via hmac.compare_digest.
    """
    try:
        parts = encoded_hash.split("$")
        if len(parts) != 4 or parts[0] != PBKDF2_ALGORITHM:
            return False

        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected_hash = parts[3]

        p_clean = unicodedata.normalize("NFC", password)
        derived = hashlib.pbkdf2_hmac(
            "sha256", p_clean.encode("utf-8"), salt, iterations
        )
        return hmac.compare_digest(derived.hex(), expected_hash)
    except Exception:
        return False


# Pre-computed dummy hash for constant-time timing mitigation on unknown usernames
DUMMY_SALT_HEX = "00" * 32
DUMMY_HASH_HEX = "00" * 32
DUMMY_ENCODED_HASH = f"{PBKDF2_ALGORITHM}${DEFAULT_ITERATIONS}${DUMMY_SALT_HEX}${DUMMY_HASH_HEX}"


def execute_dummy_hash(password: str = "dummy_constant_time_padding") -> bool:
    """Execute dummy PBKDF2 hash computation to prevent user enumeration via timing."""
    p_clean = unicodedata.normalize("NFC", password)
    dummy_salt = bytes.fromhex(DUMMY_SALT_HEX)
    derived = hashlib.pbkdf2_hmac(
        "sha256", p_clean.encode("utf-8"), dummy_salt, DEFAULT_ITERATIONS
    )
    return hmac.compare_digest(derived.hex(), DUMMY_HASH_HEX)
