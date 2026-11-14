"""
Phase 11 Canonical Username Normalization and Character Validation.

Locked Contract v1.5 §4.1:
- Normalization using Unicode NFKC, strip, and lowercase.
- Strict ASCII character validation: 3-32 characters of [a-z0-9_-].
- Enforces immunity to visual-confusable / homoglyph spoofing attacks.
"""
from __future__ import annotations

import re
import unicodedata

USERNAME_REGEX = re.compile(r"^[a-z0-9_-]{3,32}$")


class UsernamePolicyViolation(ValueError):
    """Raised when a username does not conform to length or character restrictions."""

    pass


def normalize_and_validate_username(raw_username: str) -> str:
    """Normalize a username deterministically and enforce ASCII character bounds.

    1. Applies Unicode NFKC normalization.
    2. Strips leading and trailing whitespace.
    3. Converts to lowercase.
    4. Validates length (3 to 32 characters) and characters against [a-z0-9_-].

    Raises:
        UsernamePolicyViolation: If username is empty, too short, too long,
                                 or contains non-ASCII or prohibited characters.
    """
    if not raw_username or not isinstance(raw_username, str):
        raise UsernamePolicyViolation("Username cannot be empty.")

    normalized = unicodedata.normalize("NFKC", raw_username).strip().lower()

    if not USERNAME_REGEX.match(normalized):
        raise UsernamePolicyViolation(
            "Username must be 3-32 characters of ASCII letters, numbers, underscores, or hyphens."
        )

    return normalized
