"""
String sanitization for Phase 7 response plans.

Contract v3.1 §12: String and Smuggling Controls
- NFC normalization
- Max length enforcement
- Reject null bytes, C0/C1 control chars (except \\n, \\t)
- Reject bidi override/isolate characters
- Reject zero-width smuggling characters

No LLM, no network, no subprocess, no side effects.
"""
from __future__ import annotations

import re
import unicodedata


# Null byte
_NULL_BYTE = "\x00"

# C0 control characters (U+0000–U+001F) except \n (0x0A) and \t (0x09)
# C1 control characters (U+0080–U+009F)
_ALLOWED_CONTROLS = {"\n", "\t"}

# Bidi override/isolate characters (U+202A–U+202E, U+2066–U+2069)
_BIDI_CHARS = set(chr(c) for c in range(0x202A, 0x202F)) | set(
    chr(c) for c in range(0x2066, 0x206A)
)

# Zero-width smuggling characters (U+200B–U+200F, U+FEFF)
_ZERO_WIDTH_CHARS = set(chr(c) for c in range(0x200B, 0x2010)) | {"\uFEFF"}

# All forbidden characters combined
_FORBIDDEN_CHARS = _BIDI_CHARS | _ZERO_WIDTH_CHARS

# Pre-compiled regex for C0/C1 control character detection
_CONTROL_PATTERN = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"
)


class SanitizationError(ValueError):
    """Raised when a string fails sanitization checks."""


def sanitize_rationale(text: str, max_length: int = 2000) -> str:
    """Sanitize a rationale string per contract §12.

    Args:
        text: The rationale text to sanitize.
        max_length: Maximum character length (default 2000).

    Returns:
        NFC-normalized, validated text.

    Raises:
        SanitizationError: If the text contains forbidden characters or exceeds length.
    """
    if len(text) > max_length:
        raise SanitizationError(
            f"Rationale exceeds maximum length: {len(text)} > {max_length}"
        )

    _check_forbidden_chars(text)
    return unicodedata.normalize("NFC", text)


def sanitize_string(text: str, field_name: str, max_length: int | None = None) -> str:
    """Sanitize a general string field.

    Args:
        text: The text to sanitize.
        field_name: Name of the field (for error messages).
        max_length: Optional maximum character length.

    Returns:
        NFC-normalized, validated text.

    Raises:
        SanitizationError: If the text contains forbidden characters or exceeds length.
    """
    if max_length is not None and len(text) > max_length:
        raise SanitizationError(
            f"Field '{field_name}' exceeds maximum length: {len(text)} > {max_length}"
        )

    _check_forbidden_chars(text, field_name)
    return unicodedata.normalize("NFC", text)


def _check_forbidden_chars(text: str, field_name: str = "rationale") -> None:
    """Check for forbidden characters in text.

    Raises:
        SanitizationError: If forbidden characters are found.
    """
    # Check null bytes
    if _NULL_BYTE in text:
        raise SanitizationError(
            f"Field '{field_name}' contains null byte (U+0000)"
        )

    # Check C0/C1 control characters (except \n, \t)
    match = _CONTROL_PATTERN.search(text)
    if match:
        char = match.group()
        codepoint = ord(char)
        raise SanitizationError(
            f"Field '{field_name}' contains forbidden control character U+{codepoint:04X}"
        )

    # Check bidi override/isolate characters
    for char in text:
        if char in _BIDI_CHARS:
            raise SanitizationError(
                f"Field '{field_name}' contains bidi override/isolate character "
                f"U+{ord(char):04X}"
            )
        if char in _ZERO_WIDTH_CHARS:
            raise SanitizationError(
                f"Field '{field_name}' contains zero-width smuggling character "
                f"U+{ord(char):04X}"
            )
