"""
Canonical serialization and hashing for Phase 7 deterministic validation.

Contract v3.1 §16: Canonical Hashing
- UTF-8 encoding, NFC normalization for strings
- Lexicographically sorted object keys (recursive)
- Compact JSON serialization (no insignificant whitespace)
- No trailing newline
- SHA-256 hash, lowercase hex, "sha256:" prefix
- Type dispatch: None → bool → int → float → str → list → dict → Enum → BaseModel

No LLM, no network, no subprocess, no side effects.
"""
from __future__ import annotations

import hashlib
import json
import math
import unicodedata
from enum import Enum
from typing import Any

from pydantic import BaseModel


def canonical_hash(obj: Any) -> str:
    """Compute the canonical SHA-256 hash of an object.

    Returns a string in the format "sha256:<hex>".
    """
    canonical_bytes = canonical_json_bytes(obj)
    digest = hashlib.sha256(canonical_bytes).hexdigest()
    return f"sha256:{digest}"


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to canonical JSON bytes.

    The canonical form is:
    - UTF-8 encoded
    - NFC-normalized strings
    - Lexicographically sorted object keys (recursive)
    - Compact JSON (no insignificant whitespace)
    - No trailing newline
    """
    canonical = _canonicalize(obj)
    return json.dumps(
        canonical,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _canonicalize(obj: Any) -> Any:
    """Recursively canonicalize a Python object for deterministic JSON serialization.

    Type dispatch order (contract §16):
    1. None → null
    2. bool → true/false (MUST be checked BEFORE int)
    3. int → int
    4. float → canonical float rules
    5. str → NFC-normalized
    6. list → ordered list
    7. dict → sorted keys
    8. Enum → serialize .value
    9. BaseModel → .model_dump() then dict rules
    """
    if obj is None:
        return None

    # bool MUST be checked before int (bool is a subclass of int in Python)
    if isinstance(obj, bool):
        return obj

    if isinstance(obj, int):
        return obj

    if isinstance(obj, float):
        return _canonical_float(obj)

    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)

    if isinstance(obj, (list, tuple)):
        return [_canonicalize(item) for item in obj]

    if isinstance(obj, dict):
        return {
            _canonicalize(k): _canonicalize(v)
            for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))
        }

    if isinstance(obj, Enum):
        return _canonicalize(obj.value)

    if isinstance(obj, BaseModel):
        return _canonicalize(obj.model_dump())

    raise TypeError(f"Cannot canonicalize type: {type(obj).__name__}")


def _canonical_float(value: float) -> int | float:
    """Deterministic float canonicalization for hashing.

    Contract §16 Numeric Canonicalization:
    - NaN, +Infinity, -Infinity → REJECT
    - -0.0 → 0 (positive zero)
    - Whole-number floats (65.0) → integer form (65)
    - Non-integer floats → shortest round-trip repr
    """
    if math.isnan(value) or math.isinf(value):
        raise ValueError(f"Non-finite float not allowed in canonical serialization: {value}")

    # Canonicalize -0.0 to 0
    if value == 0.0:
        return 0

    # Whole-number float → integer
    if value == int(value):
        return int(value)

    return value


def canonical_hash_excluding(
    obj: dict[str, Any],
    exclude_keys: set[str],
) -> str:
    """Compute canonical hash of a dict excluding specified keys.

    Used for content_hash (excludes content_hash itself) and
    result_hash (excludes result_hash itself).
    """
    filtered = {k: v for k, v in obj.items() if k not in exclude_keys}
    return canonical_hash(filtered)
