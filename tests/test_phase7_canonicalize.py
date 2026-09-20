"""
Phase 7 canonicalization tests.

Tests canonical hashing, numeric canonicalization (bool, -0.0, NaN, Inf),
type dispatch order, NFC normalization, and determinism.
"""
from __future__ import annotations

import math
from enum import Enum

import pytest

from backend.app.policy.canonicalize import (
    _canonical_float,
    _canonicalize,
    canonical_hash,
    canonical_hash_excluding,
    canonical_json_bytes,
)


class TestCanonicalFloat:
    """Tests for _canonical_float — contract §16 numeric canonicalization."""

    def test_whole_number_float_to_int(self):
        assert _canonical_float(65.0) == 65
        assert isinstance(_canonical_float(65.0), int)

    def test_zero_float_to_int(self):
        assert _canonical_float(0.0) == 0
        assert isinstance(_canonical_float(0.0), int)

    def test_hundred_float_to_int(self):
        assert _canonical_float(100.0) == 100

    def test_negative_zero_to_positive_zero(self):
        """Contract §16: -0.0 MUST be canonicalized to 0."""
        result = _canonical_float(-0.0)
        assert result == 0
        assert isinstance(result, int)

    def test_non_integer_float_preserved(self):
        assert _canonical_float(58.5) == 58.5
        assert isinstance(_canonical_float(58.5), float)

    def test_non_integer_float_63_5(self):
        assert _canonical_float(63.5) == 63.5

    def test_nan_rejected(self):
        with pytest.raises(ValueError, match="Non-finite float"):
            _canonical_float(float("nan"))

    def test_positive_infinity_rejected(self):
        with pytest.raises(ValueError, match="Non-finite float"):
            _canonical_float(float("inf"))

    def test_negative_infinity_rejected(self):
        with pytest.raises(ValueError, match="Non-finite float"):
            _canonical_float(float("-inf"))


class TestCanonicalizeTypeDispatch:
    """Tests for type dispatch order — contract §16."""

    def test_none(self):
        assert _canonicalize(None) is None

    def test_bool_before_int(self):
        """Contract §16: bool MUST be checked BEFORE int."""
        assert _canonicalize(True) is True
        assert _canonicalize(False) is False
        # Critically: True must NOT become 1
        assert _canonicalize(True) is not 1

    def test_int(self):
        assert _canonicalize(42) == 42

    def test_float_whole(self):
        assert _canonicalize(65.0) == 65

    def test_float_fractional(self):
        assert _canonicalize(58.5) == 58.5

    def test_string_nfc(self):
        """Test NFC normalization of strings."""
        # é as combining sequence (e + combining acute)
        combining = "e\u0301"
        # é as precomposed
        precomposed = "\u00e9"
        assert _canonicalize(combining) == precomposed

    def test_list_preserved_order(self):
        result = _canonicalize([3, 1, 2])
        assert result == [3, 1, 2]

    def test_dict_sorted_keys(self):
        result = _canonicalize({"b": 2, "a": 1})
        # Keys should be sorted in the output dict
        keys = list(result.keys())
        assert keys == ["a", "b"]

    def test_enum_value(self):
        class Color(Enum):
            RED = "red"
        assert _canonicalize(Color.RED) == "red"

    def test_unsupported_type_rejected(self):
        with pytest.raises(TypeError, match="Cannot canonicalize"):
            _canonicalize(object())

    def test_nested_dict(self):
        result = _canonicalize({"z": {"b": 1, "a": 2}, "a": 0})
        keys = list(result.keys())
        assert keys == ["a", "z"]
        inner_keys = list(result["z"].keys())
        assert inner_keys == ["a", "b"]


class TestCanonicalHash:
    """Tests for canonical_hash — deterministic SHA-256."""

    def test_hash_prefix(self):
        h = canonical_hash({"key": "value"})
        assert h.startswith("sha256:")

    def test_hash_hex_length(self):
        h = canonical_hash({"key": "value"})
        hex_part = h[len("sha256:"):]
        assert len(hex_part) == 64  # SHA-256 = 64 hex chars

    def test_deterministic(self):
        """Same input always produces same hash."""
        obj = {"risk_score": 65.0, "risk_level": "high", "items": [1, 2, 3]}
        h1 = canonical_hash(obj)
        h2 = canonical_hash(obj)
        assert h1 == h2

    def test_key_order_independent(self):
        """Dict key order does not affect hash."""
        h1 = canonical_hash({"a": 1, "b": 2})
        h2 = canonical_hash({"b": 2, "a": 1})
        assert h1 == h2

    def test_different_values_different_hash(self):
        h1 = canonical_hash({"key": "value1"})
        h2 = canonical_hash({"key": "value2"})
        assert h1 != h2

    def test_float_int_equivalence(self):
        """65.0 and 65 should produce the same canonical form."""
        h1 = canonical_hash({"score": 65.0})
        h2 = canonical_hash({"score": 65})
        assert h1 == h2

    def test_negative_zero_equivalence(self):
        """-0.0 and 0.0 should produce the same hash."""
        h1 = canonical_hash({"score": -0.0})
        h2 = canonical_hash({"score": 0.0})
        assert h1 == h2

    def test_bool_vs_int_differ(self):
        """True (bool) and 1 (int) must produce different hashes."""
        h1 = canonical_hash({"flag": True})
        h2 = canonical_hash({"flag": 1})
        assert h1 != h2


class TestCanonicalHashExcluding:
    """Tests for canonical_hash_excluding."""

    def test_excludes_specified_keys(self):
        obj = {"a": 1, "b": 2, "content_hash": "old"}
        h1 = canonical_hash_excluding(obj, {"content_hash"})
        h2 = canonical_hash({"a": 1, "b": 2})
        assert h1 == h2

    def test_multiple_excludes(self):
        obj = {"a": 1, "b": 2, "x": "exclude", "y": "exclude"}
        h1 = canonical_hash_excluding(obj, {"x", "y"})
        h2 = canonical_hash({"a": 1, "b": 2})
        assert h1 == h2


class TestCanonicalJsonBytes:
    """Tests for canonical_json_bytes."""

    def test_compact_no_whitespace(self):
        b = canonical_json_bytes({"a": 1, "b": 2})
        text = b.decode("utf-8")
        assert " " not in text

    def test_sorted_keys(self):
        b = canonical_json_bytes({"z": 1, "a": 2})
        text = b.decode("utf-8")
        assert text.index('"a"') < text.index('"z"')

    def test_utf8_encoding(self):
        b = canonical_json_bytes({"key": "café"})
        assert isinstance(b, bytes)
        text = b.decode("utf-8")
        assert "café" in text

    def test_no_trailing_newline(self):
        b = canonical_json_bytes({"key": "value"})
        assert not b.endswith(b"\n")


class TestDeterminism1000Runs:
    """Contract §22: Run canonical hash 1000+ times, assert byte-identical."""

    def test_1000_identical_hashes(self):
        obj = {
            "risk_score": 63.5,
            "risk_level": "high",
            "degraded": False,
            "conflict_flag": True,
            "items": ["a", "b", "c"],
            "nested": {"x": 1, "y": 2.5},
        }
        baseline = canonical_hash(obj)
        for _ in range(1000):
            assert canonical_hash(obj) == baseline
