"""Code point classes from the Infra Standard (https://infra.spec.whatwg.org/#code-points)."""

from __future__ import annotations

from typing import Final

ASCII_DIGIT: Final = frozenset("0123456789")
ASCII_UPPER_HEX_ALPHA: Final = frozenset("ABCDEF")
ASCII_LOWER_HEX_ALPHA: Final = frozenset("abcdef")
ASCII_HEX_DIGIT: Final = ASCII_DIGIT | ASCII_UPPER_HEX_ALPHA | ASCII_LOWER_HEX_ALPHA
ASCII_ALPHA: Final = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
ASCII_ALPHANUMERIC: Final = ASCII_ALPHA | ASCII_DIGIT
ASCII_OCTAL_DIGIT: Final = frozenset("01234567")
