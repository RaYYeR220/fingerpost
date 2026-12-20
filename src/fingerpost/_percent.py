"""Percent-encode sets and percent-encoding (URL Standard §1.3).

Each percent-encode set in the standard is "set X plus a few more ASCII
characters", and every one of them contains all code points above U+007E. So a
set is fully described by the ASCII characters it adds; anything non-ASCII,
DEL, or a C0 control is always encoded.
"""

from __future__ import annotations

import re
from typing import Final

_C0_AND_DEL: Final = frozenset(chr(i) for i in range(0x20)) | {"\x7f"}


class PercentEncodeSet:
    """A percent-encode set: which code points get written as %XX."""

    __slots__ = ("_ascii", "name", "pattern")

    def __init__(self, name: str, ascii_members: frozenset[str]) -> None:
        self.name = name
        self._ascii = ascii_members
        # Every set also holds all code points above U+007E; DEL is in _ascii.
        members = "".join(f"\\x{ord(ch):02x}" for ch in sorted(ascii_members))
        self.pattern = re.compile(f"[{members}\\x7f-\\U0010ffff]+")

    def extend(self, name: str, extra: str) -> PercentEncodeSet:
        return PercentEncodeSet(name, self._ascii | frozenset(extra))

    def __contains__(self, ch: object) -> bool:
        if not isinstance(ch, str):
            return False
        return ch in self._ascii or ch > "\x7e"


C0_CONTROL: Final = PercentEncodeSet("C0 control", _C0_AND_DEL)
FRAGMENT: Final = C0_CONTROL.extend("fragment", ' "<>`')
QUERY: Final = C0_CONTROL.extend("query", ' "#<>')
SPECIAL_QUERY: Final = QUERY.extend("special-query", "'")
PATH: Final = QUERY.extend("path", "?^`{}")
USERINFO: Final = PATH.extend("userinfo", "/:;=@[\\]|")
COMPONENT: Final = USERINFO.extend("component", "$%&+,")
FORM_URLENCODED: Final = COMPONENT.extend("application/x-www-form-urlencoded", "!'()~")

_BYTE_TO_ESCAPE: Final = tuple(f"%{b:02X}" for b in range(256))
HEX_DIGITS: Final = frozenset("0123456789abcdefABCDEF")


def to_scalar_values(text: str) -> str:
    """Replace lone surrogates with U+FFFD.

    The standard's input is a *scalar value string*; Web IDL's USVString
    conversion does exactly this replacement before ``new URL()`` sees the
    argument. A Python ``str`` can hold lone surrogates (e.g. from
    ``surrogateescape``), and ``str.encode("utf-8")`` would raise on them, so
    this runs once at every API boundary.
    """
    if text.isascii():
        return text
    # 'surrogatepass' round-trips paired and unpaired surrogates as raw UTF-8-ish
    # bytes; decoding with 'replace' then turns each unpaired one into U+FFFD
    # while a well-formed string comes back unchanged.
    return text.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def utf8_percent_encode_char(ch: str, encode_set: PercentEncodeSet) -> str:
    """UTF-8 percent-encode one scalar value using ``encode_set``."""
    if ch not in encode_set:
        return ch
    return "".join(_BYTE_TO_ESCAPE[b] for b in ch.encode("utf-8"))


def _encode_match(match: re.Match[str]) -> str:
    return "".join(_BYTE_TO_ESCAPE[b] for b in match.group().encode("utf-8"))


def utf8_percent_encode(text: str, encode_set: PercentEncodeSet,
                        space_as_plus: bool = False) -> str:
    """UTF-8 percent-encode a scalar value string (percent-encode after encoding, UTF-8 only).

    ``space_as_plus`` implements the application/x-www-form-urlencoded rule
    that U+0020 becomes '+' instead of '%20'. The work is done by one regex
    substitution over runs of to-be-encoded code points, so long inputs that
    are mostly plain ASCII cost close to a single scan.
    """
    if space_as_plus:
        return "+".join(encode_set.pattern.sub(_encode_match, part) for part in text.split(" "))
    return encode_set.pattern.sub(_encode_match, text)


def percent_decode(data: bytes) -> bytes:
    """Percent-decode a byte sequence.

    A '%' that is not followed by two hex digits is kept literally, which is
    why '%%41' decodes to '%A' and '%zz' stays '%zz'.
    """
    if b"%" not in data:
        return data
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        byte = data[i]
        if byte == 0x25 and i + 2 < n and _is_hex_byte(data[i + 1]) and _is_hex_byte(data[i + 2]):
            out.append(int(data[i + 1 : i + 3], 16))
            i += 3
            continue
        out.append(byte)
        i += 1
    return bytes(out)


def percent_decode_string(text: str) -> bytes:
    """Percent-decode a scalar value string: UTF-8 encode it, then decode bytes."""
    return percent_decode(text.encode("utf-8"))


def _is_hex_byte(byte: int) -> bool:
    return 0x30 <= byte <= 0x39 or 0x41 <= byte <= 0x46 or 0x61 <= byte <= 0x66


def starts_with_two_hex_digits(text: str, start: int) -> bool:
    """True if ``text[start:start+2]`` are two ASCII hex digits."""
    return (start + 1 < len(text) and text[start] in HEX_DIGITS
            and text[start + 1] in HEX_DIGITS)
