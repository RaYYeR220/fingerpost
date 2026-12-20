"""Hosts: representation, parsing and serialization (URL Standard §3).

A URL's host is one of five kinds. They are separate frozen types rather than
one string because the standard treats them differently: an IPv4 address
``0x7f.1`` and the domain ``127.0.0.1`` are the same host, while the opaque
host ``EXAMPLE.COM`` of a ``git:`` URL keeps its case.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import ClassVar, Final

from ._idna import IdnaError, domain_parser
from ._infra import ASCII_DIGIT, ASCII_HEX_DIGIT, ASCII_OCTAL_DIGIT
from ._percent import (
    C0_CONTROL,
    percent_decode_string,
    starts_with_two_hex_digits,
    utf8_percent_encode,
)

# Reports a non-fatal validation error: (code, offset into the host string, detail).
Reporter = Callable[[str, int, str], None]


class HostFailure(Exception):
    """The host parser returned failure. Carries the fatal validation error."""

    def __init__(self, code: str, offset: int = 0, detail: str = "") -> None:
        super().__init__(code)
        self.code = code
        self.offset = offset
        self.detail = detail


@dataclass(frozen=True, slots=True)
class Domain:
    """A non-empty ASCII domain, already through IDNA (e.g. ``xn--fa-hia.example``)."""

    value: str
    kind: ClassVar[str] = "domain"

    def serialize(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class IPv4Address:
    """A 32-bit unsigned integer, however it was written (``0x7f.1``, ``2130706433``...)."""

    value: int
    kind: ClassVar[str] = "ipv4"

    def serialize(self) -> str:
        n = self.value
        return ".".join(str((n >> shift) & 0xFF) for shift in (24, 16, 8, 0))


@dataclass(frozen=True, slots=True)
class IPv6Address:
    """Eight 16-bit pieces."""

    pieces: tuple[int, int, int, int, int, int, int, int]
    kind: ClassVar[str] = "ipv6"

    def serialize(self) -> str:
        return "[" + serialize_ipv6(self.pieces) + "]"


@dataclass(frozen=True, slots=True)
class OpaqueHost:
    """The host of a non-special URL: kept as written, apart from percent-encoding."""

    value: str
    kind: ClassVar[str] = "opaque"

    def serialize(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class EmptyHost:
    """The empty host, e.g. of ``file:///etc/hosts`` or ``foo://``."""

    kind: ClassVar[str] = "empty"

    def serialize(self) -> str:
        return ""


Host = Domain | IPv4Address | IPv6Address | OpaqueHost | EmptyHost
EMPTY_HOST: Final = EmptyHost()

FORBIDDEN_HOST_CODE_POINTS: Final = frozenset("\x00\t\n\r #/:<>?@[\\]^|")

_ASCII_URL_CODE_POINTS: Final = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!$&'()*+,-./:;=?@_~"
)


def is_url_code_point(ch: str) -> bool:
    """URL code points (§4.3): a fixed ASCII set plus U+00A0..U+10FFFD minus surrogates
    and noncharacters."""
    if ch < "\x80":
        return ch in _ASCII_URL_CODE_POINTS
    cp = ord(ch)
    if cp < 0xA0 or 0xD800 <= cp <= 0xDFFF or 0xFDD0 <= cp <= 0xFDEF:
        return False
    return (cp & 0xFFFE) != 0xFFFE


# --------------------------------------------------------------------------
# Host parser (§3.5)
# --------------------------------------------------------------------------

def parse_host(text: str, *, is_opaque: bool, report: Reporter) -> Host:
    """The host parser. Raises HostFailure instead of returning failure."""
    if text.startswith("["):
        if not text.endswith("]"):
            raise HostFailure("IPv6-unclosed", 0)
        return IPv6Address(parse_ipv6(text[1:-1], report, offset=1))
    if is_opaque:
        # An opaque host is non-empty by definition; the empty string that the
        # opaque-host parser returns for "sc://" is the *empty host*, which
        # matters because a URL with an empty host cannot carry credentials.
        return parse_opaque_host(text, report) if text else EMPTY_HOST
    assert text, "the URL parser never asks for an empty non-opaque host"
    first_escape = _first_percent_encoded_byte(text)
    if first_escape != -1:
        report("domain-percent-encoded", first_escape, "")
    # UTF-8 decode without BOM: the plain 'utf-8' codec keeps a leading U+FEFF
    # (unlike 'utf-8-sig'). Invalid sequences become U+FFFD, which the domain
    # parser then rejects as a disallowed code point.
    domain = percent_decode_string(text).decode("utf-8", "replace")
    try:
        ascii_domain, strict_codes = domain_parser(domain, be_strict=False)
    except IdnaError as exc:
        raise HostFailure("domain-to-ASCII", 0, " ".join(exc.codes)) from None
    if strict_codes:
        report("domain-to-ASCII", 0, " ".join(strict_codes))
    if ends_in_a_number(ascii_domain):
        if not domain.isascii():
            report("IPv4-non-ASCII-input", 0, "")
        # Offsets found inside the IPv4 parser index ascii_domain. They are
        # offsets into the host as written only when nothing changed its
        # length: no percent-decoding and no IDNA mapping (ASCII input is only
        # lowercased). Otherwise the error is reported at the host's start.
        aligned = text.isascii() and first_escape == -1
        try:
            return IPv4Address(parse_ipv4(ascii_domain, report if aligned
                                          else _at_start(report)))
        except HostFailure as exc:
            if not aligned:
                exc.offset = 0
            raise
    return Domain(ascii_domain)


def _at_start(report: Reporter) -> Reporter:
    def report_at_start(code: str, offset: int, detail: str) -> None:
        report(code, 0, detail)
    return report_at_start


def _first_percent_encoded_byte(text: str) -> int:
    start = text.find("%")
    while start != -1:
        if starts_with_two_hex_digits(text, start + 1):
            return start
        start = text.find("%", start + 1)
    return -1


def parse_opaque_host(text: str, report: Reporter) -> OpaqueHost:
    """The opaque-host parser: reject forbidden host code points, keep everything else."""
    for i, ch in enumerate(text):
        if ch in FORBIDDEN_HOST_CODE_POINTS:
            raise HostFailure("host-invalid-code-point", i, repr(ch))
    # Steps 2 and 3 each test the whole input ("If input contains ..."), so each
    # kind of problem is one validation error, reported at its first occurrence.
    bad_unit = next((i for i, ch in enumerate(text)
                     if ch != "%" and not is_url_code_point(ch)), None)
    if bad_unit is not None:
        report("invalid-URL-unit", bad_unit, f"U+{ord(text[bad_unit]):04X}")
    bad_percent = next((i for i, ch in enumerate(text)
                        if ch == "%" and not starts_with_two_hex_digits(text, i + 1)), None)
    if bad_percent is not None:
        report("invalid-URL-unit", bad_percent, "'%' not followed by two hex digits")
    return OpaqueHost(utf8_percent_encode(text, C0_CONTROL))


# --------------------------------------------------------------------------
# IPv4 (§3.5 "ends in a number checker", "IPv4 parser", "IPv4 number parser")
# --------------------------------------------------------------------------

# Anything above 2**32 already fails every range check, so a part with this
# many significant digits is replaced by a sentinel instead of converted.
# Converting it exactly would be pointless, can be slow, and for base 10 would
# trip CPython's int() digit limit (ValueError past 4300 digits, CVE-2020-10735).
_MAX_SIGNIFICANT_DIGITS: Final = 40
_HUGE: Final = 1 << 160

_RADIX_DIGITS: Final = {10: ASCII_DIGIT, 8: ASCII_OCTAL_DIGIT, 16: ASCII_HEX_DIGIT}


def ends_in_a_number(text: str) -> bool:
    parts = text.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts.pop()
    last = parts[-1]
    if last and all("0" <= ch <= "9" for ch in last):
        return True
    return parse_ipv4_number(last) is not None


def parse_ipv4_number(text: str) -> tuple[int, bool] | None:
    """Return (value, used_non_decimal_notation) or None for failure."""
    if not text:
        return None
    radix = 10
    non_decimal = False
    if len(text) >= 2 and text[:2] in ("0x", "0X"):
        text, radix, non_decimal = text[2:], 16, True
    elif len(text) >= 2 and text[0] == "0":
        text, radix, non_decimal = text[1:], 8, True
    if not text:
        return 0, True
    digits = _RADIX_DIGITS[radix]
    if any(ch not in digits for ch in text):
        return None
    significant = text.lstrip("0")
    if len(significant) > _MAX_SIGNIFICANT_DIGITS:
        return _HUGE, non_decimal
    return int(significant or "0", radix), non_decimal


def parse_ipv4(text: str, report: Reporter) -> int:
    parts = text.split(".")
    if parts[-1] == "":
        report("IPv4-empty-part", len(text) - 1, "")
        if len(parts) > 1:
            parts.pop()
    if len(parts) < 4:
        report("IPv4-too-few-parts", 0, f"{len(parts)} parts")
    if len(parts) > 4:
        raise HostFailure("IPv4-too-many-parts", 0, f"{len(parts)} parts")
    numbers: list[int] = []
    starts: list[int] = []
    offset = 0
    for part in parts:
        result = parse_ipv4_number(part)
        if result is None:
            raise HostFailure("IPv4-non-numeric-part", offset, repr(part))
        value, non_decimal = result
        if non_decimal:
            report("IPv4-non-decimal-part", offset, part)
        numbers.append(value)
        starts.append(offset)
        offset += len(part) + 1
    over = [i for i, n in enumerate(numbers) if n > 255]
    if over:
        # Step 7 signals one validation error; steps 8 and 9 then decide whether
        # it is also a failure: a part before the last over 255, or a last part
        # too big for the bytes left for it (1.256 is fine: 1.0.1.0).
        where = starts[over[0]]
        if over[0] < len(numbers) - 1:
            raise HostFailure("IPv4-out-of-range-part", where, "")
        if numbers[-1] >= 256 ** (5 - len(numbers)):
            raise HostFailure("IPv4-out-of-range-part", where, "last part too large")
        report("IPv4-out-of-range-part", where, "")
    ipv4 = numbers[-1]
    for counter, n in enumerate(numbers[:-1]):
        ipv4 += n * 256 ** (3 - counter)
    return ipv4


# --------------------------------------------------------------------------
# IPv6 (§3.5 "IPv6 parser", §3.6 "IPv6 serializer")
# --------------------------------------------------------------------------



def parse_ipv6(text: str, report: Reporter, offset: int = 0) -> tuple[
        int, int, int, int, int, int, int, int]:
    """The IPv6 parser, written as the standard's pointer machine.

    ``offset`` is where ``text`` starts inside the host string, so errors can
    point at the exact offending code point.
    """
    address = [0] * 8
    piece_index = 0
    compress: int | None = None
    pointer = 0
    n = len(text)

    def c() -> str | None:
        return text[pointer] if pointer < n else None

    def fail(code: str) -> HostFailure:
        return HostFailure(code, offset + min(pointer, n))

    if c() == ":":
        if text[pointer + 1 : pointer + 2] != ":":
            raise fail("IPv6-invalid-compression")
        pointer += 2
        piece_index += 1
        compress = piece_index
    while c() is not None:
        if piece_index == 8:
            raise fail("IPv6-too-many-pieces")
        if c() == ":":
            if compress is not None:
                raise fail("IPv6-multiple-compression")
            pointer += 1
            piece_index += 1
            compress = piece_index
            continue
        value = length = 0
        piece_start = pointer
        while length < 4 and c() in ASCII_HEX_DIGIT:
            value = value * 0x10 + int(text[pointer], 16)
            pointer += 1
            length += 1
        if c() == ".":
            if length == 0:
                raise fail("IPv4-in-IPv6-invalid-code-point")
            pointer -= length
            if piece_index > 6:
                raise fail("IPv4-in-IPv6-too-many-pieces")
            numbers_seen = 0
            while c() is not None:
                ipv4_piece: int | None = None
                if numbers_seen > 0:
                    if c() == "." and numbers_seen < 4:
                        pointer += 1
                    else:
                        raise fail("IPv4-in-IPv6-invalid-code-point")
                if c() not in ASCII_DIGIT:
                    raise fail("IPv4-in-IPv6-invalid-code-point")
                while c() in ASCII_DIGIT:
                    number = int(text[pointer])
                    if ipv4_piece is None:
                        ipv4_piece = number
                    elif ipv4_piece == 0:
                        # Leading zeros are rejected outright: "01" could mean octal.
                        raise fail("IPv4-in-IPv6-invalid-code-point")
                    else:
                        ipv4_piece = ipv4_piece * 10 + number
                    if ipv4_piece > 255:
                        raise fail("IPv4-in-IPv6-out-of-range-part")
                    pointer += 1
                assert ipv4_piece is not None
                address[piece_index] = address[piece_index] * 0x100 + ipv4_piece
                numbers_seen += 1
                if numbers_seen in (2, 4):
                    piece_index += 1
            if numbers_seen != 4:
                raise fail("IPv4-in-IPv6-too-few-parts")
            break
        if c() == ":":
            pointer += 1
            if c() is None:
                raise fail("IPv6-invalid-code-point")
        elif c() is not None:
            raise fail("IPv6-invalid-code-point")
        if length > 1 and value < 0x10 ** (length - 1):
            report("IPv6-piece-leading-zero", offset + piece_start, "")
        address[piece_index] = value
        piece_index += 1
    if compress is not None:
        swaps = piece_index - compress
        piece_index = 7
        while piece_index != 0 and swaps > 0:
            j = compress + swaps - 1
            address[piece_index], address[j] = address[j], address[piece_index]
            piece_index -= 1
            swaps -= 1
    elif piece_index != 8:
        raise fail("IPv6-too-few-pieces")
    return (address[0], address[1], address[2], address[3],
            address[4], address[5], address[6], address[7])


def _compressed_piece_index(pieces: tuple[int, ...]) -> int | None:
    """Start of the first longest run of 2+ zero pieces (RFC 5952 §4.2.2/4.2.3)."""
    longest_index: int | None = None
    longest_size = 1
    found_index: int | None = None
    found_size = 0
    for index, piece in enumerate(pieces):
        if piece != 0:
            if found_size > longest_size:
                longest_index, longest_size = found_index, found_size
            found_index, found_size = None, 0
        else:
            if found_index is None:
                found_index = index
            found_size += 1
    if found_size > longest_size:
        return found_index
    return longest_index


def serialize_ipv6(pieces: tuple[int, ...]) -> str:
    compress = _compressed_piece_index(pieces)
    out: list[str] = []
    ignore0 = False
    for index, piece in enumerate(pieces):
        if ignore0 and piece == 0:
            continue
        ignore0 = False
        if compress == index:
            out.append("::" if index == 0 else ":")
            ignore0 = True
            continue
        out.append(f"{piece:x}")
        if index != 7:
            out.append(":")
    return "".join(out)
