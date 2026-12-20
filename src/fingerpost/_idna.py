"""Internationalized domain names: UTS #46 as the URL Standard uses it (§3.3 IDNA).

The URL Standard's host parser calls the *domain parser*, which runs UTS #46
ToASCII twice (strict and lenient flags) and adds web-compatibility rules on
top. Everything here follows UTS #46 revision 36 (Unicode 18.0.0) with
Nontransitional Processing, CheckBidi and CheckJoiners always on, and
IgnoreInvalidPunycode always off, which are the URL Standard's fixed choices.

Errors are reported with the status codes of Unicode's IdnaTestV2.txt:
``P4`` ("xn--" labels, UTS #46 §4 step 4), ``V1``-``V7`` (validity criteria, §4.1), ``U1``
(UseSTD3ASCIIRules), ``C1``/``C2`` (ContextJ, RFC 5892 Appendix A), ``B1``-``B6``
(Bidi rule, RFC 5893 §2), ``A3`` (Punycode encoding) and ``A4_1``/``A4_2``
(DNS length, UTS #46 §4.2 step 4). The domain parser adds ``empty`` and
``forbidden-domain-code-point`` for its own failure steps.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass
from typing import NamedTuple

from . import _punycode
from ._normalize import nfc
from ._unicode_data import (
    BIDI_CLASS_STARTS,
    BIDI_CLASS_VALUES,
    COMBINING_CLASS,
    IDNA_DEVIATION,
    IDNA_IGNORED,
    IDNA_STARTS,
    IDNA_VALID,
    IDNA_VALUES,
    JOINING_TYPE_STARTS,
    JOINING_TYPE_VALUES,
    MARK_BOUNDARIES,
)

__all__ = ["IdnaError", "domain_parser", "domain_to_unicode", "to_ascii", "to_unicode"]

ACE_PREFIX = "xn--"

# The order IdnaTestV2.txt lists codes in; reported tuples follow it.
_CODE_ORDER = (
    "B1", "B2", "B3", "B4", "B5", "B6", "C1", "C2", "P4",
    "V1", "V2", "V3", "V4", "V5", "V6", "V7", "U1", "A3", "A4_1", "A4_2",
    "empty", "forbidden-domain-code-point",
)  # fmt: skip
_CODE_RANK = {code: rank for rank, code in enumerate(_CODE_ORDER)}

# ICU-13727, whatwg/url#824: Punycode conversion is quadratic in the label
# length, so ICU (Chromium, WebKit) and the idna crate (Firefox) refuse longer
# labels. Matching them keeps hostile hosts cheap and agrees with browsers.
# UTS #46 itself has no such limit; these are counted in code points.
PUNYCODE_DECODE_MAX_INPUT = 2000
PUNYCODE_ENCODE_MAX_INPUT = 1000

# URL Standard §3.2: forbidden host code points plus C0 controls, U+0025 (%) and U+007F.
_FORBIDDEN_DOMAIN_CODE_POINT = re.compile(r"[\x00-\x20#%/:<>?@\[\\\]^|\x7f]")
# UTS #46 §4.1 criterion 7 with UseSTD3ASCIIRules: ASCII must be [a-z0-9-].
_STD3_DISALLOWED = re.compile(r"[\x00-,./:-`{-\x7f]")
_JOINERS = re.compile("[\u200c\u200d]")
_ZERO_WIDTH_NON_JOINER = "\u200c"
_VIRAMA = 9  # Canonical_Combining_Class=Virama

# RFC 5893 §2 rules 2 and 5: Bidi classes allowed in RTL and LTR labels.
_RTL_ALLOWED = frozenset({"R", "AL", "AN", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"})
_LTR_ALLOWED = frozenset({"L", "EN", "ES", "CS", "ET", "ON", "BN", "NSM"})
_RTL_CLASSES = frozenset({"R", "AL", "AN"})  # RFC 5893 §1.4 "Bidi domain name"


class IdnaError(ValueError):
    """Domain processing failed.

    ``codes`` lists why, using IdnaTestV2.txt status codes such as ``("V6", "B1")``.
    """

    codes: tuple[str, ...]

    def __init__(self, codes: Iterable[str]) -> None:
        self.codes = _ordered(codes)
        super().__init__(f"invalid domain ({', '.join(self.codes)})")


# --------------------------------------------------------------------------- URL Standard


def domain_parser(domain: str, *, be_strict: bool = False) -> tuple[str, tuple[str, ...]]:
    """URL Standard §3.3 *domain parser*.

    Returns ``(ascii_domain, strict_codes)``. ``strict_codes`` holds the errors of
    the strict ToASCII run (step 1), which the URL parser reports as a non-fatal
    domain-to-ASCII validation error; it is empty when that run succeeded.
    Raises IdnaError when the domain parser returns failure.
    """
    processed = _process(domain)
    encoded = _encode_labels(processed)
    # Steps 1-2: the strict run only ever produces a validation error...
    strict_codes = _ordered(_to_ascii_errors(processed, encoded, be_strict=True))
    # Step 3: ...unless the caller asked for strict parsing.
    if be_strict:
        if strict_codes:
            raise IdnaError(strict_codes)
        return encoded.domain, ()
    # Steps 4-6: ASCII input is only lowercased, whatever ToASCII thinks of it
    # (web compatibility: "xn--8i7caa" fails UTS #46 but browsers accept it).
    if domain.isascii():
        result = domain.lower()
    else:
        errors = _to_ascii_errors(processed, encoded, be_strict=False)
        if errors:
            raise IdnaError(errors)
        result = encoded.domain
    # Steps 7-8 apply to both branches.
    if not result:
        raise IdnaError(("empty",))
    if _FORBIDDEN_DOMAIN_CODE_POINT.search(result):
        raise IdnaError(("forbidden-domain-code-point",))
    return result, strict_codes


def domain_to_unicode(domain: str) -> str:
    """URL Standard §3.3 *domain to Unicode*: the input itself if ToUnicode records an error."""
    result, errors = to_unicode(domain, be_strict=False)
    return domain if errors else result


def to_ascii(domain: str, *, be_strict: bool) -> str:
    """URL Standard *domain parser ToASCII*: UTS #46 §4.2 ToASCII.

    CheckHyphens, UseSTD3ASCIIRules and VerifyDnsLength are ``be_strict``.
    Raises IdnaError, listing every recorded error, when processing fails.
    """
    processed = _process(domain)
    encoded = _encode_labels(processed)
    errors = _to_ascii_errors(processed, encoded, be_strict=be_strict)
    if errors:
        raise IdnaError(errors)
    return encoded.domain


def to_unicode(domain: str, *, be_strict: bool) -> tuple[str, tuple[str, ...]]:
    """UTS #46 §4.3 ToUnicode with CheckHyphens = UseSTD3ASCIIRules = ``be_strict``.

    Never fails: returns the converted domain and the recorded error codes.
    """
    processed = _process(domain)
    errors = processed.errors | _flag_errors(processed, be_strict=be_strict)
    return ".".join(label.text for label in processed.labels), _ordered(errors)


# --------------------------------------------------------------------------- UTS #46 §4


class _Label(NamedTuple):
    text: str
    # Whether the §4.1 validity criteria applied: not for empty labels, nor for
    # "xn--" labels whose conversion failed.
    validated: bool


@dataclass(frozen=True)
class _Processed:
    """UTS #46 §4 Processing, minus the criteria that depend on the caller's flags.

    CheckHyphens and UseSTD3ASCIIRules only add errors (``_flag_errors``), so one
    pass serves both the strict and the lenient run of the domain parser.
    """

    labels: tuple[_Label, ...]
    errors: frozenset[str]


def _process(domain: str) -> _Processed:
    errors: set[str] = set()
    mapped = _map(domain)  # step 1
    normalized = nfc(mapped)  # step 2
    # Step 3 (Break). Repeated labels are converted once, which keeps hostile
    # input such as a million "ä." labels cheap.
    converted: dict[str, _Label] = {}
    labels = []
    for text in normalized.split("."):
        label = converted.get(text)
        if label is None:
            label = converted[text] = _convert_and_validate(text, errors)  # step 4
        labels.append(label)
    if _is_bidi_domain_name(labels):  # §4.1 criterion 9 (CheckBidi)
        for label in converted.values():
            if label.validated:
                errors |= _bidi_errors(label.text)
    return _Processed(tuple(labels), frozenset(errors))


def _map(domain: str) -> str:
    """Step 1 (Map), Nontransitional: apply the IDNA Mapping Table."""
    if domain.isascii():
        # Only A-Z have status "mapped" (to a-z) among ASCII; the rest are valid.
        return domain.lower()
    return domain.translate(_MappingTable())


class _MappingTable(dict[int, str | None]):
    """``str.translate`` table computed on demand, so each distinct code point is looked up once."""

    def __missing__(self, code_point: int) -> str | None:
        value = _idna_value(code_point)
        replacement: str | None
        if isinstance(value, str):  # mapped
            replacement = value
        elif value == IDNA_IGNORED:
            replacement = None  # removed
        else:  # valid, deviation (Nontransitional) and disallowed stay unchanged
            replacement = chr(code_point)
        self[code_point] = replacement
        return replacement


def _convert_and_validate(label: str, errors: set[str]) -> _Label:
    """Step 4 (Convert/Validate) for one label of the normalized domain."""
    if not label.startswith(ACE_PREFIX):
        if not label:
            return _Label(label, validated=False)
        errors |= _validity_errors(label)
        return _Label(label, validated=True)
    if not label.isascii():
        errors.add("P4")
        return _Label(label, validated=False)
    decoded = _punycode_decode(label[len(ACE_PREFIX) :])
    if decoded is None:
        errors.add("P4")
        return _Label(label, validated=False)
    if not decoded or decoded.isascii():
        errors.add("P4")
    if not decoded:
        return _Label(decoded, validated=False)
    # Step 2 left every other label in NFC (U+002E takes part in no composition,
    # so normalization never crosses a label boundary); decoded text may not be.
    if nfc(decoded) != decoded:
        errors.add("V1")
    errors |= _validity_errors(decoded)
    return _Label(decoded, validated=True)


def _validity_errors(label: str) -> set[str]:
    """§4.1 criteria that do not depend on CheckHyphens or UseSTD3ASCIIRules."""
    errors = set()
    if "." in label:  # criterion 5
        errors.add("V5")
    if _is_mark(label[0]):  # criterion 6
        errors.add("V6")
    if not label.isascii() and not all(map(_is_valid, set(label))):  # criterion 7
        errors.add("V7")
    if _JOINERS.search(label):  # criterion 8 (CheckJoiners)
        errors |= _joiner_errors(label)
    return errors


def _flag_errors(processed: _Processed, *, be_strict: bool) -> set[str]:
    """§4.1 criteria 2-4 (CheckHyphens = be_strict) and the UseSTD3ASCIIRules rule."""
    errors = set()
    for label in processed.labels:
        if not label.validated:
            continue
        text = label.text
        if be_strict:
            if text[2:4] == "--":  # criterion 2
                errors.add("V2")
            if text.startswith("-") or text.endswith("-"):  # criterion 3
                errors.add("V3")
            if _STD3_DISALLOWED.search(text):  # criterion 7, UseSTD3ASCIIRules
                errors.add("U1")
        elif text.startswith(ACE_PREFIX):  # criterion 4
            errors.add("V4")
    return errors


def _joiner_errors(label: str) -> set[str]:
    """RFC 5892 Appendix A.1 (ZERO WIDTH NON-JOINER) and A.2 (ZERO WIDTH JOINER)."""
    errors = set()
    for match in _JOINERS.finditer(label):
        index = match.start()
        if index > 0 and COMBINING_CLASS.get(label[index - 1]) == _VIRAMA:
            continue  # both rules: True after a virama
        if match.group() == _ZERO_WIDTH_NON_JOINER:
            if not _in_joining_context(label, index):
                errors.add("C1")
        else:
            errors.add("C2")
    return errors


def _in_joining_context(label: str, index: int) -> bool:
    """RFC 5892 A.1 regular expression around the ZWNJ at ``index``.

    (Joining_Type:{L,D})(Joining_Type:T)* ZWNJ (Joining_Type:T)*(Joining_Type:{R,D})
    """
    before = index - 1
    while before >= 0 and _joining_type(label[before]) == "T":
        before -= 1
    if before < 0 or _joining_type(label[before]) not in ("L", "D"):
        return False
    after = index + 1
    while after < len(label) and _joining_type(label[after]) == "T":
        after += 1
    return after < len(label) and _joining_type(label[after]) in ("R", "D")


def _is_bidi_domain_name(labels: Iterable[_Label]) -> bool:
    """RFC 5893 §1.4 via UTS #46 §2.3: some character is Bidi_Class R, AL or AN."""
    characters = set("".join(label.text for label in labels))
    return any(
        not character.isascii() and _bidi_class(character) in _RTL_CLASSES
        for character in characters
    )


def _bidi_errors(label: str) -> set[str]:
    """RFC 5893 §2, the Bidi rule, for one non-empty label."""
    first = _bidi_class(label[0])
    # Rule 1: the first character makes the label RTL (R, AL) or LTR (L). A
    # label that is neither fails here, and rules 2-6 do not apply to it.
    if first not in ("R", "AL", "L"):
        return {"B1"}
    classes = {_bidi_class(character) for character in set(label)}
    last = next(
        (cls for cls in map(_bidi_class, reversed(label)) if cls != "NSM"),
        first,
    )
    errors = set()
    if first == "L":
        if not classes <= _LTR_ALLOWED:
            errors.add("B5")
        if last not in ("L", "EN"):
            errors.add("B6")
    else:
        if not classes <= _RTL_ALLOWED:
            errors.add("B2")
        if last not in ("R", "AL", "EN", "AN"):
            errors.add("B3")
        if "EN" in classes and "AN" in classes:
            errors.add("B4")
    return errors


# --------------------------------------------------------------------------- UTS #46 §4.2


@dataclass(frozen=True)
class _Encoded:
    """ToASCII step 3: each label converted to ASCII, and A3 if that failed."""

    labels: tuple[str, ...]
    errors: frozenset[str]

    @property
    def domain(self) -> str:
        return ".".join(self.labels)


def _encode_labels(processed: _Processed) -> _Encoded:
    encoded: dict[str, str] = {}
    errors = set()
    for label in processed.labels:
        text = label.text
        if text.isascii() or text in encoded:
            continue
        punycode = _punycode_encode(text)
        if punycode is None:
            errors.add("A3")
            encoded[text] = text
        else:
            encoded[text] = ACE_PREFIX + punycode
    labels = tuple(encoded.get(label.text, label.text) for label in processed.labels)
    return _Encoded(labels, frozenset(errors))


def _to_ascii_errors(processed: _Processed, encoded: _Encoded, *, be_strict: bool) -> set[str]:
    errors = set(processed.errors | encoded.errors)
    errors |= _flag_errors(processed, be_strict=be_strict)
    if be_strict:  # VerifyDnsLength
        errors |= _dns_length_errors(encoded.labels)
    return errors


def _dns_length_errors(labels: tuple[str, ...]) -> set[str]:
    """Step 4: labels of 1-63 and a name of 1-253 code points, root label excluded.

    With VerifyDnsLength the empty root label (a trailing dot) is itself an error.
    """
    errors = set()
    if any(not 1 <= len(label) <= 63 for label in labels):
        errors.add("A4_2")
    name_length = sum(map(len, labels)) + len(labels) - 1
    if len(labels) > 1 and not labels[-1]:
        name_length -= 1
    if not 1 <= name_length <= 253:
        errors.add("A4_1")
    return errors


def _punycode_decode(encoded: str) -> str | None:
    """RFC 3492 decoding, or None if it fails or the input is over the ICU-13727 limit."""
    if len(encoded) > PUNYCODE_DECODE_MAX_INPUT:
        return None
    try:
        return _punycode.decode(encoded)
    except _punycode.PunycodeError:
        return None


def _punycode_encode(label: str) -> str | None:
    """RFC 3492 encoding, or None if it fails or the label is over the ICU-13727 limit."""
    if len(label) > PUNYCODE_ENCODE_MAX_INPUT:
        return None
    try:
        return _punycode.encode(label)
    except _punycode.PunycodeError:
        return None


# --------------------------------------------------------------------------- tables


def _idna_value(code_point: int) -> int | str:
    """IDNA Mapping Table entry: a status number, or the mapping of a mapped code point."""
    return IDNA_VALUES[bisect_right(IDNA_STARTS, code_point) - 1]


def _is_valid(character: str) -> bool:
    """§4.1 criterion 7 for Nontransitional Processing: status valid or deviation."""
    return _idna_value(ord(character)) in (IDNA_VALID, IDNA_DEVIATION)


def _is_mark(character: str) -> bool:
    return bisect_right(MARK_BOUNDARIES, ord(character)) % 2 == 1


def _bidi_class(character: str) -> str:
    return BIDI_CLASS_VALUES[bisect_right(BIDI_CLASS_STARTS, ord(character)) - 1]


def _joining_type(character: str) -> str:
    return JOINING_TYPE_VALUES[bisect_right(JOINING_TYPE_STARTS, ord(character)) - 1]


def _ordered(codes: Iterable[str]) -> tuple[str, ...]:
    return tuple(sorted(set(codes), key=_CODE_RANK.__getitem__))
