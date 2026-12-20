"""Unicode Normalization Form C (UAX #15) on Fingerpost's pinned Unicode tables.

``unicodedata.normalize`` follows the interpreter's Unicode version, so IDNA
results would change between Python releases. This module uses the tables in
``_unicode_data`` instead.

Every step is linear apart from sorting each run of non-starters, so hostile
input (a million combining marks) costs O(n log n), never O(n^2).
"""

from __future__ import annotations

import re
from functools import cache

from ._unicode_data import (
    CANONICAL_COMPOSITION,
    CANONICAL_DECOMPOSITION,
    COMBINING_CLASS,
    NFC_UNSTABLE_BOUNDARIES,
)

# Unicode §3.12 Conjoining Jamo Behavior.
_S_BASE = 0xAC00
_L_BASE = 0x1100
_V_BASE = 0x1161
_T_BASE = 0x11A7
_L_COUNT = 19
_V_COUNT = 21
_T_COUNT = 28
_N_COUNT = _V_COUNT * _T_COUNT
_S_COUNT = _L_COUNT * _N_COUNT


def nfc(text: str) -> str:
    """Return the NFC form of ``text``; lone surrogates pass through unchanged."""
    if text.isascii() or _quick_check_pattern().search(text) is None:
        return text
    return _compose(_canonical_order(text.translate(_decomposition_table())))


@cache
def _quick_check_pattern() -> re.Pattern[str]:
    """Match any character that can make the UAX #15 §9 NFC quick check fail.

    A string without one (every character NFC_QC=Yes with combining class 0) is
    already in NFC, which covers almost every real domain name.
    """
    edges = NFC_UNSTABLE_BOUNDARIES
    ranges = (f"{_escape(edges[i])}-{_escape(edges[i + 1] - 1)}" for i in range(0, len(edges), 2))
    return re.compile(f"[{''.join(ranges)}]")


@cache
def _nonstarter_run_pattern() -> re.Pattern[str]:
    """Match two or more consecutive characters with a nonzero combining class."""
    nonstarters = "".join(_escape(ord(character)) for character in COMBINING_CLASS)
    return re.compile(f"[{nonstarters}]{{2,}}")


def _escape(code_point: int) -> str:
    return f"\\U{code_point:08x}"


@cache
def _decomposition_table() -> dict[int, str]:
    """``str.translate`` table for full canonical decomposition (UAX #15 §1.3)."""
    table = {ord(character): parts for character, parts in CANONICAL_DECOMPOSITION.items()}
    for index in range(_S_COUNT):
        table[_S_BASE + index] = _decompose_hangul(index)
    return table


def _decompose_hangul(index: int) -> str:
    """Unicode §3.12: split a precomposed syllable into L V (T) jamo."""
    leading = chr(_L_BASE + index // _N_COUNT)
    vowel = chr(_V_BASE + (index % _N_COUNT) // _T_COUNT)
    trailing_index = index % _T_COUNT
    if trailing_index:
        return leading + vowel + chr(_T_BASE + trailing_index)
    return leading + vowel


def _canonical_order(text: str) -> str:
    """Canonical Ordering Algorithm (Unicode §3.11 D108-D109).

    A stable sort of each maximal run of non-starters by combining class is
    exactly the result of the pairwise "canonical reordering" swaps.
    """
    class_of = COMBINING_CLASS.__getitem__
    return _nonstarter_run_pattern().sub(
        lambda run: "".join(sorted(run.group(), key=class_of)), text
    )


def _compose(text: str) -> str:
    """Canonical Composition Algorithm (Unicode §3.11 D117) on a decomposed string."""
    class_of = COMBINING_CLASS.get
    result: list[str] = []
    starter_index = -1  # index in result of the last starter, -1 before the first
    # Combining class of the last character kept after that starter, or None when
    # nothing separates the next character from the starter.
    last_class: int | None = None
    for character in text:
        character_class = class_of(character, 0)
        # D115: the character is blocked from the starter when something in
        # between has class 0 or a class >= its own. In canonical order only
        # the last character in between can block it.
        if starter_index >= 0 and (last_class is None or last_class < character_class):
            composite = _primary_composite(result[starter_index], character)
            if composite is not None:
                result[starter_index] = composite
                continue
        if character_class == 0:
            starter_index = len(result)
            last_class = None
        else:
            last_class = character_class
        result.append(character)
    return "".join(result)


def _primary_composite(starter: str, character: str) -> str | None:
    """Return the primary composite of the pair (D114), or None if there is none."""
    composite = CANONICAL_COMPOSITION.get(starter + character)
    if composite is not None:
        return composite
    # Unicode §3.12 Hangul composition: L + V -> LV, then LV + T -> LVT.
    first, second = ord(starter), ord(character)
    leading_index = first - _L_BASE
    vowel_index = second - _V_BASE
    if 0 <= leading_index < _L_COUNT and 0 <= vowel_index < _V_COUNT:
        return chr(_S_BASE + (leading_index * _V_COUNT + vowel_index) * _T_COUNT)
    syllable_index = first - _S_BASE
    trailing_index = second - _T_BASE
    if (
        0 <= syllable_index < _S_COUNT
        and syllable_index % _T_COUNT == 0
        and (0 < trailing_index < _T_COUNT)
    ):
        return chr(first + trailing_index)
    return None
