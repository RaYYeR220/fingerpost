"""NFC against Unicode's NormalizationTest.txt, plus hostile and edge-case input."""

from __future__ import annotations

import gzip
import time
import unicodedata
from functools import cache
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from fingerpost._normalize import nfc
from fingerpost._unicode_data import CANONICAL_COMPOSITION, UNICODE_VERSION

NORMALIZATION_TEST = Path(__file__).parent / "unicode" / "NormalizationTest.txt.gz"
PARTS = {
    "Part0": "specific-cases",
    "Part1": "character-by-character",
    "Part2": "canonical-order",
    "Part3": "PRI-29",
    "Part4": "canonical-closures",
    "Part5": "chained-primary-composites",
}
Case = tuple[int, tuple[str, str, str, str, str]]


@cache
def normalization_test() -> dict[str, list[Case]]:
    """Parse NormalizationTest.txt into {part: [(line number, (c1, ..., c5))]}."""
    parts: dict[str, list[Case]] = {}
    current: list[Case] = []
    text = gzip.decompress(NORMALIZATION_TEST.read_bytes()).decode("utf-8")
    for number, line in enumerate(text.splitlines(), start=1):
        if line.startswith("@Part"):
            current = parts.setdefault(line.split()[0][1:], [])
            continue
        data = line.partition("#")[0].strip()
        if not data:
            continue
        columns = tuple(
            "".join(chr(int(cp, 16)) for cp in column.split()) for column in data.split(";")[:5]
        )
        assert len(columns) == 5
        current.append((number, (columns[0], columns[1], columns[2], columns[3], columns[4])))
    return parts


def test_file_matches_table_version() -> None:
    """The vendored conformance file is for the same Unicode version as the tables."""
    header = gzip.decompress(NORMALIZATION_TEST.read_bytes())[:200].decode("utf-8")
    assert f"NormalizationTest-{UNICODE_VERSION}.txt" in header
    assert set(normalization_test()) == set(PARTS)


@pytest.mark.parametrize("part", PARTS, ids=[f"{part}-{name}" for part, name in PARTS.items()])
def test_nfc_conformance(part: str) -> None:
    """UAX #15 conformance: c2 == NFC(c1) == NFC(c2) == NFC(c3); c4 == NFC(c4) == NFC(c5)."""
    failures = []
    for number, (c1, c2, c3, c4, c5) in normalization_test()[part]:
        if not (c2 == nfc(c1) == nfc(c2) == nfc(c3) and c4 == nfc(c4) == nfc(c5)):
            failures.append(f"line {number}: {c1!a} -> {nfc(c1)!a}, expected {c2!a}")
    assert not failures, f"{len(failures)} failures, first: {failures[:5]}"


def test_unlisted_code_points_are_unchanged() -> None:
    """NormalizationTest.txt Part 1 invariant: X == NFC(X) for every code point not in c1.

    Checked for all 1,114,112 code points, including unassigned ones and surrogates.
    """
    listed = {ord(c1) for _, (c1, *_) in normalization_test()["Part1"]}
    changed = [
        f"U+{cp:04X}" for cp in range(0x110000) if cp not in listed and nfc(chr(cp)) != chr(cp)
    ]
    assert not changed


def test_label_separator_never_composes() -> None:
    """U+002E is in no primary composite, so NFC never crosses a label boundary.

    fingerpost._idna relies on this to skip re-checking criterion V1 on labels
    that came out of whole-domain normalization.
    """
    assert not any("." in pair for pair in CANONICAL_COMPOSITION)
    assert nfc("a.\u0301") == "a.\u0301"


def test_empty_string() -> None:
    """The empty string is in NFC."""
    assert nfc("") == ""


@pytest.mark.parametrize(
    "text",
    ["\ud800", "\udfff", "a\udc00\u0301", "\u0301\ud800\u0300", "\ud83d"],
    ids=["high", "low", "between-starter-and-mark", "between-marks", "half-of-a-pair"],
)
def test_lone_surrogates_pass_through(text: str) -> None:
    """Lone surrogates are starters with no decomposition: NFC leaves them where they are."""
    assert nfc(text) == text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("\u1100\u1161\u11a8", "\uac01"),  # L V T -> LVT
        ("\uac00\u11a8", "\uac01"),  # LV T -> LVT
        ("\uac01\u11a8", "\uac01\u11a8"),  # LVT does not take a second T
        ("\u1100\u0301\u1161", "\u1100\u0301\u1161"),  # a mark between L and V blocks
        ("\u11a7", "\u11a7"),  # U+11A7 is T_BASE itself, not a trailing consonant
    ],
    ids=["L-V-T", "LV-T", "LVT-T", "blocked-L-mark-V", "T-base"],
)
def test_hangul(text: str, expected: str) -> None:
    """Unicode §3.12 conjoining jamo: algorithmic (de)composition, with blocking."""
    assert nfc(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a" + "\u0301" * 1_000_000, "\u00e1" + "\u0301" * 999_999),
        ("a" + "\u0301\u0316" * 500_000, "\u00e1" + "\u0316" * 500_000 + "\u0301" * 499_999),
        ("\u0316" * 1_000_000, "\u0316" * 1_000_000),
        ("a\u0301" * 500_000, "\u00e1" * 500_000),
    ],
    ids=["one-run-same-class", "one-run-two-classes", "no-starter", "many-short-runs"],
)
def test_hostile_input_is_not_quadratic(text: str, expected: str) -> None:
    """A million combining marks: canonical ordering and composition stay O(n log n).

    An insertion sort over the run (the textbook reordering) would need ~10^11 steps.
    """
    start = time.perf_counter()
    assert nfc(text) == expected
    assert time.perf_counter() - start < 5.0


# Hypothesis draws categories from the interpreter's own unicodedata.
ASSIGNED_IN_INTERPRETER = st.characters(exclude_categories=["Cn", "Cs"])


@given(st.text(ASSIGNED_IN_INTERPRETER, max_size=12))
def test_agrees_with_unicodedata_on_its_repertoire(text: str) -> None:
    """Cross-check with the interpreter's own NFC on characters it knows about.

    Unicode's normalization stability policy guarantees that decompositions,
    combining classes and composition exclusions of assigned characters never
    change, so both must agree whatever Unicode version Python ships.
    """
    assert nfc(text) == unicodedata.normalize("NFC", text)


@given(st.text(st.characters(exclude_categories=["Cs"])))
def test_idempotent(text: str) -> None:
    """NFC(NFC(x)) == NFC(x)."""
    assert nfc(nfc(text)) == nfc(text)
