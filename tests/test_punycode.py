"""RFC 3492 Punycode: the RFC's own samples, its failure modes, and properties."""

from __future__ import annotations

import re
import time
from collections.abc import Callable

import pytest
from hypothesis import given
from hypothesis import strategies as st

from fingerpost._punycode import MAXINT, PunycodeError, decode, encode

# RFC 3492 §7.1. Code points as listed by the RFC; the Punycode column keeps the
# RFC's mixed-case annotation (uppercase digit letters), which encoders may omit.
RFC_SAMPLES = {
    "A-arabic-egyptian": (
        "0644 064A 0647 0645 0627 0628 062A 0643 0644 0645 0648 0634 0639 0631 0628 064A 061F",
        "egbpdaj6bu4bxfgehfvwxn",
    ),
    "B-chinese-simplified": (
        "4ED6 4EEC 4E3A 4EC0 4E48 4E0D 8BF4 4E2D 6587",
        "ihqwcrb4cv8a8dqg056pqjye",
    ),
    "C-chinese-traditional": (
        "4ED6 5011 7232 4EC0 9EBD 4E0D 8AAA 4E2D 6587",
        "ihqwctvzc91f659drss3x8bo0yb",
    ),
    "D-czech": (
        "0050 0072 006F 010D 0070 0072 006F 0073 0074 011B 006E 0065 006D 006C 0075 0076 00ED"
        " 010D 0065 0073 006B 0079",
        "Proprostnemluvesky-uyb24dma41a",
    ),
    "E-hebrew": (
        "05DC 05DE 05D4 05D4 05DD 05E4 05E9 05D5 05D8 05DC 05D0 05DE 05D3 05D1 05E8 05D9 05DD"
        " 05E2 05D1 05E8 05D9 05EA",
        "4dbcagdahymbxekheh6e0a7fei0b",
    ),
    "F-hindi-devanagari": (
        "092F 0939 0932 094B 0917 0939 093F 0928 094D 0926 0940 0915 094D 092F 094B 0902 0928"
        " 0939 0940 0902 092C 094B 0932 0938 0915 0924 0947 0939 0948 0902",
        "i1baa7eci9glrd9b2ae1bj0hfcgg6iyaf8o0a1dig0cd",
    ),
    "G-japanese-kanji-hiragana": (
        "306A 305C 307F 3093 306A 65E5 672C 8A9E 3092 8A71 3057 3066 304F 308C 306A 3044 306E 304B",
        "n8jok5ay5dzabd5bym9f0cm5685rrjetr6pdxa",
    ),
    "H-korean-hangul": (
        "C138 ACC4 C758 BAA8 B4E0 C0AC B78C B4E4 C774 D55C AD6D C5B4 B97C C774 D574 D55C B2E4"
        " BA74 C5BC B9C8 B098 C88B C744 AE4C",
        "989aomsvi5e83db1d2a355cv1e0vak1dwrv93d5xbh15a0dt30a5jpsd879ccm6fea98c",
    ),
    "I-russian-cyrillic": (
        "043F 043E 0447 0435 043C 0443 0436 0435 043E 043D 0438 043D 0435 0433 043E 0432 043E"
        " 0440 044F 0442 043F 043E 0440 0443 0441 0441 043A 0438",
        "b1abfaaepdrnnbgefbaDotcwatmq2g4l",
    ),
    "J-spanish": (
        "0050 006F 0072 0071 0075 00E9 006E 006F 0070 0075 0065 0064 0065 006E 0073 0069 006D"
        " 0070 006C 0065 006D 0065 006E 0074 0065 0068 0061 0062 006C 0061 0072 0065 006E 0045"
        " 0073 0070 0061 00F1 006F 006C",
        "PorqunopuedensimplementehablarenEspaol-fmd56a",
    ),
    "K-vietnamese": (
        "0054 1EA1 0069 0073 0061 006F 0068 1ECD 006B 0068 00F4 006E 0067 0074 0068 1EC3 0063"
        " 0068 1EC9 006E 00F3 0069 0074 0069 1EBF 006E 0067 0056 0069 1EC7 0074",
        "TisaohkhngthchnitingVit-kjcr8268qyxafd2f1b9g",
    ),
    "L-3nen-b-gumi": ("0033 5E74 0042 7D44 91D1 516B 5148 751F", "3B-ww4c5e180e575a65lsy2b"),
    "M-amuro-namie": (
        "5B89 5BA4 5948 7F8E 6075 002D 0077 0069 0074 0068 002D 0053 0055 0050 0045 0052 002D"
        " 004D 004F 004E 004B 0045 0059 0053",
        "-with-SUPER-MONKEYS-pc58ag80a8qai00g7n9n",
    ),
    "N-hello-another-way": (
        "0048 0065 006C 006C 006F 002D 0041 006E 006F 0074 0068 0065 0072 002D 0057 0061 0079"
        " 002D 305D 308C 305E 308C 306E 5834 6240",
        "Hello-Another-Way--fc4qua05auwb3674vfr0b",
    ),
    "O-hitotsu-yane": ("3072 3068 3064 5C4B 6839 306E 4E0B 0032", "2-u9tlzr9756bt3uc0v"),
    "P-maji-de-koi": (
        "004D 0061 006A 0069 3067 004B 006F 0069 3059 308B 0035 79D2 524D",
        "MajiKoi5-783gue6qz075azm5e",
    ),
    "Q-pafii-de-runba": ("30D1 30D5 30A3 30FC 0064 0065 30EB 30F3 30D0", "de-jg4avhby1noc0d"),
    "R-sono-supiido-de": ("305D 306E 30B9 30D4 30FC 30C9 3067", "d9juau41awczczp"),
    "S-ascii-only": ("002D 003E 0020 0024 0031 002E 0030 0030 0020 003C 002D", "-> $1.00 <--"),
}


def _text(code_points: str) -> str:
    return "".join(chr(int(cp, 16)) for cp in code_points.split())


def _without_case_annotation(punycode: str) -> str:
    """Lowercase the encoded deltas, keeping the basic code points as they are."""
    basic, delimiter, deltas = punycode.rpartition("-")
    return basic + delimiter + deltas.lower()


@pytest.mark.parametrize(("code_points", "punycode"), RFC_SAMPLES.values(), ids=RFC_SAMPLES)
def test_rfc_sample_encodes(code_points: str, punycode: str) -> None:
    """RFC 3492 §7.1: encoding gives the sample, minus the optional case annotation."""
    assert encode(_text(code_points)) == _without_case_annotation(punycode)


@pytest.mark.parametrize(("code_points", "punycode"), RFC_SAMPLES.values(), ids=RFC_SAMPLES)
def test_rfc_sample_decodes(code_points: str, punycode: str) -> None:
    """RFC 3492 §7.1: decoding the sample (with its case annotation) gives the code points."""
    assert decode(punycode) == _text(code_points)


def test_decoding_digits_is_case_insensitive() -> None:
    """RFC 3492 §5: digit values are the same for A-Z and a-z."""
    assert decode("IHQWCRB4CV8A8DQG056PQJYE") == _text(RFC_SAMPLES["B-chinese-simplified"][0])


@pytest.mark.parametrize(
    ("encoded", "reason"),
    [
        pytest.param("\u00e4-abc", "non-basic", id="non-basic-before-delimiter"),
        pytest.param("ab\u00e9c-d", "non-basic", id="non-basic-inside-basic-part"),
        pytest.param("abc-d!e", "invalid Punycode digit", id="invalid-digit-punctuation"),
        pytest.param("abc-d e", "invalid Punycode digit", id="invalid-digit-space"),
        pytest.param("ab-\u00fc", "invalid Punycode digit", id="invalid-digit-non-ascii"),
        pytest.param("-", "invalid Punycode digit", id="lone-delimiter-is-not-consumed"),
        pytest.param("-a", "invalid Punycode digit", id="leading-delimiter-is-a-digit"),
        pytest.param("abc-z", "truncated", id="truncated-delta"),
        pytest.param("9999999", "truncated", id="truncated-after-large-digits"),
        pytest.param("99999999", "overflow", id="overflow-of-i"),
        pytest.param(
            # A first delta of MAXINT - 10 pushes n = 0x80 + i past MAXINT.
            lambda: _generalized_integer(MAXINT - 10, bias=72),
            "overflow",
            id="overflow-of-n",
        ),
        pytest.param("a9999999a", "not a scalar value", id="code-point-beyond-u10ffff"),
    ],
)
def test_decode_failures(encoded: str | Callable[[], str], reason: str) -> None:
    """RFC 3492 §6.2: every "fail" step raises PunycodeError, never another exception."""
    text = encoded() if callable(encoded) else encoded
    with pytest.raises(PunycodeError, match=reason):
        decode(text)


def test_decode_rejects_surrogates() -> None:
    """A delta landing on U+D800 cannot be represented as a scalar value."""
    with pytest.raises(PunycodeError, match="U\\+D800"):
        decode(_reference_encode([0xD800]))


def test_encode_rejects_surrogates() -> None:
    """Lone surrogates are not scalar values, so no IDNA label can carry them."""
    with pytest.raises(PunycodeError, match="surrogate"):
        encode("a\ud800b")


def test_encode_overflow() -> None:
    """RFC 3492 §6.3 "fail on overflow": (m - n) * (h + 1) exceeds maxint."""
    text = "a" * 2048 + "\U0010ffff"
    assert MAXINT < (0x10FFFF - 0x80) * (2048 + 1)
    with pytest.raises(PunycodeError, match="overflow"):
        encode(text)


def test_empty_and_basic_only() -> None:
    """Edge cases of §6.3: no code points, and only basic code points (delimiter appended)."""
    assert encode("") == ""
    assert decode("") == ""
    assert encode("abc") == "abc-"
    assert decode("abc-") == "abc"


def test_encoding_many_distinct_code_points_is_not_quadratic() -> None:
    """Hostile input: 100,000 code points, 20,000 of them distinct.

    The RFC's literal loop rescans the input once per distinct code point (2 * 10^9
    steps here); the encoder counts smaller code points once, in O(n log n).
    """
    text = "".join(chr(0x4E00 + (i * 7919) % 20000) for i in range(100_000))
    start = time.perf_counter()
    encoded = encode(text)
    assert time.perf_counter() - start < 5.0
    assert decode(encoded) == text


scalar_text = st.text(
    st.characters(min_codepoint=0, max_codepoint=0x10FFFF, exclude_categories=["Cs"]),
    max_size=40,
)


@given(scalar_text)
def test_round_trip(text: str) -> None:
    """decode(encode(s)) == s for every string of scalar values."""
    assert decode(encode(text)) == text


@given(scalar_text)
def test_matches_rfc_reference_encoder(text: str) -> None:
    """The O(n log n) encoder emits exactly what the RFC's literal §6.3 loop emits."""
    assert encode(text) == _reference_encode([ord(c) for c in text])


@given(scalar_text)
def test_encoded_alphabet(text: str) -> None:
    """Encoder output is the basic code points, then deltas in lowercase a-z and 0-9."""
    deltas = encode(text).rpartition("-")[2]
    assert re.fullmatch("[a-z0-9]*", deltas)


_BASE, _TMIN, _TMAX, _SKEW, _DAMP = 36, 1, 26, 38, 700


def _generalized_integer(q: int, bias: int) -> str:
    """RFC 3492 §6.3: q as a generalized variable-length integer."""
    digits = []
    k = _BASE
    while True:
        t = _TMIN if k <= bias else _TMAX if k >= bias + _TMAX else k - bias
        if q < t:
            break
        digits.append(_DIGITS[t + (q - t) % (_BASE - t)])
        q = (q - t) // (_BASE - t)
        k += _BASE
    digits.append(_DIGITS[q])
    return "".join(digits)


_DIGITS = "abcdefghijklmnopqrstuvwxyz0123456789"


def _reference_encode(code_points: list[int]) -> str:
    """RFC 3492 §6.3 transcribed literally (no overflow checks), for differential testing."""

    def adapt(delta: int, num_points: int, first_time: bool) -> int:
        delta = delta // _DAMP if first_time else delta // 2
        delta += delta // num_points
        k = 0
        while delta > ((_BASE - _TMIN) * _TMAX) // 2:
            delta //= _BASE - _TMIN
            k += _BASE
        return k + (((_BASE - _TMIN + 1) * delta) // (delta + _SKEW))

    n, delta, bias = 0x80, 0, 72
    output = [chr(c) for c in code_points if c < 0x80]
    h = b = len(output)
    if b > 0:
        output.append("-")
    while h < len(code_points):
        m = min(c for c in code_points if c >= n)
        delta += (m - n) * (h + 1)
        n = m
        for c in code_points:
            if c < n:
                delta += 1
            if c == n:
                output.append(_generalized_integer(delta, bias))
                bias = adapt(delta, h + 1, h == b)
                delta = 0
                h += 1
        delta += 1
        n += 1
    return "".join(output)
