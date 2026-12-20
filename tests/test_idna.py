"""UTS #46 processing and the URL Standard's domain parser.

Sources of truth, in order:

(a) WPT ``url/resources/IdnaTestV2.json``: what ``new URL("https://<input>/x")``
    must produce, i.e. the URL Standard's *domain parser* with beStrict=false.
(b) Unicode's own ``IdnaTestV2.txt`` for the pinned Unicode version: UTS #46
    ToUnicode and ToASCII, checked with the file's flags (``be_strict=True``) and
    with the URL Standard's lenient flags (``be_strict=False``).
(c) WPT ``IdnaTestV2-removed.json`` and ``toascii.json``.
(d) Named edge cases.
"""

from __future__ import annotations

import contextlib
import gzip
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from conftest import safe_id
from hypothesis import given
from hypothesis import strategies as st

from fingerpost._idna import (
    PUNYCODE_DECODE_MAX_INPUT,
    PUNYCODE_ENCODE_MAX_INPUT,
    IdnaError,
    domain_parser,
    domain_to_unicode,
    to_ascii,
    to_unicode,
)
from fingerpost._punycode import decode as punycode_decode
from fingerpost._punycode import encode as punycode_encode
from fingerpost._unicode_data import UNICODE_VERSION

TESTS = Path(__file__).parent
FORBIDDEN_DOMAIN_CODE_POINT = re.compile(r"[\x00-\x20#%/:<>?@\[\\\]^|\x7f]")

# IdnaTestV2.txt header: "Implementations that allow values of particular input
# flags to be false would ignore the corresponding status codes".
LENIENT_IGNORES = {
    "V2", "V3",  # CheckHyphens
    "U1",  # UseSTD3ASCIIRules
    "A4_1", "A4_2",  # VerifyDnsLength
}  # fmt: skip


def _ascii_id(text: str, limit: int = 48) -> str:
    return safe_id(text, limit)


# --------------------------------------------------------------------------- (a) WPT


def _wpt(name: str) -> list[dict[str, Any]]:
    data = json.loads((TESTS / "wpt" / name).read_text(encoding="utf-8"))
    return [case for case in data if isinstance(case, dict)]


def _comment_codes(case: dict[str, Any]) -> tuple[set[str], set[str]]:
    """Split a WPT comment like "C2; V6; U1 (ignored)" into (recorded, ignored) codes."""
    recorded: set[str] = set()
    ignored: set[str] = set()
    for part in filter(None, (p.strip() for p in case.get("comment", "").split(";"))):
        code, _, note = part.partition(" ")
        (ignored if note == "(ignored)" else recorded).add(code)
    return recorded, ignored


WPT_IDNA = _wpt("IdnaTestV2.json")


@pytest.mark.parametrize(
    "case", WPT_IDNA, ids=[f"{i:04d}-{_ascii_id(c['input'])}" for i, c in enumerate(WPT_IDNA)]
)
def test_wpt_idna_test_v2(case: dict[str, Any]) -> None:
    """WPT IdnaTestV2.json through the domain parser, as new URL() runs it.

    The JSON is generated from IdnaTestV2.txt: each comment lists the ToASCII
    status codes with all flags on, marking those the URL Standard's lenient
    flags ignore. So beyond the output, the strict run must record exactly the
    commented codes, and a failing lenient run exactly the recorded ones.
    """
    source, expected = case["input"], case["output"]
    recorded, ignored = _comment_codes(case)

    strict_codes = _codes(lambda: to_ascii(source, be_strict=True))
    assert set(strict_codes) == _without_v4(recorded | ignored)

    if source == "":
        # The WPT harness skips this case: "https:///x" has no host to put it in.
        # UTS #46 ToASCII accepts it; the domain parser rejects the empty result.
        assert to_ascii(source, be_strict=False) == expected == ""
        with pytest.raises(IdnaError) as empty:
            domain_parser(source)
        assert empty.value.codes == ("empty",)
        return

    if expected is not None:
        assert domain_parser(source) == (expected, strict_codes)
        return

    with pytest.raises(IdnaError) as failure:
        domain_parser(source)
    if source.isascii():
        # ASCII input is only lowercased (domain parser step 5), so it can only
        # fail the URL Standard's own forbidden-domain-code-point step.
        assert FORBIDDEN_DOMAIN_CODE_POINT.search(source)
        assert failure.value.codes == ("forbidden-domain-code-point",)
    else:
        assert failure.value.codes == _codes(lambda: to_ascii(source, be_strict=False))
        assert set(failure.value.codes) == recorded


def test_wpt_failures_decided_by_the_url_standard_alone() -> None:
    """The IdnaTestV2.json failures that UTS #46 does not decide.

    The domain parser never runs lenient ToASCII on ASCII input (step 5), so
    these two fail only at step 8, on the U+0025 (%) they contain. Every other
    expected failure is a UTS #46 failure, checked code by code above.
    """
    decided_by_url_standard = [
        case["input"] for case in WPT_IDNA if case["output"] is None and case["input"].isascii()
    ]
    assert decided_by_url_standard == ["xn---%-u4o.xn--gff52t", "xn---%-u4oy48b.xn--gff52t"]


def _codes(call: Callable[[], object]) -> tuple[str, ...]:
    try:
        call()
    except IdnaError as error:
        return error.codes
    return ()


def _without_v4(codes: set[str]) -> set[str]:
    """Drop V4 from IdnaTestV2 codes that were computed with CheckHyphens=true.

    The file's generator reports criterion 4 ("must not begin with xn--") whatever
    the flags, but UTS #46 §4.1 applies it only when CheckHyphens is false. With
    CheckHyphens such a label always fails criterion 2 (V2, "--" in positions 3-4)
    too, so the outcome is the same failure, just without the extra code.
    """
    if "V4" in codes:
        assert "V2" in codes
    return codes - {"V4"}


# --------------------------------------------------------------------------- (b) Unicode


@dataclass(frozen=True)
class UnicodeCase:
    line: int
    source: str
    to_unicode: str
    to_unicode_status: frozenset[str]
    to_ascii: str
    to_ascii_status: frozenset[str]


_ESCAPE = re.compile(r"\\u([0-9A-Fa-f]{4})|\\x\{([0-9A-Fa-f]+)\}")


def _column(value: str, default: str) -> str:
    """IdnaTestV2.txt: blank means `default`, "" means the empty string."""
    if value == "":
        return default
    if value == '""':
        return ""
    return _ESCAPE.sub(lambda m: chr(int(m.group(1) or m.group(2), 16)), value)


def _status(value: str, default: frozenset[str]) -> frozenset[str]:
    """IdnaTestV2.txt: blank means `default`, [] means no errors."""
    if value == "":
        return default
    return frozenset(filter(None, (code.strip() for code in value[1:-1].split(","))))


def _unicode_cases() -> list[UnicodeCase]:
    text = gzip.decompress((TESTS / "unicode" / "IdnaTestV2.txt.gz").read_bytes()).decode()
    cases = []
    for number, line in enumerate(text.splitlines(), start=1):
        data = line.partition("#")[0].strip()
        if not data:
            continue
        columns = [column.strip() for column in data.split(";")]
        source = _column(columns[0], "")
        to_unicode_value = _column(columns[1], source)
        to_unicode_status = _status(columns[2], frozenset())
        cases.append(
            UnicodeCase(
                line=number,
                source=source,
                to_unicode=to_unicode_value,
                to_unicode_status=to_unicode_status,
                to_ascii=_column(columns[3], to_unicode_value),
                to_ascii_status=_status(columns[4], to_unicode_status),
            )
        )
    return cases


UNICODE_CASES = _unicode_cases()


def test_unicode_test_file_version_and_flags() -> None:
    """IdnaTestV2.txt is for the pinned Unicode version and assumes every flag on.

    Its header lists which codes to ignore when a flag is off (VerifyDnsLength:
    A4_1, A4_2; CheckHyphens: V2, V3; CheckJoiners: Cn; CheckBidi: Bn;
    UseSTD3ASCIIRules: U1), so its expectations are be_strict=True ones.
    """
    text = gzip.decompress((TESTS / "unicode" / "IdnaTestV2.txt.gz").read_bytes()).decode()
    text = text[: text.index("\n# ====")]
    assert f"# Version: {UNICODE_VERSION}" in text
    for flag, codes in [
        ("VerifyDnsLength", "A4_1, A4_2"),
        ("CheckHyphens", "V2, V3"),
        ("UseSTD3ASCIIRules", "U1"),
    ]:
        assert re.search(rf"# {flag}:\s+{re.escape(codes)}\n", text)
    assert len(UNICODE_CASES) > 6000


@pytest.mark.parametrize("case", UNICODE_CASES, ids=[f"line{c.line}" for c in UNICODE_CASES])
def test_unicode_idna_test_v2(case: UnicodeCase) -> None:
    """Unicode IdnaTestV2.txt: ToUnicode and Nontransitional ToASCII, strict and lenient.

    Strict (be_strict=True) is exactly the file's configuration. Lenient
    (be_strict=False, the URL Standard's flags) ignores the codes the header
    says belong to the flags that are off.
    """
    # X4_2: the file flags empty labels in its toUnicode column (a compatibility
    # code, see the file header). UTS #46 §4.1 applies the validity criteria only
    # to non-empty labels and §4.3 ToUnicode has no length check, so the
    # algorithm records no error for an empty label.
    unicode_status = case.to_unicode_status - {"X4_2"}
    for be_strict, ignore in ((True, set()), (False, LENIENT_IGNORES)):
        result, codes = to_unicode(case.source, be_strict=be_strict)
        assert result == case.to_unicode
        assert set(codes) == _adjusted(unicode_status - ignore, be_strict)

        expected_codes = _adjusted(case.to_ascii_status - ignore, be_strict)
        if expected_codes:
            with pytest.raises(IdnaError) as failure:
                to_ascii(case.source, be_strict=be_strict)
            assert set(failure.value.codes) == expected_codes
        else:
            assert to_ascii(case.source, be_strict=be_strict) == case.to_ascii


def _adjusted(codes: frozenset[str], be_strict: bool) -> set[str]:
    return _without_v4(set(codes)) if be_strict else set(codes)


# --------------------------------------------------------------------------- (c) WPT


WPT_REMOVED = _wpt("IdnaTestV2-removed.json")
WPT_TOASCII = _wpt("toascii.json")


@pytest.mark.parametrize(
    "case",
    WPT_REMOVED + WPT_TOASCII,
    ids=[f"removed-{_ascii_id(c['input'])}" for c in WPT_REMOVED]
    + [f"toascii-{_ascii_id(c['input'])}" for c in WPT_TOASCII],
)
def test_wpt_host_tests(case: dict[str, Any]) -> None:
    """WPT IdnaTestV2-removed.json and toascii.json hosts through the domain parser.

    Every input is a plain host (no port, userinfo, percent-encoding or IPv4
    shape), so new URL("https://<input>/x") reaches the domain parser with it
    unchanged. toascii.json marks with ``urlStandardOnly`` the cases that UTS #46
    accepts and only the forbidden-domain-code-point step rejects.
    """
    source, expected = case["input"], case["output"]
    if expected is not None:
        assert domain_parser(source)[0] == expected
        return
    with pytest.raises(IdnaError) as failure:
        domain_parser(source)
    if case.get("urlStandardOnly"):
        # UTS #46 accepts it; only the domain parser's step 8 rejects the result.
        assert FORBIDDEN_DOMAIN_CODE_POINT.search(to_ascii(source, be_strict=False))
        assert failure.value.codes == ("forbidden-domain-code-point",)
    else:
        assert "forbidden-domain-code-point" not in failure.value.codes


# --------------------------------------------------------------------------- (d) edge cases


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("example\uff0ecom", "example.com"),
        ("example\u3002com", "example.com"),
        ("example\uff61com", "example.com"),
        ("\u00e4\u3002\u00e4\uff61\u00e4\uff0e", "xn--4ca.xn--4ca.xn--4ca."),
    ],
    ids=["fullwidth-full-stop", "ideographic-full-stop", "halfwidth-ideographic-full-stop",
         "all-three-with-unicode-labels"],
)  # fmt: skip
def test_label_separators(source: str, expected: str) -> None:
    """UTS #46 §2.3: U+FF0E, U+3002 and U+FF61 separate labels (they map to U+002E)."""
    assert domain_parser(source)[0] == expected


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("a\u00adb.example", "ab.example"),
        ("a\u200bb.example", "ab.example"),
        ("a\ufe0fb.example", "ab.example"),
        ("\u00ad", None),
    ],
    ids=["soft-hyphen", "zero-width-space", "variation-selector", "only-ignored-code-points"],
)
def test_ignored_code_points(source: str, expected: str | None) -> None:
    """UTS #46 §4 step 1: status "ignored" removes the code point.

    A domain made only of ignored code points maps to the empty string, which
    the domain parser rejects (URL Standard §3.3 step 7).
    """
    if expected is None:
        with pytest.raises(IdnaError) as failure:
            domain_parser(source)
        assert failure.value.codes == ("empty",)
    else:
        assert domain_parser(source)[0] == expected


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("\u0915\u094d\u200d\u0937", "xn--11b2ezcw70k"),
        ("\u0915\u094d\u200c\u0937", "xn--11b2ezcs70k"),
        ("\u0646\u0627\u0645\u0647\u200c\u0627\u06cc", "xn--mgba3gch31f060k"),
        ("\u0628\u064b\u200c\u064b\u0628", "xn--ngba8ha8704a"),
        ("a\u200db", ("C2",)),
        ("a\u200cb", ("C1",)),
        ("\u200c\u0628", ("B1", "C1")),
        ("\u0628\u200c", ("B3", "C1")),
        ("\u0628\u200c\u0627\u200c", ("B3", "C1")),
    ],
    ids=["ZWJ-after-virama", "ZWNJ-after-virama", "ZWNJ-persian-joining-context",
         "ZWNJ-context-through-transparent-marks", "ZWJ-without-virama", "ZWNJ-in-latin",
         "ZWNJ-at-label-start", "ZWNJ-at-label-end", "ZWNJ-after-right-joining-letter"],
)  # fmt: skip
def test_joiners(source: str, expected: str | tuple[str, ...]) -> None:
    """ZWJ/ZWNJ are "deviation" (kept by Nontransitional Processing) and CheckJoiners
    applies RFC 5892 Appendix A: after a virama, or ZWNJ between joining letters.
    """
    if isinstance(expected, str):
        assert domain_parser(source)[0] == expected
    else:
        with pytest.raises(IdnaError) as failure:
            to_ascii(source, be_strict=False)
        assert failure.value.codes == expected


@pytest.mark.parametrize(
    ("source", "codes"),
    [
        ("xn--0.\u00e4", ("P4",)),
        ("xn--99999999.\u00e4", ("P4",)),
        ("xn--a-\u00e4.example", ("P4",)),
        ("xn--abc-.\u00e4", ("P4",)),
        ("xn--.\u00e4", ("P4",)),
        ("xn--xn--a--gua.\u00e4", ("V4",)),
        ("xn--ssa.\u00e4", ("V6",)),
        ("xn--u-ccb.\u00e4", ("V1",)),
        ("xn--a.\u00e4", ("V7",)),
        ("xn--8i7caa.\u00e4", ("V7",)),
    ],
    ids=["truncated-punycode", "overflowing-punycode", "non-ascii-after-prefix",
         "decodes-to-pure-ascii", "only-the-prefix", "decodes-to-another-xn-label",
         "decodes-to-combining-mark", "decodes-to-non-nfc", "decodes-to-control",
         "decodes-to-mapped-fullwidth"],
)  # fmt: skip
def test_invalid_ace_labels(source: str, codes: tuple[str, ...]) -> None:
    """UTS #46 §4 step 4: "xn--" labels must hold valid Punycode for a non-ASCII,
    non-empty label, then pass the §4.1 criteria for Nontransitional Processing.
    """
    with pytest.raises(IdnaError) as failure:
        domain_parser(source)
    assert failure.value.codes == codes


@pytest.mark.parametrize(
    ("source", "strict_codes"),
    [
        ("xn--0", ("P4",)),
        ("xn--abc-", ("P4",)),
        ("xn--", ("P4", "A4_1", "A4_2")),
        ("xn--8i7caa", ("V7",)),
        ("XN--ZCA.EXAMPLE", ()),
    ],
    ids=["invalid-punycode", "decodes-to-pure-ascii", "only-the-prefix",
         "decodes-to-mapped-fullwidth", "uppercase-prefix"],
)  # fmt: skip
def test_ascii_input_is_only_lowercased(source: str, strict_codes: tuple[str, ...]) -> None:
    """URL Standard §3.3 step 5: ASCII input is lowercased whatever ToASCII says.

    The strict run's errors still come back, for the non-fatal validation error,
    and decide the outcome when the caller asks for strict parsing (step 3).
    """
    assert domain_parser(source) == (source.lower(), strict_codes)
    assert _codes(lambda: domain_parser(source, be_strict=True)) == strict_codes


def test_uppercase_ace_prefix_is_mapped_first() -> None:
    """UTS #46 §4 step 1 maps "XN--" to "xn--" before step 4 looks for the prefix."""
    assert domain_parser("XN--ZCA.\u00df") == ("xn--zca.xn--zca", ())
    assert to_unicode("XN--ZCA", be_strict=True) == ("\u00df", ())


@pytest.mark.parametrize(
    ("source", "codes"),
    [
        ("\u0301a.example", ("V6",)),
        ("a.\u0308b", ("V6",)),
        ("\u093fa.example", ("V6",)),
        ("\u20dd.example", ("V6",)),
    ],
    ids=["nonspacing-mark", "second-label", "spacing-mark", "enclosing-mark"],
)
def test_label_starting_with_combining_mark(source: str, codes: tuple[str, ...]) -> None:
    """UTS #46 §4.1 criterion 6: no label may begin with General_Category=Mark."""
    with pytest.raises(IdnaError) as failure:
        domain_parser(source)
    assert failure.value.codes == codes


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("\u05d0\u05d1", "xn--4dbc"),
        ("\u0627\u0661\u0662", "xn--mgb0jd"),
        ("\u05d0\u05b0", "xn--7cb7d"),
        ("a.\u05d0", "a.xn--4db"),
        ("\u05d0a", ("B2", "B3")),
        ("a\u05d0", ("B5", "B6")),
        ("0a.\u05d0", ("B1",)),
        ("\u05d01\u0661", ("B4",)),
        ("\u05d0-", ("B3",)),
        ("a-.\u05d0", ("B6",)),
        ("\u0627\u00e0", ("B2", "B3")),
    ],
    ids=["rtl-label", "arabic-letters-and-digits", "rtl-ending-in-nsm", "ltr-label-in-bidi-domain",
         "B2-B3-latin-in-rtl", "B5-B6-hebrew-in-ltr", "B1-digit-first-in-bidi-domain",
         "B4-european-and-arabic-digits", "B3-rtl-ending-in-hyphen", "B6-ltr-ending-in-hyphen",
         "B2-B3-arabic-then-latin"],
)  # fmt: skip
def test_bidi_rule(source: str, expected: str | tuple[str, ...]) -> None:
    """CheckBidi: in a Bidi domain name (some R, AL or AN character), every label
    must satisfy RFC 5893 §2. A label failing rule 1 is neither LTR nor RTL, so
    rules 2-6 do not apply to it.
    """
    if isinstance(expected, str):
        assert domain_parser(source)[0] == expected
    else:
        with pytest.raises(IdnaError) as failure:
            domain_parser(source)
        assert failure.value.codes == expected


def test_bidi_rule_only_applies_to_bidi_domain_names() -> None:
    """RFC 5893 §1.4: a domain with no R/AL/AN character is not checked at all."""
    assert domain_parser("0a.-b-.\u00e9")[0] == "0a.-b-.xn--9ca"


@pytest.mark.parametrize(
    ("source", "expected", "strict_codes"),
    [
        ("example.com.", "example.com.", ("A4_2",)),
        ("\u00e4.", "xn--4ca.", ("A4_2",)),
        ("a..b", "a..b", ("A4_2",)),
        (".", ".", ("A4_1", "A4_2")),
        ("..", "..", ("A4_2",)),
        ("\u00e4..\u00e4", "xn--4ca..xn--4ca", ("A4_2",)),
    ],
    ids=["trailing-dot", "trailing-dot-after-unicode", "empty-label", "only-a-dot",
         "only-dots", "empty-label-between-unicode-labels"],
)  # fmt: skip
def test_empty_labels(source: str, expected: str, strict_codes: tuple[str, ...]) -> None:
    """Empty labels and the trailing dot survive with VerifyDnsLength=false.

    UTS #46 §4.2 step 4: with VerifyDnsLength (the strict run) every label must be
    1-63 long, including the root label, so a trailing dot is a validation error.
    """
    assert domain_parser(source) == (expected, strict_codes)


@pytest.mark.parametrize(
    ("source", "strict_codes"),
    [
        ("-x.example", ("V3",)),
        ("x-.example", ("V3",)),
        ("ab--c.example", ("V2",)),
        ("a_b.example", ("U1",)),
        ("a" * 64 + ".example", ("A4_2",)),
        (".".join(["a" * 63] * 4), ("A4_1",)),
    ],
    ids=["leading-hyphen", "trailing-hyphen", "hyphens-3-and-4", "std3-underscore",
         "label-over-63", "name-over-253"],
)  # fmt: skip
def test_strict_only_rules(source: str, strict_codes: tuple[str, ...]) -> None:
    """CheckHyphens, UseSTD3ASCIIRules and VerifyDnsLength are on only in the strict run."""
    assert domain_parser(source) == (source, strict_codes)
    with pytest.raises(IdnaError) as failure:
        domain_parser(source, be_strict=True)
    assert failure.value.codes == strict_codes


@pytest.mark.parametrize(
    "source",
    ["a b.example", "a%b.example", "\u00e4%.example", "www\u00a0.example", "\u2a74.example",
     "\uff03.example", "a\x00b", "a\x7f.example"],
    ids=["space", "percent", "percent-after-mapping-input", "no-break-space-maps-to-space",
         "maps-to-colons", "fullwidth-number-sign", "nul", "delete"],
)  # fmt: skip
def test_forbidden_domain_code_points(source: str) -> None:
    """URL Standard §3.3 step 8: UTS #46 (UseSTD3ASCIIRules=false) allows these,
    but the domain parser rejects any forbidden domain code point in the result.
    """
    with pytest.raises(IdnaError) as failure:
        domain_parser(source)
    assert failure.value.codes == ("forbidden-domain-code-point",)
    assert "U1" in _codes(lambda: to_ascii(source, be_strict=True))


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("fa\u00df.de", "xn--fa-hia.de"),
        ("\u03b2\u03cc\u03bb\u03bf\u03c2.com", "xn--nxasmm1c.com"),
        ("\u1e9e.com", "xn--zca.com"),
        ("\uff25\uff38\uff21\uff2d\uff30\uff2c\uff25.com", "example.com"),
        ("a\u0308.com", "xn--4ca.com"),
        ("=\u0338", "xn--1ch"),
        ("\u2665.net", "xn--g6h.net"),
    ],
    ids=["deviation-sharp-s-kept", "deviation-final-sigma-kept", "capital-sharp-s-maps-to-sharp-s",
         "fullwidth-maps-to-ascii", "nfc-composes", "nfc-composes-not-equal",
         "symbols-are-allowed"],
)  # fmt: skip
def test_mapping_and_normalization(source: str, expected: str) -> None:
    """UTS #46 §4 steps 1-2 with Nontransitional Processing: deviations stay, then NFC."""
    assert domain_parser(source)[0] == expected


@pytest.mark.parametrize(
    "source",
    ["\ud800", "a\udfffb.example", "\u00e4\ud83d.example", "xn--zca.\udc00"],
    ids=["lone-high", "lone-low-in-ascii-label", "lone-high-after-unicode", "after-ace-label"],
)
def test_lone_surrogates(source: str) -> None:
    """Lone surrogates have status "disallowed" (V7) and cannot be Punycode-encoded
    (A3): IdnaError, never UnicodeError or another exception.
    """
    with pytest.raises(IdnaError) as failure:
        domain_parser(source)
    assert failure.value.codes == ("V7", "A3")
    assert domain_to_unicode(source) == source
    assert to_unicode(source, be_strict=False)[1] == ("V7",)


def test_punycode_length_limits() -> None:
    """ICU-13727 / whatwg/url#824: like ICU and Firefox's idna crate, Punycode is
    only attempted for labels up to 1000 code points (encode) or 2000 (decode).
    """
    longest = "\u00e4" * PUNYCODE_ENCODE_MAX_INPUT
    assert domain_parser(longest)[0].startswith("xn--")
    with pytest.raises(IdnaError) as too_long:
        domain_parser(longest + "\u00e4")
    assert too_long.value.codes == ("A3",)

    # "a" * k + "ß" encodes to "a" * k + "-" + a few digits: valid Punycode of
    # exactly the limit is decoded, one code point more is refused.
    def valid_punycode_of_length(length: int) -> str:
        return next(
            encoded
            for k in range(length - 8, length)
            if len(encoded := punycode_encode("a" * k + "\u00df")) == length
        )

    at_limit = valid_punycode_of_length(PUNYCODE_DECODE_MAX_INPUT)
    over_limit = valid_punycode_of_length(PUNYCODE_DECODE_MAX_INPUT + 1)
    assert punycode_decode(over_limit).endswith("\u00df")
    assert to_unicode("xn--" + at_limit, be_strict=False)[1] == ()
    assert to_unicode("xn--" + over_limit, be_strict=False)[1] == ("P4",)


HUGE = 1_000_000
HUGE_DOMAINS = {
    "ascii-one-label": "a" * HUGE,
    "ascii-many-labels": "ab." * (HUGE // 3),
    "unicode-one-label": "\u00e4" * HUGE,
    "unicode-repeated-labels": "\u00e4." * (HUGE // 2),
    "unicode-distinct-short-labels": ".".join(
        chr(0x4E00 + i // 150) + chr(0x4E00 + i % 150) for i in range(HUGE // 3)
    ),
    "unicode-distinct-long-labels": ".".join(
        "".join(chr(0x4E00 + (i * 7 + j) % 20000) for j in range(999)) for i in range(1000)
    ),
    "combining-marks": "a" + "\u0301" * HUGE,
    "rtl-with-marks": "\u05d0" + "\u05b0" * HUGE,
    "joiners": "\u0628" + ("\u064b" * 10 + "\u200c") * (HUGE // 11),
    "only-dots": "\u3002" * HUGE,
    "ace-labels": ("xn--" + "a" * 1990 + "-zca.") * (HUGE // 2000),
}


@pytest.mark.parametrize("source", HUGE_DOMAINS.values(), ids=HUGE_DOMAINS)
def test_million_character_domain(source: str) -> None:
    """A 1,000,000-code-point domain is processed in linear-ish time.

    Each shape targets a step that is quadratic when written naively: Punycode
    over long or many labels, canonical reordering, Bidi and ContextJ scans. A
    quadratic step would take hours here; the worst shape (a third of a million
    distinct labels) takes about 3 seconds per call on an idle laptop.
    """
    for call in (lambda: domain_parser(source), lambda: domain_to_unicode(source)):
        start = time.perf_counter()
        with contextlib.suppress(IdnaError):
            call()
        # Generous on purpose: a busy or slow machine must not flake, and a
        # quadratic step would still blow far past it (hours, not seconds).
        assert time.perf_counter() - start < 60.0


def test_domain_to_unicode() -> None:
    """URL Standard §3.3 domain to Unicode: the input comes back if any error was recorded."""
    assert domain_to_unicode("xn--zca.example") == "\u00df.example"
    assert domain_to_unicode("xn--8i7caa") == "xn--8i7caa"
    assert domain_to_unicode("xn--zca..example") == "\u00df..example"
    assert domain_to_unicode("-x.xn--zca") == "-x.\u00df"


def test_error_type_and_code_order() -> None:
    """IdnaError is a ValueError; codes follow IdnaTestV2.txt's order, without repeats."""
    with pytest.raises(ValueError) as failure:
        to_ascii("\u200c\u0628.\u0301\u200d", be_strict=False)
    assert isinstance(failure.value, IdnaError)
    assert failure.value.codes == ("B1", "C1", "C2", "V6")
    assert "B1, C1, C2, V6" in str(failure.value)


ANY_TEXT = st.text(st.characters(min_codepoint=0, max_codepoint=0x10FFFF), max_size=30)
DOMAIN_LIKE = st.lists(
    st.text(
        st.sampled_from(
            "aZ0-._%\u00df\u00e4\u0301\u0308\u05d0\u0627\u0661\u200c\u200d\u3002\uff0e"
            "\u094d\u0915\u00ad\u2a74\ud800"
        ),
        max_size=6,
    ),
    max_size=4,
).map(".".join)


@given(st.one_of(ANY_TEXT, DOMAIN_LIKE, DOMAIN_LIKE.map(lambda d: "xn--" + d)))
def test_only_idna_error_escapes(source: str) -> None:
    """Any str, lone surrogates included: success or IdnaError, nothing else."""
    for be_strict in (False, True):
        try:
            result, codes = domain_parser(source, be_strict=be_strict)
        except IdnaError as error:
            assert error.codes
        else:
            assert result.isascii()
            assert not FORBIDDEN_DOMAIN_CODE_POINT.search(result)
            assert codes == () or not be_strict
        try:
            ascii_result = to_ascii(source, be_strict=be_strict)
        except IdnaError:
            pass
        else:
            # UTS #46 §4: "The processing is idempotent".
            assert to_ascii(ascii_result, be_strict=be_strict) == ascii_result
        to_unicode(source, be_strict=be_strict)
    domain_to_unicode(source)


def test_ascii_fast_path_matches_mapping_table() -> None:
    """The ASCII shortcut in step 1 (lowercasing) is what the mapping table says."""
    for code_point in range(0x80):
        character = chr(code_point)
        assert to_unicode(character, be_strict=False)[0] == character.lower()
        assert to_unicode(character + "\u00e4", be_strict=False)[0] == character.lower() + "\u00e4"
