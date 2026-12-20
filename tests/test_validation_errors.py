"""Every validation error the URL Standard names, triggered on purpose.

For each of the 31 named errors there is at least one input that produces it,
and the test pins three things:

* the error's name is the standard's name,
* whether parsing fails (fatal) or carries on (repaired, recorded),
* the index in the ORIGINAL input string where the parser detected it.

``test_every_named_error_is_covered`` fails if the standard's list and this
table ever drift apart, so a new error in a future revision cannot go untested.
"""

from __future__ import annotations

from typing import NamedTuple

import pytest
from conftest import safe_id

from fingerpost import ERRORS, URL, StrictModeError, URLParseError, parse


class Case(NamedTuple):
    code: str
    input: str
    position: int
    fatal: bool
    base: str | None = None
    why: str = ""


# Positions are indexes into ``input``; the comment on the right of a case
# names the character they point at.
CASES = [
    Case("domain-to-ASCII", "https://xn--a.example/", 8, False,
         why="'xn--a' is not valid Punycode; browsers still accept ASCII hosts"),
    Case("domain-to-ASCII", "https://\u00ad/", 8, True,
         why="a lone soft hyphen maps to nothing: the host becomes empty"),
    Case("domain-to-ASCII", "https://a\u200db.example/", 8, True,
         why="ZERO WIDTH JOINER outside a joining context (UTS #46 ContextJ)"),
    Case("domain-percent-encoded", "https://exa%2Dmple.org/", 11, False,
         why="the first percent-encoded byte, %2D, decoded to '-' before IDNA"),
    Case("host-invalid-code-point", "foo://exa[mple.org/", 9, True,
         why="'[' inside an opaque host"),
    Case("host-invalid-code-point", "foo://a b/", 7, True, why="space in an opaque host"),
    Case("IPv4-empty-part", "https://127.0.0.1./", 17, False, why="the trailing '.'"),
    Case("IPv4-too-few-parts", "https://1.2.3/", 8, False, why="becomes 1.2.0.3"),
    Case("IPv4-too-many-parts", "https://1.2.3.4.5/", 8, True),
    Case("IPv4-non-numeric-part", "https://test.42/", 8, True,
         why="ends in a number, so every part must be numeric"),
    Case("IPv4-non-decimal-part", "https://0x7f.1/", 8, False, why="hex part '0x7f'"),
    Case("IPv4-non-decimal-part", "https://010.0.0.1/", 8, False, why="octal part '010'"),
    Case("IPv4-out-of-range-part", "https://1.256/", 10, False,
         why="the part '256'; a last part may span the remaining bytes: 1.256 is 1.0.1.0"),
    Case("IPv4-out-of-range-part", "https://1.256.1.1/", 10, True,
         why="the part '256'; a part before the last over 255 is fatal"),
    Case("IPv4-out-of-range-part", "https://4294967296/", 8, True, why="2**32"),
    Case("IPv4-non-ASCII-input", "https://\uff11\uff12\uff17.0.0.1/", 8, False,
         why="fullwidth digits map to ASCII, then parse as IPv4"),
    Case("IPv6-unclosed", "https://[::1/", 8, True),
    Case("IPv6-invalid-compression", "https://[:1]/", 9, True, why="the lone leading ':'"),
    Case("IPv6-too-many-pieces", "https://[1:2:3:4:5:6:7:8:9]/", 25, True, why="the ninth piece"),
    Case("IPv6-multiple-compression", "https://[1::1::1]/", 14, True,
         why="the second colon of the second '::', where a second compression starts"),
    Case("IPv6-invalid-code-point", "https://[::1g]/", 12, True, why="'g'"),
    Case("IPv6-invalid-code-point", "https://[1:2:3:4:5:6:7:]/", 23, True,
         why="input ends right after ':'"),
    Case("IPv6-too-few-pieces", "https://[1:2:3]/", 14, True, why="end of the address"),
    Case("IPv6-piece-leading-zero", "https://[::01]/", 11, False, why="the piece '01'"),
    Case("IPv4-in-IPv6-too-many-pieces", "https://[1:1:1:1:1:1:1:127.0.0.1]/", 23, True),
    Case("IPv4-in-IPv6-invalid-code-point", "https://[ffff::127.0.0.01]/", 24, True,
         why="'01': a leading zero would be ambiguous"),
    Case("IPv4-in-IPv6-invalid-code-point", "https://[ffff::.0.0.1]/", 15, True,
         why="'.' with no digits before it"),
    Case("IPv4-in-IPv6-out-of-range-part", "https://[ffff::127.0.0.4000]/", 25, True,
         why="the digit that takes the part past 255 ('400')"),
    Case("IPv4-in-IPv6-too-few-parts", "https://[ffff::127.0.0]/", 22, True),
    Case("invalid-URL-unit", "https://example.org/a>b", 21, False, why="'>' in the path"),
    Case("invalid-URL-unit", "https://example.org/%zz", 20, False,
         why="'%' without two hex digits"),
    Case("invalid-URL-unit", "  https://example.org/", 0, False, why="leading spaces"),
    Case("invalid-URL-unit", "ht\ttps://example.org/", 2, False, why="the tab"),
    Case("invalid-URL-unit", "https://example.org/?q=\u0000", 23, False, why="NUL in the query"),
    Case("special-scheme-missing-following-solidus", "https:example.org", 6, False,
         why="the 'e' where '//' should be"),
    Case("missing-scheme-non-relative-URL", "//example", 0, True),
    Case("missing-scheme-non-relative-URL", "foo", 0, True, base="mailto:x@example.org",
         why="a base with an opaque path only takes '#fragment'"),
    Case("invalid-reverse-solidus", "https://example.org\\path", 19, False),
    Case("invalid-credentials", "https://user@example.org/", 12, False, why="the '@'"),
    Case("host-missing", "https://:443/", 8, True, why="nothing before ':'"),
    Case("host-missing", "https://user@/", 13, True, why="nothing after '@'"),
    Case("port-out-of-range", "https://example.org:65536/", 20, True),
    Case("port-invalid", "https://example.org:7z/", 21, True, why="'z'"),
    Case("file-invalid-Windows-drive-letter", "C|/demo", 0, False, base="file:///x/y"),
    Case("file-invalid-Windows-drive-letter-host", "file://C|/demo", 7, False),
]


def _ids(case: Case) -> str:
    return f"{case.code}-{safe_id(case.input)}"


@pytest.mark.parametrize("case", CASES, ids=_ids)
def test_named_error(case: Case) -> None:
    if case.fatal:
        with pytest.raises(URLParseError) as raised:
            URL(case.input, case.base)
        error = raised.value
        assert error.code == case.code
        assert error.position == case.position
        assert ERRORS[case.code].can_fail, "the standard says this error never fails"
    else:
        url = URL(case.input, case.base)
        found = [(e.code, e.position) for e in url.validation_errors]
        assert (case.code, case.position) in found, found
        assert not url.is_valid


@pytest.mark.parametrize("case", [c for c in CASES if not c.fatal], ids=_ids)
def test_strict_mode_rejects_what_browsers_repair(case: Case) -> None:
    """``parse(strict=True)`` turns every repaired input into an exception."""
    with pytest.raises(StrictModeError) as raised:
        parse(case.input, case.base, strict=True)
    assert raised.value.code == URL(case.input, case.base).validation_errors[0].code


def test_every_named_error_is_covered() -> None:
    assert {case.code for case in CASES} == set(ERRORS)


def test_error_table_matches_the_standard() -> None:
    """31 names, as listed in the standard's validation error table."""
    assert len(ERRORS) == 31
    for info in ERRORS.values():
        assert info.spec_link.startswith("https://url.spec.whatwg.org/#")


def test_valid_url_string_has_no_errors() -> None:
    url = URL("https://example.org/path?query=1#fragment")
    assert url.validation_errors == ()
    assert url.is_valid
    assert parse("https://example.org/", strict=True).href == "https://example.org/"


def test_error_message_points_at_the_character() -> None:
    with pytest.raises(URLParseError) as raised:
        URL("https://example.org:7z/")
    lines = str(raised.value).splitlines()
    assert lines[0].startswith("invalid URL: port-invalid")
    snippet, caret = lines[1].strip(), lines[2]
    assert snippet[caret.index("^") - 2] == "z"


def test_failure_lists_errors_seen_before_it() -> None:
    with pytest.raises(URLParseError) as raised:
        URL("https://user@exa mple.org/")
    codes = [e.code for e in raised.value.errors]
    assert codes[0] == "invalid-credentials"
    assert codes[-1] == raised.value.code == "domain-to-ASCII"
