"""Where Node.js 24.13 disagrees with the URL Standard, and why we follow the standard.

The differential run against Node's built-in URL (ada 3.3.0) produced four
classes of disagreement. Each one is pinned here by its smallest reproducer,
with the step of the standard that decides it. For every reproducer, ada 4.1
(the current release, used as our primary oracle) gives the same answer as
Fingerpost, which is how we know these are fixed bugs on Node's side.
"""

from __future__ import annotations

import pytest
from differential import ada_available, run_ada

from fingerpost import URL, URLParseError

REPRODUCERS = [
    pytest.param("a#", "about:blank", None, id="opaque-base-with-hash"),
    pytest.param("x?#", "mailto:x@example.org", None, id="opaque-base-with-query-and-hash"),
    pytest.param("file:///a:b/../x", None, "file:///x", id="drive-letter-prefix"),
    pytest.param("file:///a:bc/%2e%2e/x", None, "file:///x", id="drive-letter-prefix-encoded"),
    pytest.param("http://\u0660\u0661\u0662/", None, None, id="bidi-rule"),
    pytest.param("http://xn--a.example/", None, "http://xn--a.example/", id="ascii-xn--label"),
    pytest.param("wss://xn--xn--fa-hia.example/", None, "wss://xn--xn--fa-hia.example/",
                 id="valid-idn-that-decodes-to-xn--"),
]


@pytest.mark.parametrize(("text", "base", "href"), REPRODUCERS)
def test_fingerpost_follows_the_standard(text: str, base: str | None, href: str | None) -> None:
    if href is None:
        with pytest.raises(URLParseError):
            URL(text, base)
    else:
        assert URL(text, base).href == href


@pytest.mark.skipif(not ada_available(), reason="ada-url is not installed")
@pytest.mark.parametrize(("text", "base", "href"), REPRODUCERS)
def test_current_ada_agrees(text: str, base: str | None, href: str | None) -> None:
    (result,) = run_ada([(text, base)])
    if href is None:
        assert result == {"failure": True}
    else:
        assert result["href"] == href


def test_opaque_base_only_accepts_a_fragment() -> None:
    """No scheme state: with an opaque-path base, only input starting with '#' resolves.

    "If base is null, or base has an opaque path and c is not U+0023 (#),
    missing-scheme-non-relative-URL validation error, return failure."
    The check looks at the FIRST code point, so a '#' later on does not help.
    """
    assert URL("#frag", "about:blank").href == "about:blank#frag"
    with pytest.raises(URLParseError) as raised:
        URL("a#frag", "about:blank")
    assert raised.value.code == "missing-scheme-non-relative-URL"


def test_drive_letter_is_exactly_two_code_points() -> None:
    """Shorten a path: a lone *normalized Windows drive letter* ('c:') survives '..'.

    'a:b' is three code points, so it is an ordinary segment and '..' removes it.
    """
    assert URL("file:///c:/../x").href == "file:///c:/x"
    assert URL("file:///a:b/../x").href == "file:///x"


def test_bidi_rule_applies_to_hosts() -> None:
    """UTS #46 CheckBidi is true in the URL Standard: a label of only Arabic-Indic
    digits (Bidi class AN) is an RTL label whose first character is not L, R or AL,
    which violates RFC 5893 rule 1."""
    with pytest.raises(URLParseError) as raised:
        URL("http://\u0660\u0661\u0662/")
    assert "B1" in raised.value.detail.split()
