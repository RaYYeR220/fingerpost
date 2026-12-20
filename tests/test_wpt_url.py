"""The URL Standard's own conformance corpus, run unmodified.

Every expected value here was written by the standard's editors and browser
engineers, not by us: ``tests/wpt/*.json`` are byte-for-byte copies of
web-platform-tests at commit db49fbe8 (see tests/wpt/README.md). A case passes
only if every getter matches, so one wrong percent-escape fails the case.
"""

from __future__ import annotations

from typing import Any

import pytest
from conftest import COMPONENTS, load_wpt, wpt_params

from fingerpost import URL, URLParseError


def _check(case: dict[str, Any]) -> None:
    text, base = case["input"], case.get("base")
    if case.get("failure"):
        with pytest.raises(URLParseError):
            URL(text, base)
        # The standard's failure is also what can_parse() and URL.parse() report.
        assert not URL.can_parse(text, base)
        assert URL.parse(text, base) is None
        return
    url = URL(text, base)
    got = {name: getattr(url, name) for name in COMPONENTS}
    want = {name: case[name] for name in COMPONENTS}
    assert got == want
    if "origin" in case:
        assert url.origin == case["origin"]
    assert URL.can_parse(text, base)


@pytest.mark.parametrize("case", wpt_params("urltestdata.json"))
def test_urltestdata(case: dict[str, Any]) -> None:
    _check(case)


@pytest.mark.parametrize("case", wpt_params("urltestdata-javascript-only.json"))
def test_urltestdata_lone_surrogates(case: dict[str, Any]) -> None:
    """JavaScript strings can hold lone surrogates; so can Python's ``str``.

    Both must become U+FFFD before parsing (USVString conversion), never a
    UnicodeEncodeError.
    """
    _check(case)


def test_corpus_is_the_pinned_size() -> None:
    """Guards against a silently truncated or replaced corpus file."""
    cases = load_wpt("urltestdata.json")
    assert len(cases) == 987
    assert sum(1 for case in cases if case.get("failure")) == 305


_VALID = [case for case in wpt_params("urltestdata.json") if not case.values[0].get("failure")]


@pytest.mark.parametrize("case", _VALID)
def test_reparsing_href_is_a_fixed_point(case: dict[str, Any]) -> None:
    """Serialize, parse again: the standard promises the same URL comes back (§4)."""
    url = URL(case["input"], case.get("base"))
    again = URL(url.href)
    assert again.href == url.href
    assert again.components() == url.components()
