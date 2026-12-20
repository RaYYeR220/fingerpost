"""WPT host corpora run the way the browser harness runs them: through a whole URL.

``toascii.window.js`` and ``IdnaTestV2.window.js`` put each input into
``https://{input}/x`` and also assign it through the ``host`` and ``hostname``
setters. Going through the URL (not just the IDNA function) also exercises
percent-decoding, the forbidden-code-point check and the IPv4 detour.
"""

from __future__ import annotations

from typing import Any

import pytest
from conftest import case_id, load_wpt

from fingerpost import URL, URLParseError


def _params(name: str) -> list[Any]:
    return [pytest.param(case, id=case_id(i, case["input"]))
            for i, case in enumerate(load_wpt(name))]


def _check_via_constructor(case: dict[str, Any]) -> None:
    text, output = case["input"], case["output"]
    if output is None:
        with pytest.raises(URLParseError):
            URL(f"https://{text}/x")
        return
    url = URL(f"https://{text}/x")
    assert url.host == output
    assert url.hostname == output
    assert url.pathname == "/x"
    assert url.href == f"https://{output}/x"


@pytest.mark.parametrize("case", _params("toascii.json"))
def test_toascii_constructor(case: dict[str, Any]) -> None:
    _check_via_constructor(case)


@pytest.mark.parametrize("case", _params("toascii.json"))
@pytest.mark.parametrize("setter", ["host", "hostname"])
def test_toascii_setters(case: dict[str, Any], setter: str) -> None:
    url = URL("https://x/x")
    setattr(url, setter, case["input"])
    expected = case["output"] if case["output"] is not None else "x"
    assert url.hostname == expected


@pytest.mark.parametrize("case", [c for c in _params("IdnaTestV2.json")
                                  if c.values[0]["input"] != ""])
def test_idna_v2_through_url(case: dict[str, Any]) -> None:
    """The WPT harness skips the empty input, which cannot be put in a URL's host."""
    _check_via_constructor(case)


@pytest.mark.parametrize("case", _params("IdnaTestV2-removed.json"))
def test_idna_v2_removed_cases_still_fail(case: dict[str, Any]) -> None:
    _check_via_constructor(case)
