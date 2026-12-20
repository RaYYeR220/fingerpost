"""WPT setters_tests.json: every assignment browsers allow, with the standard's expected result.

Setters are where URL implementations drift the most: each one re-enters the
parser in the middle of the state machine ("state override"), and many inputs
are silently ignored rather than rejected. These cases pin that behaviour.
"""

from __future__ import annotations

import contextlib
from typing import Any

import pytest
from conftest import WPT_DIR, case_id

from fingerpost import URL, URLParseError


def _setter_cases() -> list[Any]:
    import json

    with open(WPT_DIR / "setters_tests.json", encoding="utf-8") as handle:
        data = json.load(handle)
    params = []
    for attribute, cases in data.items():
        if attribute == "comment":
            continue
        for index, case in enumerate(cases):
            label = case_id(index, case["new_value"], case["href"], width=60)
            params.append(pytest.param(attribute, case, id=f"{attribute}-{label}"))
    return params


@pytest.mark.parametrize(("attribute", "case"), _setter_cases())
def test_setter(attribute: str, case: dict[str, Any]) -> None:
    url = URL(case["href"])
    if attribute == "href":
        # The only setter that can throw; the corpus expects the URL unchanged then.
        with contextlib.suppress(URLParseError):
            url.href = case["new_value"]
    else:
        setattr(url, attribute, case["new_value"])
    for name, expected in case["expected"].items():
        assert getattr(url, name) == expected, name
