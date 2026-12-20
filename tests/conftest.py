"""Shared helpers for the test suite."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

WPT_DIR = Path(__file__).parent / "wpt"

# The getters the web-platform-tests compare, in the order they list them.
COMPONENTS = ("href", "protocol", "username", "password", "host", "hostname", "port",
              "pathname", "search", "hash")


def load_wpt(name: str) -> list[Any]:
    """Load a vendored WPT data file, dropping its comment strings."""
    with open(WPT_DIR / name, encoding="utf-8") as handle:
        data = json.load(handle)
    return [entry for entry in data if not isinstance(entry, str)]


def case_id(index: int, text: str, base: str | None = None, width: int = 70) -> str:
    """A readable pytest id: the case number plus a printable form of the input."""
    shown = text.encode("unicode_escape").decode("ascii")
    if base is not None:
        shown += "  @ " + base.encode("unicode_escape").decode("ascii")
    if len(shown) > width:
        shown = shown[: width - 3] + "..."
    return f"{index:04d} {shown}"


def wpt_params(name: str) -> list[Any]:
    return [pytest.param(case, id=case_id(i, case["input"], case.get("base")))
            for i, case in enumerate(load_wpt(name))]
