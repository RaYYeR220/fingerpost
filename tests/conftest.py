"""Shared helpers for the test suite."""

from __future__ import annotations

import json
import re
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


_UNSAFE_ID = re.compile(r"[^A-Za-z0-9._-]+")


def safe_id(text: str, width: int = 60) -> str:
    """A pytest id made only of [A-Za-z0-9._-].

    URL test inputs are full of '::', brackets, quotes and non-ASCII, which
    pytest cannot select back by node id (``pytest 'file.py::test[...]'``).
    Keeping ids plain means any single case can be re-run from the command line.
    """
    slug = _UNSAFE_ID.sub("_", text.encode("unicode_escape").decode("ascii")).strip("_")
    return slug[:width] or "empty"


def case_id(index: int, text: str, base: str | None = None, width: int = 60) -> str:
    """A selectable pytest id: the case number plus a sanitized form of the input."""
    shown = text if base is None else f"{text} @ {base}"
    return f"{index:04d}-{safe_id(shown, width)}"


def wpt_params(name: str) -> list[Any]:
    return [pytest.param(case, id=case_id(i, case["input"], case.get("base")))
            for i, case in enumerate(load_wpt(name))]
