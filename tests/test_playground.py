"""The browser playground loads the package file by file; this keeps its list honest.

``playground/worker.js`` fetches every name in ``playground/modules.json`` and
writes it into Pyodide's file system before importing ``fingerpost``. A module
added to ``src/fingerpost`` but missing from that list would only fail in the
browser, at import time, in front of whoever opened the page. These tests turn
that into an ordinary test failure.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAYGROUND = ROOT / "playground"
PACKAGE = ROOT / "src" / "fingerpost"


def _listed_modules() -> list[str]:
    names = json.loads((PLAYGROUND / "modules.json").read_text(encoding="utf-8"))
    assert isinstance(names, list)
    assert all(isinstance(name, str) for name in names)
    return names


def test_module_list_matches_the_package() -> None:
    listed = _listed_modules()
    on_disk = sorted(path.name for path in PACKAGE.glob("*.py"))
    assert sorted(listed) == on_disk, (
        "playground/modules.json is out of date; it must name every *.py file in "
        "src/fingerpost so the browser page can import the package"
    )


def test_module_list_has_no_duplicates_or_paths() -> None:
    listed = _listed_modules()
    assert len(listed) == len(set(listed))
    assert all("/" not in name and "\\" not in name for name in listed)


def test_worker_pins_one_pyodide_version() -> None:
    """The loader URL and the indexURL must name the same release."""
    source = (PLAYGROUND / "worker.js").read_text(encoding="utf-8")
    versions = set(re.findall(r"cdn\.jsdelivr\.net/pyodide/v([\w.]+)/full/", source))
    assert len(versions) == 1, versions
