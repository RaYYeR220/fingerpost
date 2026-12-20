"""The examples in the documentation are executed, so they cannot go stale."""

from __future__ import annotations

import doctest
import re
from pathlib import Path

import pytest

import fingerpost
from fingerpost import _url

ROOT = Path(__file__).resolve().parent.parent
PYTHON_BLOCK = re.compile(r"```python\n(.*?)```", re.S)


@pytest.mark.parametrize("module", [fingerpost, _url], ids=lambda m: m.__name__)
def test_module_docstring_examples(module: object) -> None:
    failures, tried = doctest.testmod(module, verbose=False)  # type: ignore[arg-type]
    assert tried > 0
    assert failures == 0


def test_readme_python_examples() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    blocks = [b for b in PYTHON_BLOCK.findall(readme) if ">>>" in b]
    assert blocks, "README has no runnable examples"
    parser, runner = doctest.DocTestParser(), doctest.DocTestRunner(verbose=False)
    for number, block in enumerate(blocks):
        test = parser.get_doctest(block, {}, f"README block {number}", "README.md", 0)
        runner.run(test)
    assert runner.failures == 0
