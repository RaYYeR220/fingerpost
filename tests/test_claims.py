"""Claims ledger: every claim in the docs must point at evidence that exists.

* Each row of EDGE_CASES.md names a test as ``path::function``; that function
  must exist in that file.
* Each number the README quotes from a measurement must equal the number in
  the ``results/*.json`` file that the measurement script wrote.

So the documentation cannot quietly promise more than the repository proves.
"""

from __future__ import annotations

import ast
import json
import re
from functools import cache
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TEST_REFERENCE = re.compile(r"`(tests/[\w/]+\.py)::(\w+)`")


@cache
def _functions(path: str) -> frozenset[str]:
    tree = ast.parse((ROOT / path).read_text(encoding="utf-8"))
    return frozenset(node.name for node in ast.walk(tree)
                     if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef))


def _edge_case_references() -> list[tuple[str, str]]:
    text = (ROOT / "EDGE_CASES.md").read_text(encoding="utf-8")
    return TEST_REFERENCE.findall(text)


def test_edge_case_table_is_not_empty() -> None:
    assert len(_edge_case_references()) >= 40


@pytest.mark.parametrize(("path", "function"), _edge_case_references(),
                         ids=[f"{p[len('tests/'):]}-{f}" for p, f in _edge_case_references()])
def test_every_edge_case_points_at_a_real_test(path: str, function: str) -> None:
    assert (ROOT / path).is_file(), path
    assert function in _functions(path), f"{function} not found in {path}"


def _readme() -> str:
    return (ROOT / "README.md").read_text(encoding="utf-8")


def _results(name: str) -> dict[str, object]:
    with open(ROOT / "results" / name, encoding="utf-8") as handle:
        data: dict[str, object] = json.load(handle)
    return data


def _fmt(n: int) -> str:
    return f"{n:,}"


def test_readme_differential_numbers_match_results() -> None:
    data = _results("differential.json")
    oracles = data["oracles"]
    assert isinstance(oracles, dict)
    readme = _readme()
    count = data["count"]
    assert isinstance(count, int)
    assert f"{_fmt(count)} generated" in readme
    assert oracles["ada"]["unexplained"] == 0
    assert oracles["ada"]["agree"] == count
    node = oracles["node"]
    for name, value in node["known_deviations"].items():
        assert f"`{name}` | {_fmt(value)}" in readme, name
    assert node["unexplained"] == 0


def test_readme_urllib_numbers_match_results() -> None:
    data = _results("urllib_gap-py3.14.json")
    readme = _readme()
    web = data["wpt_web_urls"]
    must_fail = data["wpt_must_fail"]
    assert isinstance(web, dict) and isinstance(must_fail, dict)
    different = web["counts"]["different-destination"] + web["counts"]["standard-only"]
    assert f"{different} of the {web['total']}" in readme
    assert f"{must_fail['counts']['urllib-only']} of the {must_fail['total']}" in readme
    assert f"Python {data['python']}" in readme


def test_readme_mutation_numbers_match_results() -> None:
    data = _results("mutation.json")
    totals = data["totals"]
    by_class = data["remaining_by_class"]
    assert isinstance(totals, dict) and isinstance(by_class, dict)
    assert set(by_class) <= {"equivalent", "cosmetic"}, "an unexplained surviving mutant"
    readme = _readme()
    assert f"{_fmt(totals['total'])} small edits" in readme
    assert f"**{data['score_percent']}%** caught" in readme
    remaining = sum(by_class.values())
    assert (f"the other {remaining} are all classified: {by_class['equivalent']} equivalent, "
            f"{by_class['cosmetic']} change only error-message wording") in readme
