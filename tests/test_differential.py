"""Differential tests: the same hostile inputs through Fingerpost and an independent parser.

The default run compares 30,000 generated inputs plus the whole WPT corpus.
``FINGERPOST_DIFF_COUNT`` changes the generated count; ``tools/differential.py``
runs a million and writes the numbers the README quotes.
"""

from __future__ import annotations

import json
import os

import pytest
from conftest import load_wpt
from differential import Report, ada_available, compare, node_binary
from urlfuzz import generate

COUNT = int(os.environ.get("FINGERPOST_DIFF_COUNT", "30000"))
SEEDS = (11, 12, 13)

needs_ada = pytest.mark.skipif(not ada_available(), reason="ada-url is not installed")
needs_node = pytest.mark.skipif(node_binary() is None,
                                reason="Node.js not found on PATH; the Node oracle is optional")


def _show(report: Report) -> str:
    return "\n".join(json.dumps(e, ensure_ascii=True) for e in report.unexplained[:10])


@needs_ada
@pytest.mark.parametrize("seed", SEEDS)
def test_generated_inputs_match_ada_exactly(seed: int) -> None:
    report = compare(generate(seed, COUNT // len(SEEDS)), oracle="ada")
    assert report.unexplained == [], _show(report)
    assert report.agree == report.total


@needs_ada
def test_wpt_corpus_matches_ada_exactly() -> None:
    cases = load_wpt("urltestdata.json")
    report = compare(((c["input"], c.get("base")) for c in cases), oracle="ada")
    assert report.unexplained == [], _show(report)


@needs_node
@pytest.mark.parametrize("seed", SEEDS)
def test_generated_inputs_match_node_up_to_its_known_deviations(seed: int) -> None:
    report = compare(generate(seed, COUNT // len(SEEDS)), oracle="node")
    assert report.unexplained == [], _show(report)


@needs_node
def test_wpt_corpus_matches_node_up_to_its_known_deviations() -> None:
    """Node 24.13 fails 8 corpus cases, all of the 'ascii-xn--label' class."""
    cases = load_wpt("urltestdata.json")
    report = compare(((c["input"], c.get("base")) for c in cases), oracle="node")
    assert report.unexplained == [], _show(report)
    assert set(report.known) <= {"ascii-xn--label"}
