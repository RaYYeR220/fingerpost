#!/usr/bin/env python3
"""Measure where Python's urllib.parse and the URL Standard disagree about a request's target.

    python tools/urllib_gap.py            # writes results/urllib_gap-py<major.minor>.json

Two corpora:

* the URL Standard's own conformance corpus (tests/wpt/urltestdata.json), so
  every "correct" answer is the standard's, not ours;
* 100,000 generated hostile inputs (tests/urlfuzz.py, seed 2026).

For each input, both parsers are asked for the scheme, host and port the
request would go to (see fingerpost/_diff.py for the classification). The
numbers depend on the Python version, because urllib.parse has been patched
several times; the file name records which interpreter produced them.
"""

from __future__ import annotations

import collections
import json
import platform
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

from urlfuzz import generate  # noqa: E402

from fingerpost._diff import VERDICTS, compare  # noqa: E402

NETWORK_SCHEMES = ("http:", "https:", "ws:", "wss:", "ftp:")
EXAMPLES_PER_VERDICT = 5


def summarize(pairs: list[tuple[str, str | None]]) -> dict[str, Any]:
    counts: collections.Counter[str] = collections.Counter()
    examples: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for text, base in pairs:
        result = compare(text, base)
        counts[result.verdict] += 1
        if len(examples[result.verdict]) < EXAMPLES_PER_VERDICT:
            examples[result.verdict].append({
                "input": text, "base": base,
                "standard": f"{result.standard.scheme}://{result.standard.host}:"
                            f"{result.standard.port}" if result.standard.ok
                            else f"failure ({result.standard.error})",
                "urllib": f"{result.urllib.scheme}://{result.urllib.host}:{result.urllib.port}"
                          if result.urllib.ok else f"error ({result.urllib.error})",
            })
    return {"total": len(pairs), "counts": {v: counts.get(v, 0) for v in VERDICTS},
            "examples": {v: examples[v] for v in VERDICTS if examples[v]}}


def main() -> int:
    with open(ROOT / "tests" / "wpt" / "urltestdata.json", encoding="utf-8") as handle:
        cases = [c for c in json.load(handle) if isinstance(c, dict)]
    web_valid = [(c["input"], c.get("base")) for c in cases
                 if not c.get("failure") and c["protocol"] in NETWORK_SCHEMES]
    must_fail = [(c["input"], c.get("base")) for c in cases if c.get("failure")]
    report = {
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "wpt_web_urls": summarize(web_valid),
        "wpt_must_fail": summarize(must_fail),
        "generated_100k_seed_2026": summarize(list(generate(2026, 100_000))),
    }
    version = ".".join(platform.python_version_tuple()[:2])
    out = ROOT / "results" / f"urllib_gap-py{version}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    web = report["wpt_web_urls"]["counts"]
    fail = report["wpt_must_fail"]["counts"]
    print(f"Python {report['python']}: on {report['wpt_web_urls']['total']} valid web URLs "
          f"from the standard's corpus, urllib.parse targets a different destination for "
          f"{web['different-destination'] + web['standard-only']} and spells the same host "
          f"differently for {web['same-destination']}; of {report['wpt_must_fail']['total']} "
          f"inputs the standard rejects, urllib.parse returns a host for {fail['urllib-only']}.")
    print(f"wrote {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
