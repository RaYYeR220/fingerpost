#!/usr/bin/env python3
"""Long differential run: Fingerpost versus ada 4.1 and Node.js on generated hostile input.

    python tools/differential.py                 # 1,000,000 inputs, seed 2026
    python tools/differential.py --count 50000   # quicker

Writes results/differential.json, which the README quotes. Run it with the
test environment's interpreter (.venv-test), where the ada-url wheel is
installed; the Node.js oracle is used when ``node`` is on PATH.
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

from differential import ada_available, compare, node_binary, node_version  # noqa: E402
from urlfuzz import generate  # noqa: E402

CHUNK = 50_000


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--count", type=int, default=1_000_000)
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()
    if not ada_available():
        print("ada-url is not installed; run this with .venv-test's python", file=sys.stderr)
        return 2
    oracles = ["ada"] + (["node"] if node_binary() else [])
    totals: dict[str, dict[str, object]] = {}
    started = time.perf_counter()
    for oracle in oracles:
        agree = both_failed = unexplained = 0
        known: dict[str, int] = {}
        known_examples: dict[str, list[object]] = {}
        unexplained_examples: list[object] = []
        pairs_all = generate(args.seed, args.count)
        done = 0
        while done < args.count:
            chunk = [next(pairs_all) for _ in range(min(CHUNK, args.count - done))]
            report = compare(chunk, oracle=oracle)
            agree += report.agree
            both_failed += report.both_failed
            unexplained += len(report.unexplained)
            unexplained_examples.extend(report.unexplained[: 20 - len(unexplained_examples)])
            for name, entries in report.known.items():
                known[name] = known.get(name, 0) + len(entries)
                known_examples.setdefault(name, []).extend(entries[:2])
            done += len(chunk)
            print(f"{oracle}: {done:,}/{args.count:,}  unexplained={unexplained}", flush=True)
        totals[oracle] = {
            "agree": agree, "agree_both_failed": both_failed, "unexplained": unexplained,
            "known_deviations": known,
            "known_examples": {k: v[:2] for k, v in known_examples.items()},
            "unexplained_examples": unexplained_examples,
        }
    result = {
        "count": args.count, "seed": args.seed, "python": platform.python_version(),
        "ada_url": _version("ada-url"),
        "node": node_version(),
        "seconds": round(time.perf_counter() - started, 1),
        "oracles": totals,
    }
    out = ROOT / "results" / "differential.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    print(f"wrote {out.relative_to(ROOT)}")
    return 0 if all(t["unexplained"] == 0 for t in totals.values()) else 1


def _version(package: str) -> str:
    from importlib.metadata import version

    return version(package)


if __name__ == "__main__":
    sys.exit(main())
