#!/usr/bin/env python3
"""Summarize a finished mutmut run as results/mutation.json.

    cd <checkout> && mutmut run            # Linux/macOS; see [tool.mutmut] in pyproject.toml
    python tools/mutation_report.py        # writes results/mutation.json

Mutation testing changes the code one small edit at a time and reruns the test
selection; a change that no test notices "survives". Every survivor (and every
mutant no selected test reaches, "no tests") must be explained by hand in
``tools/mutation_classification.json``, keyed by mutant name, as either

* ``equivalent``: no input can observe the change, or
* ``cosmetic``: the change only alters human-readable text (an error's
  ``detail``, an explain note, a ``repr`` or an exception message), never an
  error code, an index, a URL component, an exception type or a count.

A survivor that is neither is a gap in the tests and gets a test, not an entry.
So the report refuses to be written while any survivor is unclassified, while
the file classifies a mutant that no longer survives, or while the run is
incomplete. Only the standard library is used; mutmut is run as a program
(``mutmut results`` and ``mutmut show``).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

TOOLS = Path(__file__).resolve().parent
CLASSES = ("equivalent", "cosmetic")
_RESULT_LINE = re.compile(r"^\s*(\S+): (.+?)\s*$")


def run_mutmut(mutmut: str, *args: str) -> str:
    completed = subprocess.run([mutmut, *args], capture_output=True, text=True,
                               encoding="utf-8", check=True)
    return completed.stdout


def statuses(mutmut: str) -> dict[str, str]:
    """Mutant name -> status, for every mutant of the run (``mutmut results --all true``)."""
    found: dict[str, str] = {}
    for line in run_mutmut(mutmut, "results", "--all", "true").splitlines():
        match = _RESULT_LINE.match(line)
        if match:
            found[match.group(1)] = match.group(2)
    return found


def changed_lines(mutmut: str, name: str) -> list[str]:
    """The removed and added lines of ``mutmut show <name>``, without the diff headers."""
    return [line for line in run_mutmut(mutmut, "show", name).splitlines()
            if line[:1] in "+-" and not line.startswith(("+++", "---"))]


def mutmut_version(mutmut: str) -> str:
    return run_mutmut(mutmut, "--version").strip().rpartition(" ")[2]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--mutmut", default="mutmut", help="the mutmut executable")
    parser.add_argument("--project", type=Path, default=Path.cwd(),
                        help="directory the run was made in (default: current)")
    parser.add_argument("--classification", type=Path,
                        default=TOOLS / "mutation_classification.json")
    parser.add_argument("--output", type=Path,
                        default=TOOLS.parent / "results" / "mutation.json")
    options = parser.parse_args(argv)

    config = tomllib.loads((options.project / "pyproject.toml").read_text("utf-8"))
    settings = config["tool"]["mutmut"]
    classification: dict[str, dict[str, str]] = json.loads(
        options.classification.read_text("utf-8"))

    os.chdir(options.project)  # mutmut reads ./mutants
    status_by_name = statuses(options.mutmut)
    counts: dict[str, int] = {}
    for status in status_by_name.values():
        counts[status] = counts.get(status, 0) + 1
    remaining = sorted(name for name, status in status_by_name.items()
                       if status in ("survived", "no tests"))

    problems: list[str] = []
    if counts.get("not checked"):
        problems.append(f"{counts['not checked']} mutants were not checked: the run is incomplete")
    unclassified = [name for name in remaining if name not in classification]
    problems += [f"unclassified survivor: {name}" for name in unclassified]
    stale = sorted(set(classification) - set(remaining))
    problems += [f"classified but no longer surviving: {name}" for name in stale]
    for name in remaining:
        entry = classification.get(name)
        if entry is not None and (entry.get("class") not in CLASSES or not entry.get("reason")):
            problems.append(f"{name}: class must be one of {CLASSES} and reason non-empty")
    if problems:
        print("\n".join(problems), file=sys.stderr)
        print(f"refusing to write {options.output}: {len(problems)} problem(s)", file=sys.stderr)
        return 1

    killed, timeout = counts.get("killed", 0), counts.get("timeout", 0)
    survived, no_tests = counts.get("survived", 0), counts.get("no tests", 0)
    total = len(status_by_name)
    report: dict[str, Any] = {
        "tool": "mutmut",
        "mutmut_version": mutmut_version(options.mutmut),
        "date": datetime.datetime.now(datetime.UTC).date().isoformat(),
        "mutated_modules": settings["only_mutate"],
        "test_selection": settings["pytest_add_cli_args_test_selection"],
        "pytest_args": settings.get("pytest_add_cli_args", []),
        "totals": {"killed": killed, "timeout": timeout, "survived": survived,
                   "no_tests": no_tests, "total": total,
                   **{status.replace(" ", "_"): n for status, n in sorted(counts.items())
                      if status not in ("killed", "timeout", "survived", "no tests")}},
        "score_percent": round(100 * (killed + timeout) / (total - no_tests), 1),
        "score_formula": "(killed + timeout) / (total - no_tests)",
        "remaining_by_class": {cls: sum(1 for name in remaining
                                        if classification[name]["class"] == cls)
                               for cls in CLASSES},
        "remaining": [
            {"name": name, "status": status_by_name[name],
             "diff": changed_lines(options.mutmut, name),
             "class": classification[name]["class"],
             "reason": classification[name]["reason"]}
            for name in remaining
        ],
    }
    options.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8", newline="\n")
    print(f"wrote {options.output}: score {report['score_percent']}%, "
          f"{len(remaining)} remaining mutants, all classified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
