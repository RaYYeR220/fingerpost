#!/usr/bin/env python3
"""Run the whole Fingerpost test suite with one command.

    python run_tests.py            # everything
    python run_tests.py -k idna    # extra arguments go straight to pytest

The library has no runtime dependencies, but the tests use pytest and
Hypothesis. Rather than asking a reviewer to install those globally, this
script keeps them in a private virtual environment (``.venv-test``) pinned by
``requirements-test.txt``, creates it on first use, and reuses it afterwards.
``requirements-oracle.txt`` adds ada-url, an independent URL parser used as a
differential oracle; it is installed if a wheel exists for this Python, and
its tests are skipped (with a message) if not. Only the standard library is
needed to run this file.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV_DIR = ROOT / ".venv-test"
REQUIREMENTS = ROOT / "requirements-test.txt"
OPTIONAL_REQUIREMENTS = ROOT / "requirements-oracle.txt"
# The requirements hash is stored inside the venv so an edited pin list
# triggers a reinstall instead of silently testing with stale packages.
STAMP = VENV_DIR / ".requirements.sha256"
MIN_PYTHON = (3, 11)


def venv_python() -> Path:
    if os.name == "nt":
        return VENV_DIR / "Scripts" / "python.exe"
    return VENV_DIR / "bin" / "python"


def requirements_digest() -> str:
    digest = hashlib.sha256(REQUIREMENTS.read_bytes())
    digest.update(OPTIONAL_REQUIREMENTS.read_bytes())
    return digest.hexdigest()


def ensure_test_environment() -> Path:
    python = venv_python()
    wanted = requirements_digest()
    if python.exists() and STAMP.exists() and STAMP.read_text().strip() == wanted:
        return python
    if not python.exists():
        print(f"[run_tests] creating test environment in {VENV_DIR.name}/ ...", flush=True)
        venv.EnvBuilder(with_pip=True, clear=True).create(VENV_DIR)
    print("[run_tests] installing pinned test dependencies ...", flush=True)
    pip = [str(python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check"]
    subprocess.run([*pip, "-r", str(REQUIREMENTS)], check=True)
    optional = subprocess.run([*pip, "--only-binary", ":all:", "-r", str(OPTIONAL_REQUIREMENTS)])
    if optional.returncode != 0:
        print("[run_tests] ada-url has no wheel for this Python; the ada differential tests "
              "will be skipped.", flush=True)
    STAMP.write_text(wanted)
    return python


def main(argv: list[str]) -> int:
    if sys.version_info < MIN_PYTHON:
        found = ".".join(map(str, sys.version_info[:3]))
        print(f"[run_tests] Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+ is required, found {found}.",
              file=sys.stderr)
        return 2
    try:
        python = ensure_test_environment()
    except subprocess.CalledProcessError as exc:
        print(f"[run_tests] could not install test dependencies (exit {exc.returncode}).\n"
              "            If you are offline, install pytest and hypothesis yourself and run\n"
              "            `python -m pytest` from this directory.", file=sys.stderr)
        return exc.returncode or 1
    env = dict(os.environ)
    # Tests must see the source tree, never an older installed copy.
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(ROOT / "src"), env.get("PYTHONPATH")]))
    env.setdefault("PYTHONIOENCODING", "utf-8")
    return subprocess.call([str(python), "-m", "pytest", *argv], cwd=ROOT, env=env)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
