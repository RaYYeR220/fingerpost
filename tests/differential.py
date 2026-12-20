"""Differential testing: Fingerpost versus independent production URL parsers.

Two oracles, both implementations of the same standard written by other people:

``ada``
    ada 4.1 (the C++ parser Node.js ships), called in-process through the
    pinned ``ada-url`` wheel. This is the primary oracle and needs nothing
    beyond the test dependencies. The suite requires ZERO disagreements.

``node``
    Whatever ``node`` is on PATH, through ``oracle/node_url.mjs``. Node 24.13
    bundles the older ada 3.3.0, and on hostile input it disagrees with the
    standard in four well-defined ways, every one of which ada 4.1 fixed. They
    are classified below by precise predicates, pinned by reproducer tests in
    ``test_oracle_deviations.py``; anything outside them fails the suite.

Every disagreement is a bug in one of the two parsers. The classification is
how we know it is not ours: for each class, the standard's text, the WPT
corpus, and the newer ada all agree with Fingerpost.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fingerpost import URL, URLParseError
from fingerpost._percent import to_scalar_values

ORACLE_SCRIPT = Path(__file__).parent / "oracle" / "node_url.mjs"
GETTERS = ("href", "origin", "protocol", "username", "password", "host", "hostname", "port",
           "pathname", "search", "hash")

Pair = tuple[str, str | None]
Result = dict[str, Any]


# ------------------------------------------------------------------ oracles


def ada_available() -> bool:
    try:
        import ada_url  # noqa: F401
    except ImportError:
        return False
    return True


def run_ada(pairs: list[Pair]) -> list[Result]:
    from ada_url import URL as AdaURL

    results: list[Result] = []
    for text, base in pairs:
        # Browsers convert to a scalar value string (USVString) before parsing;
        # the binding encodes to UTF-8 and would raise on a lone surrogate.
        text = to_scalar_values(text)
        try:
            url = AdaURL(text, to_scalar_values(base)) if base is not None else AdaURL(text)
            results.append({name: getattr(url, name) for name in GETTERS})
        except ValueError:
            results.append({"failure": True})
    return results


def node_binary() -> str | None:
    return shutil.which("node")


def run_node(pairs: list[Pair]) -> list[Result]:
    node = node_binary()
    if node is None:
        raise RuntimeError("node is not on PATH")
    # ensure_ascii=True escapes lone surrogates as \udXXX, which JSON.parse
    # turns back into the same lone surrogates on the JavaScript side.
    payload = "".join(json.dumps({"input": text, "base": base}) + "\n" for text, base in pairs)
    completed = subprocess.run([node, str(ORACLE_SCRIPT)], input=payload.encode("ascii"),
                               capture_output=True, check=True, timeout=900)
    results = [json.loads(line) for line in completed.stdout.decode("utf-8").splitlines()]
    if len(results) != len(pairs):
        raise RuntimeError(f"oracle returned {len(results)} results for {len(pairs)} inputs")
    return results


def node_version() -> str:
    node = node_binary()
    if node is None:
        return "not installed"
    script = "console.log(process.versions.node + ' (ada ' + process.versions.ada + ')')"
    out = subprocess.run([node, "-e", script], capture_output=True, text=True, check=True)
    return out.stdout.strip()


# --------------------------------------------------------- our side + classes


@dataclass(frozen=True)
class Ours:
    result: Result
    url: URL | None
    error: URLParseError | None


def run_ours(text: str, base: str | None) -> Ours:
    try:
        url = URL(text, base)
    except URLParseError as exc:
        return Ours({"failure": True}, None, exc)
    return Ours({name: getattr(url, name) for name in GETTERS}, url, None)


_TAB_NEWLINE = {9: None, 10: None, 13: None}
_DRIVE_PREFIXED_SEGMENT = re.compile(r"(?:^|/)[A-Za-z][:|][^/]+")
_BIDI_CODES = {"B1", "B2", "B3", "B4", "B5", "B6"}


def _cleaned(text: str) -> str:
    return text.strip("".join(map(chr, range(0x21)))).translate(_TAB_NEWLINE)


def _has_opaque_path(base: str | None) -> bool:
    if base is None:
        return False
    try:
        return URL(base).record.has_opaque_path
    except URLParseError:
        return False


def _ascii_xn_label(ours: Ours, theirs: Result, text: str, base: str | None) -> bool:
    """Node rejects a host with an ``xn--`` label that the standard accepts.

    Two causes, both fixed in ada 4.1: since the 8 December 2026 change an
    ASCII host is lowercased and accepted even when its Punycode is invalid
    (the strict run only records ``domain-to-ASCII``); and ada 3.3 also
    rejects some labels that decode to valid IDNs (``xn--xn--fa-hia`` is
    ``\u00a9xn--fa``, valid under UTS #46).
    """
    if ours.url is None or not theirs.get("failure"):
        return False
    return any(label.startswith("xn--") for label in ours.url.hostname.split("."))


def _opaque_base_with_hash(ours: Ours, theirs: Result, text: str, base: str | None) -> bool:
    """Relative input containing '#' (not first) against a base with an opaque path."""
    cleaned = _cleaned(text)
    return (ours.error is not None and ours.error.code == "missing-scheme-non-relative-URL"
            and not theirs.get("failure") and _has_opaque_path(base)
            and "#" in cleaned and not cleaned.startswith("#"))


def _drive_letter_prefix(ours: Ours, theirs: Result, text: str, base: str | None) -> bool:
    """A file path segment like 'a:b' treated as a Windows drive letter (it is not one)."""
    if ours.url is None or theirs.get("failure") or ours.url.protocol != "file:":
        return False
    return (ours.result["pathname"] != theirs["pathname"]
            and _DRIVE_PREFIXED_SEGMENT.search(theirs["pathname"]) is not None)


def _bidi_rule(ours: Ours, theirs: Result, text: str, base: str | None) -> bool:
    """Host rejected only by the RFC 5893 Bidi Rule (UTS #46 CheckBidi=true)."""
    if ours.error is None or theirs.get("failure") or ours.error.code != "domain-to-ASCII":
        return False
    codes = set(ours.error.detail.split())
    return bool(codes) and codes <= _BIDI_CODES


Classifier = Callable[[Ours, Result, str, str | None], bool]

NODE_DEVIATIONS: dict[str, Classifier] = {
    "ascii-xn--label": _ascii_xn_label,
    "opaque-base-with-hash": _opaque_base_with_hash,
    "drive-letter-prefix": _drive_letter_prefix,
    "bidi-rule": _bidi_rule,
}


@dataclass
class Report:
    oracle: str
    total: int = 0
    agree: int = 0
    both_failed: int = 0
    known: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    unexplained: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "oracle": self.oracle,
            "total": self.total,
            "agree": self.agree,
            "agree_both_failed": self.both_failed,
            "known_deviations": {name: len(v) for name, v in self.known.items()},
            "unexplained": len(self.unexplained),
            "known_examples": {name: v[:3] for name, v in self.known.items()},
            "unexplained_examples": self.unexplained[:20],
        }


def compare(pairs: Iterable[Pair], oracle: str = "ada") -> Report:
    pairs = list(pairs)
    runner = run_ada if oracle == "ada" else run_node
    deviations = NODE_DEVIATIONS if oracle == "node" else {}
    report = Report(oracle=oracle, total=len(pairs))
    for (text, base), theirs in zip(pairs, runner(pairs), strict=True):
        ours = run_ours(text, base)
        if ours.result == theirs:
            report.agree += 1
            report.both_failed += bool(theirs.get("failure"))
            continue
        entry = {"input": text, "base": base, "fingerpost": ours.result, oracle: theirs}
        for name, matches in deviations.items():
            if matches(ours, theirs, text, base):
                report.known.setdefault(name, []).append(entry)
                break
        else:
            report.unexplained.append(entry)
    return report
