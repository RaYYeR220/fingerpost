"""Where does this URL go? The URL Standard versus Python's ``urllib.parse``.

Python code often validates a URL with ``urllib.parse`` (an allowlist, an SSRF
filter, an open-redirect check) and then hands the same string to something
that follows the URL Standard: a browser, ``fetch()``, a headless renderer, a
Node.js service. When the two parsers disagree about the host, the check
inspects one destination and the request goes to another.

``compare()`` parses one input both ways and classifies the result:

``agree``
    Same scheme, host and port.
``same-destination``
    The host strings differ, but the standard's host parser maps both to the
    same host (``EXAMPLE.com`` / ``example.com``, ``0x7f.1`` / ``127.0.0.1``).
    Harmless for routing, dangerous for checks that compare strings.
``different-destination``
    The two parsers send the request to different places.
``urllib-only``
    The standard rejects the input, but ``urllib.parse`` returns a host.
``standard-only``
    The standard accepts the input, ``urllib.parse`` raises or finds no host.
``both-reject``
    Neither produces a host.
"""

from __future__ import annotations

import platform
import urllib.parse
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from ._errors import URLParseError
from ._host import HostFailure, parse_host
from ._percent import to_scalar_values
from ._record import default_port
from ._url import URL

VERDICTS = ("agree", "same-destination", "different-destination", "urllib-only",
            "standard-only", "both-reject")


@dataclass(frozen=True, slots=True)
class View:
    """What one parser says the request target is."""

    ok: bool
    error: str = ""
    scheme: str = ""
    host: str | None = None
    port: int | None = None
    username: str = ""
    password: str = ""
    path: str = ""
    query: str = ""
    fragment: str = ""


@dataclass(frozen=True, slots=True)
class Comparison:
    input: str
    base: str | None
    standard: View
    urllib: View
    verdict: str
    python: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def standard_view(text: str, base: str | None) -> View:
    try:
        url = URL(text, base)
    except URLParseError as exc:
        return View(False, error=exc.code)
    record = url.record
    host = None if record.host is None else record.host.serialize()
    port = record.port if record.port is not None else default_port(record.scheme)
    return View(True, scheme=record.scheme, host=host or None, port=port,
                username=urllib.parse.unquote(record.username),
                password=urllib.parse.unquote(record.password),
                path=url.pathname, query=record.query or "", fragment=record.fragment or "")


def urllib_view(text: str, base: str | None) -> View:
    try:
        joined = urllib.parse.urljoin(base, text) if base is not None else text
        parts = urllib.parse.urlsplit(joined)
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        return View(False, error=f"ValueError: {exc}")
    scheme = parts.scheme.lower()
    if port is None:
        port = default_port(scheme)
    if hostname is not None and ":" in hostname:
        hostname = f"[{hostname}]"  # urllib drops IPv6 brackets; the standard keeps them
    return View(True, scheme=scheme, host=hostname or None, port=port,
                username=urllib.parse.unquote(parts.username or ""),
                password=urllib.parse.unquote(parts.password or ""),
                path=parts.path, query=parts.query, fragment=parts.fragment)


def _canonical_host(host: str) -> str | None:
    """The standard's reading of a host string urllib produced, or None if it is not a host."""
    def ignore(code: str, offset: int, detail: str) -> None:
        return None

    if not host:
        return None
    try:
        # urllib passes lone surrogates through; the standard's input is scalar values.
        return parse_host(to_scalar_values(host), is_opaque=False, report=ignore).serialize()
    except HostFailure:
        return None


def classify(standard: View, other: View) -> str:
    standard_has_host = standard.ok and standard.host is not None
    other_has_host = other.ok and other.host is not None
    if not standard_has_host and not other_has_host:
        if standard.ok and other.ok and standard.scheme == other.scheme:
            return "agree"
        return "both-reject"
    if not standard_has_host:
        return "urllib-only" if not standard.ok else "different-destination"
    if not other_has_host:
        return "standard-only"
    same_route = standard.scheme == other.scheme and standard.port == other.port
    if not same_route:
        return "different-destination"
    if standard.host == other.host:
        return "agree"
    assert other.host is not None
    if _canonical_host(other.host) == standard.host:
        return "same-destination"
    return "different-destination"


def compare(text: str, base: str | None = None) -> Comparison:
    standard = standard_view(text, base)
    other = urllib_view(text, base)
    return Comparison(text, base, standard, other, classify(standard, other),
                      f"Python {platform.python_version()}")


def render(comparison: Comparison) -> str:
    a, b = comparison.standard, comparison.urllib
    rows = [("scheme", a.scheme, b.scheme), ("host", a.host, b.host),
            ("port", a.port, b.port), ("username", a.username, b.username),
            ("password", a.password, b.password), ("path", a.path, b.path),
            ("query", a.query, b.query), ("fragment", a.fragment, b.fragment)]
    left_title = "URL Standard (browsers, Node.js)"
    right_title = f"urllib.parse ({comparison.python})"
    width = max(len(left_title), *(len(_cell(r[1])) for r in rows)) + 2
    lines = [f"input: {comparison.input!r}"]
    if comparison.base is not None:
        lines.append(f"base:  {comparison.base!r}")
    lines.append("")
    lines.append(f"  {'':<10}{left_title:<{width}}{right_title}")
    if not a.ok or not b.ok:
        lines.append(f"  {'error':<10}{(a.error or '-'):<{width}}{b.error or '-'}")
    if a.ok or b.ok:
        for name, left, right in rows:
            mark = "  <-- differs" if a.ok and b.ok and _cell(left) != _cell(right) else ""
            lines.append(f"  {name:<10}{_cell(left) if a.ok else '':<{width}}"
                         f"{_cell(right) if b.ok else ''}{mark}")
    lines.append("")
    lines.append("verdict: " + _VERDICT_TEXT[comparison.verdict](comparison))
    return "\n".join(lines)


def _cell(value: object) -> str:
    if value is None:
        return "(none)"
    text = str(value)
    return text if text.isprintable() else repr(text)[1:-1]


_VERDICT_TEXT: dict[str, Callable[[Comparison], str]] = {
    "agree": lambda c: "agree - both parsers target the same scheme, host and port.",
    "same-destination": lambda c: (
        f"same destination, different spelling - urllib reports {c.urllib.host!r}, the "
        f"standard {c.standard.host!r}. String comparisons (allowlists) will disagree."),
    "different-destination": lambda c: (
        f"DIFFERENT DESTINATION - a check done with urllib.parse sees "
        f"{c.urllib.scheme}://{c.urllib.host}:{c.urllib.port}, a browser or fetch() goes to "
        f"{c.standard.scheme}://{c.standard.host}:{c.standard.port}."),
    "urllib-only": lambda c: (
        f"urllib.parse accepts it (host {c.urllib.host!r}); browsers reject it "
        f"({c.standard.error})."),
    "standard-only": lambda c: (
        f"browsers go to {c.standard.host!r}; urllib.parse finds no host"
        + (f" ({c.urllib.error})" if c.urllib.error else "")
        + ", so a check like `if not urlsplit(u).netloc: treat as same-site` lets it through."),
    "both-reject": lambda c: "neither parser finds a host.",
}
