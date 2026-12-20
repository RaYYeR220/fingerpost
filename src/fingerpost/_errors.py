"""Validation errors and parse failures.

The URL Standard distinguishes two outcomes for bad input:

* a *validation error* is recorded and parsing carries on (browsers are lenient
  for web compatibility), and
* *failure* stops the parser; ``new URL()`` turns it into a ``TypeError``.

Fingerpost keeps both. Every validation error has the standard's own name
(for example ``"invalid-credentials"``) and the index in the caller's original
string where it was detected, so a rejection can always be traced back to the
exact character that caused it.
"""

from __future__ import annotations

from dataclasses import dataclass

SPEC_URL = "https://url.spec.whatwg.org/"


@dataclass(frozen=True, slots=True)
class ErrorInfo:
    """Static facts about one named validation error from the standard's table."""

    code: str
    anchor: str
    can_fail: bool
    summary: str

    @property
    def spec_link(self) -> str:
        return SPEC_URL + "#" + self.anchor


def _info(code: str, can_fail: bool, summary: str) -> ErrorInfo:
    anchor = code.lower()
    if code == "domain-to-ASCII":
        anchor = "validation-error-domain-to-ascii"
    return ErrorInfo(code, anchor, can_fail, summary)


# Every validation error the URL Standard names (§1.1 "Writing", validation
# error table), in the order the standard lists them. ``can_fail`` mirrors the
# table's "Failure" column: True when the error can be accompanied by failure.
ERRORS: dict[str, ErrorInfo] = {
    e.code: e
    for e in (
        _info("domain-to-ASCII", True,
              "The host is not a valid domain: UTS #46 ToASCII reported an error, "
              "or the result is empty or contains a forbidden code point."),
        _info("domain-percent-encoded", False,
              "The host contains a percent-encoded byte."),
        _info("host-invalid-code-point", True,
              "An opaque host contains a forbidden host code point."),
        _info("IPv4-empty-part", False,
              "An IPv4 address ends with a dot."),
        _info("IPv4-too-few-parts", False,
              "An IPv4 address has fewer than four parts."),
        _info("IPv4-too-many-parts", True,
              "An IPv4 address has more than four parts."),
        _info("IPv4-non-numeric-part", True,
              "An IPv4 address part is not numeric."),
        _info("IPv4-non-decimal-part", False,
              "An IPv4 address part is written in hexadecimal or octal."),
        _info("IPv4-out-of-range-part", True,
              "An IPv4 address part exceeds 255."),
        _info("IPv4-non-ASCII-input", False,
              "A host that looks like an IPv4 address was written with non-ASCII code points."),
        _info("IPv6-unclosed", True,
              "An IPv6 address is missing the closing ']'."),
        _info("IPv6-invalid-compression", True,
              "An IPv6 address begins with improper compression."),
        _info("IPv6-too-many-pieces", True,
              "An IPv6 address contains more than 8 pieces."),
        _info("IPv6-multiple-compression", True,
              "An IPv6 address is compressed in more than one spot."),
        _info("IPv6-invalid-code-point", True,
              "An IPv6 address contains a code point that is neither a hex digit nor ':'."),
        _info("IPv6-too-few-pieces", True,
              "An uncompressed IPv6 address contains fewer than 8 pieces."),
        _info("IPv6-piece-leading-zero", False,
              "An IPv6 address piece has a leading zero."),
        _info("IPv4-in-IPv6-too-many-pieces", True,
              "An IPv6 address with IPv4 syntax has more than 6 pieces before the IPv4 part."),
        _info("IPv4-in-IPv6-invalid-code-point", True,
              "The IPv4 part of an IPv6 address is malformed."),
        _info("IPv4-in-IPv6-out-of-range-part", True,
              "An IPv4 part of an IPv6 address exceeds 255."),
        _info("IPv4-in-IPv6-too-few-parts", True,
              "The IPv4 part of an IPv6 address has fewer than four parts."),
        _info("invalid-URL-unit", False,
              "A code point is not a URL unit (or '%' is not followed by two hex digits)."),
        _info("special-scheme-missing-following-solidus", False,
              "The input's scheme is not followed by '//'."),
        _info("missing-scheme-non-relative-URL", True,
              "The input is missing a scheme and there is no usable base URL."),
        _info("invalid-reverse-solidus", False,
              "A special URL uses '\\' where '/' belongs."),
        _info("invalid-credentials", False,
              "The input includes credentials."),
        _info("host-missing", True,
              "The input has a special scheme but no host."),
        _info("port-out-of-range", True,
              "The port is larger than 65535."),
        _info("port-invalid", True,
              "The port is not a number."),
        _info("file-invalid-Windows-drive-letter", False,
              "A relative file URL starts with a Windows drive letter."),
        _info("file-invalid-Windows-drive-letter-host", False,
              "A file URL's host is a Windows drive letter."),
    )
}


@dataclass(frozen=True, slots=True)
class ValidationError:
    """One validation error recorded while parsing.

    ``position`` indexes the caller's original input string (before the
    parser strips leading/trailing C0 controls and removes tabs/newlines), or
    is ``None`` when the error belongs to the base URL rather than the input.
    ``detail`` carries extra machine-readable context, such as the UTS #46
    status codes behind a ``domain-to-ASCII`` error.
    """

    code: str
    position: int | None
    detail: str = ""

    @property
    def info(self) -> ErrorInfo:
        return ERRORS[self.code]

    def __str__(self) -> str:
        where = "" if self.position is None else f" at index {self.position}"
        extra = f" ({self.detail})" if self.detail else ""
        return f"{self.code}{where}{extra}: {self.info.summary}"


class URLParseError(ValueError):
    """The input is not a URL: the standard's parser returned failure.

    Attributes:
        code: name of the validation error that caused the failure.
        position: index in ``input`` where it was detected (``None`` if the
            failure came from the base URL).
        input: the string that was being parsed.
        errors: the validation errors recorded before the failure, ending with
            the fatal one. Past the first 1,000 the earlier ones are only
            counted, in ``dropped_errors``; the fatal error is always kept.
    """

    def __init__(self, error: ValidationError, input: str,
                 errors: tuple[ValidationError, ...], dropped_errors: int = 0) -> None:
        self.code = error.code
        self.position = error.position
        self.detail = error.detail
        self.input = input
        self.errors = errors
        self.dropped_errors = dropped_errors
        super().__init__(self._render(error))

    def _render(self, error: ValidationError) -> str:
        message = f"invalid URL: {error.code}"
        if error.detail:
            message += f" ({error.detail})"
        message += f" - {error.info.summary}"
        if error.position is None:
            return message + " [in the base URL]"
        snippet, caret = _caret_window(self.input, error.position)
        return f"{message}\n  {snippet}\n  {caret}"


class StrictModeError(URLParseError):
    """Raised by ``parse(..., strict=True)`` when the input parses but is not a valid URL string.

    The URL Standard calls an input "valid" only if parsing records no
    validation errors at all; browsers accept far more than that. Strict mode
    is for callers that want to reject anything a browser would merely repair.
    """


def _caret_window(text: str, position: int, width: int = 60) -> tuple[str, str]:
    """Return a printable slice of ``text`` around ``position`` and a caret line under it.

    Control and non-printable characters are shown as escapes so the caret
    stays aligned with what the terminal actually displays.
    """
    start = max(0, position - width // 2)
    end = min(len(text), start + width)
    shown = [_visible(ch) for ch in text[start:end]]
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    offset = len(prefix) + sum(len(s) for s in shown[: position - start])
    marker_width = len(shown[position - start]) if position < end else 1
    return prefix + "".join(shown) + suffix, " " * offset + "^" * max(1, marker_width)


def _visible(ch: str) -> str:
    if ch.isprintable() and not ("\ud800" <= ch <= "\udfff"):
        return ch
    return ch.encode("unicode_escape", "backslashreplace").decode("ascii")
