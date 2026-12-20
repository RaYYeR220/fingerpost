"""The basic URL parser (URL Standard §4.4).

This is a transcription of the standard's state machine: one method per state,
named after it, with the standard's own variable names (``buffer``,
``at_sign_seen``, ``pointer``...). Keeping the shape identical is deliberate:
when a reviewer wants to check a branch, the spec step it implements is one
search away, and when the standard changes, the diff maps one-to-one.

Three things are added on top of the standard:

* Every validation error is recorded with the index of the offending code
  point in the caller's ORIGINAL string (before tabs/newlines were removed).
* States that only accumulate ordinary code points (scheme, authority, host,
  port, path, opaque path, query, fragment) consume a whole run of them in one
  step instead of one code point per loop turn. The result is identical to
  stepping one at a time, because those states do the same thing for every
  code point of the run; what changes is cost. Appending one character at a
  time to a Python string attribute copies the string every time, so a 1 MB
  path or fragment would take minutes. With runs, every input is parsed in
  linear time.
* An optional tracer receives one event per state-machine step, which is what
  ``fingerpost explain`` renders.
"""

from __future__ import annotations

import bisect
import contextlib
import enum
import heapq
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Final

from ._errors import ValidationError
from ._host import EMPTY_HOST, Domain, Host, HostFailure, parse_host
from ._infra import ASCII_ALPHA, ASCII_ALPHANUMERIC, ASCII_DIGIT
from ._percent import (
    C0_CONTROL,
    FRAGMENT,
    PATH,
    QUERY,
    SPECIAL_QUERY,
    USERINFO,
    starts_with_two_hex_digits,
    utf8_percent_encode,
)
from ._record import (
    SPECIAL_SCHEMES,
    URLRecord,
    default_port,
    is_normalized_windows_drive_letter,
    is_windows_drive_letter,
    starts_with_windows_drive_letter,
)

# The number of validation errors kept per parse. A hostile 10 MB input full
# of spaces would otherwise allocate ten million error objects; past the cap we
# only count them (``ParseResult.dropped_errors``).
MAX_RECORDED_ERRORS: Final = 1000


class State(enum.Enum):
    SCHEME_START = "scheme start state"
    SCHEME = "scheme state"
    NO_SCHEME = "no scheme state"
    SPECIAL_RELATIVE_OR_AUTHORITY = "special relative or authority state"
    PATH_OR_AUTHORITY = "path or authority state"
    RELATIVE = "relative state"
    RELATIVE_SLASH = "relative slash state"
    SPECIAL_AUTHORITY_SLASHES = "special authority slashes state"
    SPECIAL_AUTHORITY_IGNORE_SLASHES = "special authority ignore slashes state"
    AUTHORITY = "authority state"
    HOST = "host state"
    HOSTNAME = "hostname state"
    PORT = "port state"
    FILE = "file state"
    FILE_SLASH = "file slash state"
    FILE_HOST = "file host state"
    PATH_START = "path start state"
    PATH = "path state"
    OPAQUE_PATH = "opaque path state"
    QUERY = "query state"
    FRAGMENT = "fragment state"

    # Members are singletons, so identity hashing is exact; Enum's default
    # hashes the member name in Python code, which showed up in profiles
    # because the main loop looks up a handler on every step.
    __hash__ = object.__hash__

    @property
    def spec_anchor(self) -> str:
        return "https://url.spec.whatwg.org/#" + self.value.replace(" ", "-")


@dataclass(frozen=True, slots=True)
class TraceStep:
    """One step of the state machine.

    ``position`` indexes the original input (None at the EOF code point).
    ``consumed`` is the text this step moved past: one code point normally, a
    whole run for the run-consuming states, "" when the step only switched
    state and left the code point to be read again, None at EOF. ``notes``
    explain the decisions taken in the step.
    """

    state: State
    position: int | None
    consumed: str | None
    notes: tuple[str, ...] = ()


Tracer = Callable[[TraceStep], None]


class ParseFailure(Exception):
    """The basic URL parser returned failure.

    ``error`` is None only for the setter-only failures that the standard
    defines without a validation error (e.g. the protocol setter refusing to
    turn "http" into "foo").
    """

    def __init__(self, error: ValidationError | None,
                 errors: tuple[ValidationError, ...] = (), dropped_errors: int = 0) -> None:
        super().__init__(error.code if error else "failure")
        self.error = error
        self.errors = errors
        self.dropped_errors = dropped_errors


@dataclass(frozen=True, slots=True)
class ParseResult:
    url: URLRecord
    errors: tuple[ValidationError, ...]
    dropped_errors: int


class _Terminate(Exception):
    """A state-override run ended with a plain "return" (success, no failure)."""


_C0_OR_SPACE_MAX: Final = " "  # C0 controls are U+0000..U+001F; with SPACE: <= U+0020
_TAB_OR_NEWLINE: Final = frozenset("\t\n\r")
_REMOVE_TAB_NEWLINE: Final = {9: None, 10: None, 13: None}
_SCHEME_CHARS: Final = ASCII_ALPHANUMERIC | frozenset("+-.")
_END_OF_AUTHORITY: Final = frozenset("/?#")
_SINGLE_DOT: Final = frozenset((".", "%2e"))
_DOUBLE_DOT: Final = frozenset(("..", ".%2e", "%2e.", "%2e%2e"))

# Where a run of ordinary code points ends, per state. "special" means a
# special URL, where '\' acts like '/'.
_RUN_END_SCHEME: Final = re.compile(r"[^a-zA-Z0-9+\-.]")
_RUN_END_AUTHORITY: Final = {True: re.compile(r"[@/?#\\]"), False: re.compile(r"[@/?#]")}
_RUN_END_HOST: Final = {True: re.compile(r"[:\[\]/?#\\]"), False: re.compile(r"[:\[\]/?#]")}
_RUN_END_PORT: Final = re.compile(r"[^0-9]")
_RUN_END_FILE_HOST: Final = re.compile(r"[/\\?#]")
_RUN_END_PATH: Final = {  # keyed by (special, state override given)
    (True, False): re.compile(r"[/\\?#]"),
    (False, False): re.compile(r"[/?#]"),
    (True, True): re.compile(r"[/\\]"),
    (False, True): re.compile(r"/"),
}
_RUN_END_OPAQUE_PATH: Final = re.compile(r"[?# ]")
_RUN_END_QUERY: Final = re.compile(r"#")

# Code points that are not URL code points (§4.3): everything outside the
# ASCII URL code points and U+00A0..U+10FFFD, plus surrogates and the 66
# noncharacters. '%' is handled separately by _BAD_PERCENT.
_NONCHARACTERS: Final = "".join(
    f"\\U{plane:04x}fffe\\U{plane:04x}ffff" for plane in range(0x11)
)
_NOT_URL_UNIT: Final = re.compile(
    "[^a-zA-Z0-9!$&'()*+,\\-./:;=?@_~%\\u00a0-\\U0010fffd]"
    f"|[\\ud800-\\udfff\\ufdd0-\\ufdef{_NONCHARACTERS}]"
)


def _is_single_dot(segment: str) -> bool:
    return len(segment) <= 3 and segment.lower() in _SINGLE_DOT


def _is_double_dot(segment: str) -> bool:
    return len(segment) <= 6 and segment.lower() in _DOUBLE_DOT


class _PositionMap:
    """Maps an index in the cleaned input back to the caller's original string.

    The parser strips leading/trailing C0 controls and spaces and deletes every
    tab and newline before the state machine starts. Error positions must point
    into the string the caller actually passed, so we remember what was cut.
    """

    __slots__ = ("_keys", "_lead")

    def __init__(self, lead: int, removed: list[int]) -> None:
        self._lead = lead
        # For the i-th removed index r_i (in the stripped string), r_i - i is
        # the number of kept code points before it; that sequence is sorted, so
        # a binary search finds how many removals precede a kept index.
        self._keys = [r - i for i, r in enumerate(removed)]

    def original(self, index: int) -> int:
        return self._lead + index + bisect.bisect_right(self._keys, index)


class BasicParser:
    """One run of the basic URL parser. Create, call ``run()``, discard."""

    def __init__(self, text: str, base: URLRecord | None = None, *,
                 url: URLRecord | None = None, state_override: State | None = None,
                 tracer: Tracer | None = None) -> None:
        self.base = base
        self.state_override = state_override
        self.tracer = tracer
        self.errors: list[ValidationError] = []
        self.dropped_errors = 0
        self.url = url if url is not None else URLRecord()
        self.input, self.positions = self._preprocess(text, strip=url is None)
        self.state = state_override or State.SCHEME_START
        self.buffer = ""
        self.at_sign_seen = False
        self.inside_brackets = False
        self.password_token_seen = False
        self.pointer = 0
        # Accumulators that make long runs linear-time; flushed into the URL
        # record by _flush_userinfo / _flush_opaque_path.
        self._username: list[str] = []
        self._password: list[str] = []
        self._opaque_path: list[str] | None = None
        self._notes: list[str] = []

    # ------------------------------------------------------------------ setup

    def _preprocess(self, text: str, *, strip: bool) -> tuple[str, _PositionMap]:
        lead, end = 0, len(text)
        if strip:
            while lead < end and text[lead] <= _C0_OR_SPACE_MAX:
                lead += 1
            while end > lead and text[end - 1] <= _C0_OR_SPACE_MAX:
                end -= 1
            if lead > 0 or end < len(text):
                where = 0 if lead > 0 else end
                self._record(ValidationError("invalid-URL-unit", where,
                                             "leading or trailing C0 control or space"))
        core = text[lead:end] if (lead or end < len(text)) else text
        removed: list[int] = []
        if "\t" in core or "\n" in core or "\r" in core:
            removed = [i for i, ch in enumerate(core) if ch in _TAB_OR_NEWLINE]
            self._record(ValidationError("invalid-URL-unit", lead + removed[0],
                                         "ASCII tab or newline"))
            core = core.translate(_REMOVE_TAB_NEWLINE)
        return core, _PositionMap(lead, removed)

    # ----------------------------------------------------------- error helpers

    def _record(self, error: ValidationError) -> None:
        if len(self.errors) < MAX_RECORDED_ERRORS:
            self.errors.append(error)
        else:
            self.dropped_errors += 1

    def _position(self, index: int) -> int:
        """Original-input index for a cleaned-input index (EOF maps to the end)."""
        if index >= len(self.input):
            # EOF is just past the last code point read; for an input that was
            # all C0 controls and spaces, that is just past the stripped prefix.
            if not self.input:
                return self.positions.original(0)
            return self.positions.original(len(self.input) - 1) + 1
        return self.positions.original(max(index, 0))

    def error(self, code: str, detail: str = "", at: int | None = None) -> None:
        """Record a non-fatal validation error at ``at`` (default: the pointer)."""
        self._record(ValidationError(code, self._position(self.pointer if at is None else at),
                                     detail))

    def fail(self, code: str, detail: str = "", at: int | None = None) -> ParseFailure:
        """Record a fatal validation error and build the exception that ends the parse."""
        error = ValidationError(code, self._position(self.pointer if at is None else at), detail)
        # The fatal error bypasses the cap: whatever else was dropped, the list
        # a caller gets always ends with the error that stopped the parse.
        self.errors.append(error)
        return ParseFailure(error, tuple(self.errors), self.dropped_errors)

    def _parse_host(self, text: str, start: int, *, is_opaque: bool) -> Host:
        def report(code: str, offset: int, detail: str) -> None:
            self.error(code, detail, at=start + offset)

        try:
            return parse_host(text, is_opaque=is_opaque, report=report)
        except HostFailure as exc:
            raise self.fail(exc.code, exc.detail, at=start + exc.offset) from None

    def _check_url_units(self, start: int, end: int) -> None:
        """Validation errors for non-URL units in input[start:end] (path, query, fragment)."""
        text = self.input
        units = ((m.start(), f"U+{ord(m.group()):04X} is not a URL code point")
                 for m in _NOT_URL_UNIT.finditer(text, start, end))
        percents = ((i, "'%' not followed by two hex digits")
                    for i in self._bad_percents(start, end))
        # Both streams are in ascending position and never share one ('%' is
        # excluded from _NOT_URL_UNIT), so merging keeps errors in input order.
        for position, detail in heapq.merge(units, percents):
            if len(self.errors) >= MAX_RECORDED_ERRORS:
                self.dropped_errors += 1  # past the cap only the count matters
            else:
                self.error("invalid-URL-unit", detail, at=position)

    def _bad_percents(self, start: int, end: int) -> Iterator[int]:
        text = self.input
        percent = text.find("%", start, end)
        while percent != -1:
            # The two digits are looked up in the whole input, not just this
            # run: "remaining" in the standard is the rest of the input.
            if not starts_with_two_hex_digits(text, percent + 1):
                yield percent
            percent = text.find("%", percent + 1, end)

    def _run_end(self, pattern: re.Pattern[str]) -> int:
        match = pattern.search(self.input, self.pointer)
        return match.start() if match else len(self.input)

    def _take_run(self, pattern: re.Pattern[str]) -> tuple[int, int]:
        """Consume ordinary code points from the pointer up to the next match of ``pattern``.

        Leaves the pointer on the run's last code point, so the main loop's
        increment lands on the delimiter, exactly as single steps would.
        """
        start = self.pointer
        end = self._run_end(pattern)
        self.pointer = end - 1
        return start, end

    # ------------------------------------------------------------ main loop

    def run(self) -> ParseResult:
        """Run the state machine. Raises ParseFailure when the standard returns failure."""
        text = self.input
        n = len(text)
        handlers = _HANDLERS
        tracer = self.tracer
        try:
            while True:
                pointer = self.pointer
                c = text[pointer] if pointer < n else None
                if tracer is None:
                    handlers[self.state](self, c)
                else:
                    state = self.state
                    try:
                        handlers[state](self, c)
                    finally:
                        self._emit(tracer, state, pointer, c)
                if self.pointer >= n:
                    break
                self.pointer += 1
        except _Terminate:
            pass
        self._flush_userinfo()
        self._flush_opaque_path()
        return ParseResult(self.url, tuple(self.errors), self.dropped_errors)

    def _emit(self, tracer: Tracer, state: State, pointer: int, c: str | None) -> None:
        after = self.pointer
        if c is None:
            consumed: str | None = None
        elif after >= pointer:
            consumed = self.input[pointer : after + 1]
        else:
            consumed = ""  # the code point will be read again by the next state
        position = self._position(pointer) if c is not None else None
        tracer(TraceStep(state, position, consumed, tuple(self._notes)))
        self._notes.clear()

    def note(self, message: str) -> None:
        """Attach an explanation to the current step (only when tracing)."""
        if self.tracer is not None:
            self._notes.append(message)

    def remaining_starts_with(self, prefix: str) -> bool:
        return self.input.startswith(prefix, self.pointer + 1)

    def _flush_userinfo(self) -> None:
        if self._username:
            self.url.username += "".join(self._username)
            self._username.clear()
        if self._password:
            self.url.password += "".join(self._password)
            self._password.clear()

    def _flush_opaque_path(self) -> None:
        if self._opaque_path is not None:
            self.url.path = "".join(self._opaque_path)
            self._opaque_path = None

    # --------------------------------------------------------------- states

    def scheme_start_state(self, c: str | None) -> None:
        if c in ASCII_ALPHA:
            assert c is not None
            self.buffer += c.lower()
            self.state = State.SCHEME
        elif self.state_override is None:
            self.state = State.NO_SCHEME
            self.pointer -= 1
        else:
            raise ParseFailure(None)

    def scheme_state(self, c: str | None) -> None:
        url = self.url
        if c in _SCHEME_CHARS:
            start, end = self._take_run(_RUN_END_SCHEME)
            self.buffer += self.input[start:end].lower()
        elif c == ":":
            buffer = self.buffer
            if self.state_override is not None:
                if url.is_special != (buffer in SPECIAL_SCHEMES):
                    raise _Terminate
                if (url.includes_credentials or url.port is not None) and buffer == "file":
                    raise _Terminate
                if url.scheme == "file" and url.host == EMPTY_HOST:
                    raise _Terminate
            url.scheme = buffer
            if self.state_override is not None:
                if url.port == default_port(url.scheme):
                    url.port = None
                raise _Terminate
            self.buffer = ""
            if self.tracer is not None:
                self.note(f"scheme is {buffer!r}" + (" (special)" if url.is_special else ""))
            if url.scheme == "file":
                if not self.remaining_starts_with("//"):
                    self.error("special-scheme-missing-following-solidus", at=self.pointer + 1)
                self.state = State.FILE
            elif url.is_special and self.base is not None and self.base.scheme == url.scheme:
                assert self.base.is_special
                self.state = State.SPECIAL_RELATIVE_OR_AUTHORITY
            elif url.is_special:
                self.state = State.SPECIAL_AUTHORITY_SLASHES
            elif self.remaining_starts_with("/"):
                self.state = State.PATH_OR_AUTHORITY
                self.pointer += 1
            else:
                url.path = ""
                self._opaque_path = []
                self.state = State.OPAQUE_PATH
        elif self.state_override is None:
            self.buffer = ""
            self.state = State.NO_SCHEME
            self.pointer = -1
            self.note("no ':' after the scheme-like prefix; start over as a relative URL")
        else:
            raise ParseFailure(None)

    def no_scheme_state(self, c: str | None) -> None:
        base = self.base
        if base is None or (base.has_opaque_path and c != "#"):
            raise self.fail("missing-scheme-non-relative-URL",
                            "no base URL" if base is None else "base URL has an opaque path")
        url = self.url
        if base.has_opaque_path and c == "#":
            url.scheme = base.scheme
            url.path = base.path
            url.query = base.query
            url.fragment = ""
            self.state = State.FRAGMENT
        elif base.scheme != "file":
            self.state = State.RELATIVE
            self.pointer -= 1
        else:
            self.state = State.FILE
            self.pointer -= 1

    def special_relative_or_authority_state(self, c: str | None) -> None:
        if c == "/" and self.remaining_starts_with("/"):
            self.state = State.SPECIAL_AUTHORITY_IGNORE_SLASHES
            self.pointer += 1
        else:
            self.error("special-scheme-missing-following-solidus")
            self.state = State.RELATIVE
            self.pointer -= 1

    def path_or_authority_state(self, c: str | None) -> None:
        if c == "/":
            self.state = State.AUTHORITY
        else:
            self.state = State.PATH
            self.pointer -= 1

    def relative_state(self, c: str | None) -> None:
        base = self.base
        assert base is not None and base.scheme != "file"
        url = self.url
        url.scheme = base.scheme
        if c == "/":
            self.state = State.RELATIVE_SLASH
        elif url.is_special and c == "\\":
            self.error("invalid-reverse-solidus")
            self.state = State.RELATIVE_SLASH
        else:
            url.username, url.password = base.username, base.password
            url.host, url.port = base.host, base.port
            url.path = base.path if isinstance(base.path, str) else list(base.path)
            url.query = base.query
            if c == "?":
                url.query = ""
                self.state = State.QUERY
            elif c == "#":
                url.fragment = ""
                self.state = State.FRAGMENT
            elif c is not None:
                url.query = None
                url.shorten_path()
                self.state = State.PATH
                self.pointer -= 1

    def relative_slash_state(self, c: str | None) -> None:
        url = self.url
        base = self.base
        assert base is not None
        if url.is_special and (c == "/" or c == "\\"):
            if c == "\\":
                self.error("invalid-reverse-solidus")
            self.state = State.SPECIAL_AUTHORITY_IGNORE_SLASHES
        elif c == "/":
            self.state = State.AUTHORITY
        else:
            url.username, url.password = base.username, base.password
            url.host, url.port = base.host, base.port
            self.state = State.PATH
            self.pointer -= 1

    def special_authority_slashes_state(self, c: str | None) -> None:
        if c == "/" and self.remaining_starts_with("/"):
            self.state = State.SPECIAL_AUTHORITY_IGNORE_SLASHES
            self.pointer += 1
        else:
            self.error("special-scheme-missing-following-solidus")
            self.state = State.SPECIAL_AUTHORITY_IGNORE_SLASHES
            self.pointer -= 1

    def special_authority_ignore_slashes_state(self, c: str | None) -> None:
        if c != "/" and c != "\\":
            self.state = State.AUTHORITY
            self.pointer -= 1
        else:
            self.error("special-scheme-missing-following-solidus")

    def authority_state(self, c: str | None) -> None:
        url = self.url
        if c == "@":
            self.error("invalid-credentials")
            if self.at_sign_seen:
                self.buffer = "%40" + self.buffer
            self.at_sign_seen = True
            buffer = self.buffer
            if not self.password_token_seen and ":" in buffer:
                self.password_token_seen = True
                cut = buffer.index(":")
                self._username.append(utf8_percent_encode(buffer[:cut], USERINFO))
                buffer = buffer[cut + 1 :]
            target = self._password if self.password_token_seen else self._username
            target.append(utf8_percent_encode(buffer, USERINFO))
            self.note("'@' seen: everything before it is credentials, not the host")
            self.buffer = ""
        elif c is None or c in _END_OF_AUTHORITY or (url.is_special and c == "\\"):
            if self.at_sign_seen and self.buffer == "":
                raise self.fail("host-missing", "nothing between '@' and the end of the authority")
            self._flush_userinfo()
            if self.buffer and self.tracer is not None:
                self.note(f"end of authority: rewind and read {self.buffer!r} again "
                          "as host (and port)")
            self.pointer -= len(self.buffer) + 1
            self.buffer = ""
            self.state = State.HOST
        else:
            start, end = self._take_run(_RUN_END_AUTHORITY[url.is_special])
            self.buffer += self.input[start:end]

    def host_state(self, c: str | None) -> None:
        url = self.url
        if self.state_override is not None and url.scheme == "file":
            self.pointer -= 1
            self.state = State.FILE_HOST
        elif c == ":" and not self.inside_brackets:
            if self.buffer == "":
                raise self.fail("host-missing", "empty host before ':'")
            if self.state_override is State.HOSTNAME:
                raise ParseFailure(None)
            start = self.pointer - len(self.buffer)
            url.host = self._parse_host(self.buffer, start, is_opaque=not url.is_special)
            if self.tracer is not None:
                self.note(f"host parsed as {_describe_host(url.host)}")
            self.buffer = ""
            self.state = State.PORT
        elif c is None or c in _END_OF_AUTHORITY or (url.is_special and c == "\\"):
            self.pointer -= 1
            if url.is_special and self.buffer == "":
                raise self.fail("host-missing", "special URLs need a host", at=self.pointer + 1)
            if (self.state_override is not None and self.buffer == ""
                    and (url.includes_credentials or url.port is not None)):
                raise ParseFailure(None)
            start = self.pointer + 1 - len(self.buffer)
            url.host = self._parse_host(self.buffer, start, is_opaque=not url.is_special)
            if self.tracer is not None:
                self.note(f"host parsed as {_describe_host(url.host)}")
            self.buffer = ""
            self.state = State.PATH_START
            if self.state_override is not None:
                raise _Terminate
        else:
            # Ordinary code points, '[' and ']' (which only toggle
            # insideBrackets) and ':' inside brackets all just append to the
            # buffer, so they are consumed together as one run.
            self._take_host_run(url.is_special)

    def _take_host_run(self, special: bool) -> None:
        text = self.input
        pattern = _RUN_END_HOST[special]
        start = position = self.pointer
        while True:
            match = pattern.search(text, position)
            if match is None:
                end = len(text)
                break
            ch = match.group()
            if ch == "[":
                self.inside_brackets = True
            elif ch == "]":
                self.inside_brackets = False
            elif not (ch == ":" and self.inside_brackets):
                end = match.start()
                break
            position = match.end()
        self.pointer = end - 1
        self.buffer += text[start:end]

    def port_state(self, c: str | None) -> None:
        url = self.url
        if c in ASCII_DIGIT:
            start, end = self._take_run(_RUN_END_PORT)
            self.buffer += self.input[start:end]
        elif (c is None or c in _END_OF_AUTHORITY or (url.is_special and c == "\\")
              or self.state_override is not None):
            if self.buffer != "":
                # Leading zeros are stripped before int(): "0000…080" is the
                # valid port 80, and a 5000-digit buffer must never reach int()
                # (CPython rejects decimal strings over 4300 digits).
                digits = self.buffer.lstrip("0") or "0"
                if len(digits) > 5 or int(digits) > 65535:
                    shown = self.buffer if len(self.buffer) <= 12 else self.buffer[:12] + "..."
                    raise self.fail("port-out-of-range", shown,
                                    at=self.pointer - len(self.buffer))
                port = int(digits)
                url.port = None if port == default_port(url.scheme) else port
                self.buffer = ""
                if self.state_override is not None:
                    raise _Terminate
            if self.state_override is not None:
                raise ParseFailure(None)
            self.state = State.PATH_START
            self.pointer -= 1
        else:
            raise self.fail("port-invalid", f"unexpected {c!r} in port")

    def file_state(self, c: str | None) -> None:
        url = self.url
        base = self.base
        url.scheme = "file"
        url.host = EMPTY_HOST
        if c == "/" or c == "\\":
            if c == "\\":
                self.error("invalid-reverse-solidus")
            self.state = State.FILE_SLASH
        elif base is not None and base.scheme == "file":
            url.host = base.host
            url.path = list(base.path)
            url.query = base.query
            if c == "?":
                url.query = ""
                self.state = State.QUERY
            elif c == "#":
                url.fragment = ""
                self.state = State.FRAGMENT
            elif c is not None:
                url.query = None
                if not starts_with_windows_drive_letter(self.input, self.pointer):
                    url.shorten_path()
                else:
                    self.error("file-invalid-Windows-drive-letter")
                    url.path = []
                self.state = State.PATH
                self.pointer -= 1
        else:
            self.state = State.PATH
            self.pointer -= 1

    def file_slash_state(self, c: str | None) -> None:
        url = self.url
        base = self.base
        if c == "/" or c == "\\":
            if c == "\\":
                self.error("invalid-reverse-solidus")
            self.state = State.FILE_HOST
        else:
            if base is not None and base.scheme == "file":
                url.host = base.host
                if (not starts_with_windows_drive_letter(self.input, self.pointer)
                        and isinstance(base.path, list) and base.path
                        and is_normalized_windows_drive_letter(base.path[0])):
                    assert isinstance(url.path, list)
                    url.path.append(base.path[0])
            self.state = State.PATH
            self.pointer -= 1

    def file_host_state(self, c: str | None) -> None:
        url = self.url
        if c is None or c in "/\\?#":
            self.pointer -= 1
            if self.state_override is None and is_windows_drive_letter(self.buffer):
                self.error("file-invalid-Windows-drive-letter-host",
                           at=self.pointer + 1 - len(self.buffer))
                # The buffer is deliberately kept: the path state consumes it.
                self.state = State.PATH
            elif self.buffer == "":
                url.host = EMPTY_HOST
                if self.state_override is not None:
                    raise _Terminate
                self.state = State.PATH_START
            else:
                start = self.pointer + 1 - len(self.buffer)
                host = self._parse_host(self.buffer, start, is_opaque=not url.is_special)
                if host == Domain("localhost"):
                    host = EMPTY_HOST
                url.host = host
                if self.state_override is not None:
                    raise _Terminate
                self.buffer = ""
                self.state = State.PATH_START
        else:
            start, end = self._take_run(_RUN_END_FILE_HOST)
            self.buffer += self.input[start:end]

    def path_start_state(self, c: str | None) -> None:
        url = self.url
        if url.is_special:
            if c == "\\":
                self.error("invalid-reverse-solidus")
            self.state = State.PATH
            if c != "/" and c != "\\":
                self.pointer -= 1
        elif self.state_override is None and c == "?":
            url.query = ""
            self.state = State.QUERY
        elif self.state_override is None and c == "#":
            url.fragment = ""
            self.state = State.FRAGMENT
        elif c is not None:
            self.state = State.PATH
            if c != "/":
                self.pointer -= 1
        elif self.state_override is not None and url.host is None:
            assert isinstance(url.path, list)
            url.path.append("")

    def path_state(self, c: str | None) -> None:
        url = self.url
        special = url.is_special
        if (c is None or c == "/" or (special and c == "\\")
                or (self.state_override is None and (c == "?" or c == "#"))):
            if special and c == "\\":
                self.error("invalid-reverse-solidus")
            path = url.path
            assert isinstance(path, list)
            buffer = self.buffer
            slash = c == "/" or (special and c == "\\")
            if _is_double_dot(buffer):
                url.shorten_path()
                if not slash:
                    path.append("")
                if self.tracer is not None:
                    self.note(f"{buffer!r} is a double-dot segment: drop the previous segment")
            elif _is_single_dot(buffer):
                if not slash:
                    path.append("")
            else:
                if url.scheme == "file" and not path and is_windows_drive_letter(buffer):
                    buffer = buffer[0] + ":"
                path.append(buffer)
            self.buffer = ""
            if c == "?":
                url.query = ""
                self.state = State.QUERY
            if c == "#":
                url.fragment = ""
                self.state = State.FRAGMENT
        else:
            start, end = self._take_run(_RUN_END_PATH[special, self.state_override is not None])
            self._check_url_units(start, end)
            self.buffer += utf8_percent_encode(self.input[start:end], PATH)

    def opaque_path_state(self, c: str | None) -> None:
        url = self.url
        parts = self._opaque_path
        assert parts is not None and isinstance(url.path, str)
        if c == "?":
            self._flush_opaque_path()
            url.query = ""
            self.state = State.QUERY
        elif c == "#":
            self._flush_opaque_path()
            url.fragment = ""
            self.state = State.FRAGMENT
        elif c == " ":
            self.error("invalid-URL-unit", "space in an opaque path")
            # A space right before '?' or '#' would otherwise end up as a
            # trailing space of the serialized path, which a re-parse strips.
            if self.remaining_starts_with("?") or self.remaining_starts_with("#"):
                parts.append("%20")
            else:
                parts.append(" ")
        elif c is not None:
            start, end = self._take_run(_RUN_END_OPAQUE_PATH)
            self._check_url_units(start, end)
            parts.append(utf8_percent_encode(self.input[start:end], C0_CONTROL))

    def query_state(self, c: str | None) -> None:
        url = self.url
        if (self.state_override is None and c == "#") or c is None:
            encode_set = SPECIAL_QUERY if url.is_special else QUERY
            url.query = (url.query or "") + utf8_percent_encode(self.buffer, encode_set)
            self.buffer = ""
            if c == "#":
                url.fragment = ""
                self.state = State.FRAGMENT
        else:
            if self.state_override is None:
                start, end = self._take_run(_RUN_END_QUERY)
            else:
                start, end = self.pointer, len(self.input)
                self.pointer = end - 1
            self._check_url_units(start, end)
            self.buffer += self.input[start:end]

    def fragment_state(self, c: str | None) -> None:
        if c is not None:
            start, end = self.pointer, len(self.input)
            self.pointer = end - 1
            self._check_url_units(start, end)
            self.url.fragment = ((self.url.fragment or "")
                                 + utf8_percent_encode(self.input[start:end], FRAGMENT))


# One handler per state; each method is named after its state in the standard
# ("scheme start state" -> scheme_start_state). The hostname state shares the
# host state's steps, as it does in the standard.
_HANDLERS: Final[dict[State, Callable[[BasicParser, str | None], None]]] = {
    state: getattr(BasicParser, "host_state" if state is State.HOSTNAME
                   else state.value.replace(" ", "_"))
    for state in State
}


def _describe_host(host: Host | None) -> str:
    if host is None:
        return "null"
    return f"{host.kind} {host.serialize()!r}"


def parse_record(text: str, base: URLRecord | None = None, *,
                 tracer: Tracer | None = None) -> ParseResult:
    """Run the basic URL parser on a scalar value string. Raises ParseFailure."""
    return BasicParser(text, base, tracer=tracer).run()


def try_parse_record(text: str, base: URLRecord | None = None) -> URLRecord | None:
    try:
        return parse_record(text, base).url
    except ParseFailure:
        return None


def run_state_override(text: str, url: URLRecord, state: State) -> None:
    """Run the parser in setter mode, modifying ``url`` in place.

    Failure is swallowed, as every URL setter in the standard does. The URL is
    NOT rolled back: the standard mutates it as parsing proceeds, so e.g. the
    host setter given "example.com:99999" still changes the hostname before
    the port is rejected, and the web-platform-tests check exactly that.
    """
    with contextlib.suppress(ParseFailure):
        BasicParser(text, url=url, state_override=state).run()
