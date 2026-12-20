"""The URL class: the standard's API (§6.1) with Python naming."""

from __future__ import annotations

from typing import Any

from ._errors import StrictModeError, URLParseError, ValidationError
from ._parser import ParseFailure, ParseResult, State, parse_record, run_state_override
from ._percent import USERINFO, to_scalar_values, utf8_percent_encode
from ._record import URLRecord, origin_of, serialize, serialize_path
from ._search import URLSearchParams


def _coerce(value: object, what: str) -> str:
    """Accept a str or a URL (which stands for its href, as in JavaScript)."""
    if isinstance(value, URL):
        return value.href
    if isinstance(value, str):
        return to_scalar_values(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{what} must be str, not {type(value).__name__}; decode it first "
                        "(URLs are text, and guessing an encoding here would hide bugs)")
    raise TypeError(f"{what} must be str or URL, not {type(value).__name__}")


def _api_parse(url: object, base: object = None) -> ParseResult:
    """The API URL parser: parse ``base`` first (if given), then ``url`` against it."""
    text = _coerce(url, "url")
    parsed_base: URLRecord | None = None
    if base is not None:
        base_text = _coerce(base, "base")
        try:
            parsed_base = parse_record(base_text).url
        except ParseFailure as exc:
            assert exc.error is not None
            error = ValidationError(exc.error.code, None, f"base URL: {exc.error.detail}".strip())
            raise URLParseError(error, base_text, (error,)) from None
    try:
        return parse_record(text, parsed_base)
    except ParseFailure as exc:
        assert exc.error is not None, "a top-level parse always fails with a named error"
        raise URLParseError(exc.error, text, exc.errors, exc.dropped_errors) from None


class URL:
    """A parsed URL that behaves exactly like ``new URL()`` in a browser.

    >>> url = URL("HTTP://EXAMPLE.com:80/a/./b/../c?q=1#top")
    >>> url.href
    'http://example.com/a/c?q=1#top'

    Raises ``URLParseError`` (a ``ValueError``) where the browser throws a
    ``TypeError``. Every attribute that browsers let you set can be set here,
    with the same (sometimes surprising) rules; see ``tests/wpt`` for the
    standard's own expectations.
    """

    __slots__ = ("_dropped", "_errors", "_record", "_search_params")

    def __init__(self, url: str | URL, base: str | URL | None = None) -> None:
        result = _api_parse(url, base)
        self._initialize(result.url, result.errors, result.dropped_errors)

    def _initialize(self, record: URLRecord, errors: tuple[ValidationError, ...],
                    dropped: int) -> None:
        self._record = record
        self._errors = errors
        self._dropped = dropped
        # Created on first access: most callers never touch search_params, and
        # building it means parsing the whole query a second time.
        self._search_params: URLSearchParams | None = None

    def _set_query(self, query: str | None) -> None:
        self._record.query = query

    @classmethod
    def parse(cls, url: str | URL, base: str | URL | None = None) -> URL | None:
        """Like the constructor, but returns None instead of raising on failure."""
        try:
            return cls(url, base)
        except URLParseError:
            return None

    @classmethod
    def can_parse(cls, url: str | URL, base: str | URL | None = None) -> bool:
        try:
            _api_parse(url, base)
        except URLParseError:
            return False
        return True

    # ------------------------------------------------------------- diagnostics

    @property
    def validation_errors(self) -> tuple[ValidationError, ...]:
        """Non-fatal problems the parser repaired, in the order the parser met them.

        That is input order, except that problems found by the pre-pass
        (leading/trailing C0 controls and spaces, tabs and newlines) come first,
        as in the standard.

        Empty means the input was a *valid URL string*: exactly what the
        standard requires, nothing a browser had to fix up. Only the parse
        that created this object is reported; setters do not add to it.
        """
        return self._errors

    @property
    def validation_error_count(self) -> int:
        """All validation errors of the parse, including those past the recording cap."""
        return len(self._errors) + self._dropped

    @property
    def is_valid(self) -> bool:
        return not self._errors and not self._dropped

    @property
    def record(self) -> URLRecord:
        """A copy of the underlying URL record (scheme, host object, path list, ...)."""
        return self._record.copy()

    # ------------------------------------------------------------------ href

    @property
    def href(self) -> str:
        return serialize(self._record)

    @href.setter
    def href(self, value: str) -> None:
        text = _coerce(value, "href")
        try:
            result = parse_record(text)
        except ParseFailure as exc:
            assert exc.error is not None
            raise URLParseError(exc.error, text, exc.errors, exc.dropped_errors) from None
        self._record = result.url
        # A new href is a new parse, so its diagnostics replace the old ones.
        self._errors = result.errors
        self._dropped = result.dropped_errors
        if self._search_params is not None:
            self._search_params._replace_from_query(result.url.query)

    def to_json(self) -> str:
        return self.href

    def __str__(self) -> str:
        return self.href

    def __repr__(self) -> str:
        return f"URL({self.href!r})"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, URL):
            return NotImplemented
        return self.href == other.href

    # Equal URLs compare equal, but a URL is mutable (every setter changes it),
    # so it is not hashable, like list and dict. Use ``url.href`` as a key.
    __hash__ = None  # type: ignore[assignment]

    def __copy__(self) -> URL:
        clone = URL.__new__(URL)
        clone._initialize(self._record.copy(), self._errors, self._dropped)
        return clone

    def __deepcopy__(self, memo: dict[int, object]) -> URL:
        return self.__copy__()

    # ----------------------------------------------------------- components

    @property
    def origin(self) -> str:
        return origin_of(self._record).serialize()

    @property
    def protocol(self) -> str:
        return self._record.scheme + ":"

    @protocol.setter
    def protocol(self, value: str) -> None:
        run_state_override(_coerce(value, "protocol") + ":", self._record, State.SCHEME_START)

    @property
    def username(self) -> str:
        return self._record.username

    @username.setter
    def username(self, value: str) -> None:
        text = _coerce(value, "username")
        if not self._record.cannot_have_username_password_port:
            self._record.username = utf8_percent_encode(text, USERINFO)

    @property
    def password(self) -> str:
        return self._record.password

    @password.setter
    def password(self, value: str) -> None:
        text = _coerce(value, "password")
        if not self._record.cannot_have_username_password_port:
            self._record.password = utf8_percent_encode(text, USERINFO)

    @property
    def host(self) -> str:
        record = self._record
        if record.host is None:
            return ""
        if record.port is None:
            return record.host.serialize()
        return f"{record.host.serialize()}:{record.port}"

    @host.setter
    def host(self, value: str) -> None:
        text = _coerce(value, "host")
        if not self._record.has_opaque_path:
            run_state_override(text, self._record, State.HOST)

    @property
    def hostname(self) -> str:
        host = self._record.host
        return "" if host is None else host.serialize()

    @hostname.setter
    def hostname(self, value: str) -> None:
        text = _coerce(value, "hostname")
        if not self._record.has_opaque_path:
            run_state_override(text, self._record, State.HOSTNAME)

    @property
    def port(self) -> str:
        port = self._record.port
        return "" if port is None else str(port)

    @port.setter
    def port(self, value: str | int) -> None:
        # Browsers stringify numbers passed to the port setter; so do we.
        text = str(value) if isinstance(value, int) and not isinstance(value, bool) \
            else _coerce(value, "port")
        record = self._record
        if record.cannot_have_username_password_port:
            return
        if text == "":
            record.port = None
        else:
            run_state_override(text, record, State.PORT)

    @property
    def pathname(self) -> str:
        return serialize_path(self._record)

    @pathname.setter
    def pathname(self, value: str) -> None:
        text = _coerce(value, "pathname")
        record = self._record
        if record.has_opaque_path:
            return
        record.path = []
        run_state_override(text, record, State.PATH_START)

    @property
    def search(self) -> str:
        query = self._record.query
        return "" if not query else "?" + query

    @search.setter
    def search(self, value: str) -> None:
        text = _coerce(value, "search")
        record = self._record
        if text == "":
            record.query = None
            if self._search_params is not None:
                self._search_params._replace_from_query(None)
            return
        record.query = ""
        run_state_override(text[1:] if text.startswith("?") else text, record, State.QUERY)
        if self._search_params is not None:
            self._search_params._replace_from_query(record.query)

    @property
    def search_params(self) -> URLSearchParams:
        if self._search_params is None:
            self._search_params = URLSearchParams._attached(self._record.query, self._set_query)
        return self._search_params

    @property
    def hash(self) -> str:
        fragment = self._record.fragment
        return "" if not fragment else "#" + fragment

    @hash.setter
    def hash(self, value: str) -> None:
        text = _coerce(value, "hash")
        record = self._record
        if text == "":
            record.fragment = None
            return
        record.fragment = ""
        run_state_override(text[1:] if text.startswith("#") else text, record, State.FRAGMENT)

    # ------------------------------------------------------------- extras

    def components(self) -> dict[str, Any]:
        """All getters at once, plus the host kind; handy for JSON output and diffs."""
        host = self._record.host
        return {
            "href": self.href,
            "origin": self.origin,
            "protocol": self.protocol,
            "username": self.username,
            "password": self.password,
            "host": self.host,
            "hostname": self.hostname,
            "host_kind": None if host is None else host.kind,
            "port": self.port,
            "pathname": self.pathname,
            "search": self.search,
            "hash": self.hash,
        }


def parse(url: str | URL, base: str | URL | None = None, *, strict: bool = False) -> URL:
    """Parse ``url`` (optionally against ``base``) the way a browser does.

    With ``strict=True`` the input must also be a *valid URL string*: any
    validation error a browser would silently repair raises ``StrictModeError``
    naming it and pointing at it.
    """
    result = URL(url, base)
    if strict and result.validation_errors:
        first = result.validation_errors[0]
        raise StrictModeError(first, _coerce(url, "url"), result.validation_errors)
    return result


def can_parse(url: str | URL, base: str | URL | None = None) -> bool:
    return URL.can_parse(url, base)
