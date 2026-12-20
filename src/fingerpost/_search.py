"""application/x-www-form-urlencoded and URLSearchParams (URL Standard §5, §6.2)."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Final

from ._percent import FORM_URLENCODED, percent_decode, to_scalar_values, utf8_percent_encode

_MISSING: Final = object()


def parse_form_urlencoded(text: str) -> list[tuple[str, str]]:
    """The application/x-www-form-urlencoded string parser.

    Works on bytes, as the standard does: '+' becomes a space before
    percent-decoding, so '%2B' survives as a literal '+', and invalid UTF-8
    produced by percent-decoding becomes U+FFFD instead of raising.
    """
    output: list[tuple[str, str]] = []
    for chunk in to_scalar_values(text).encode("utf-8").split(b"&"):
        if not chunk:
            continue
        name, sep, value = chunk.partition(b"=")
        if not sep:
            value = b""
        output.append((
            percent_decode(name.replace(b"+", b" ")).decode("utf-8", "replace"),
            percent_decode(value.replace(b"+", b" ")).decode("utf-8", "replace"),
        ))
    return output


def serialize_form_urlencoded(pairs: Iterable[tuple[str, str]]) -> str:
    """The application/x-www-form-urlencoded serializer (UTF-8)."""
    return "&".join(
        utf8_percent_encode(name, FORM_URLENCODED, space_as_plus=True) + "="
        + utf8_percent_encode(value, FORM_URLENCODED, space_as_plus=True)
        for name, value in pairs
    )


def _utf16_code_units(text: str) -> bytes:
    # The standard sorts by UTF-16 code units, not code points: U+1F600 is
    # stored as D83D DE00 and therefore sorts BEFORE U+FFFD. Big-endian UTF-16
    # bytes compare in exactly code-unit order.
    return text.encode("utf-16-be", "surrogatepass")


def _as_usv(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{what} must be str, not {type(value).__name__}")
    return to_scalar_values(value)


class URLSearchParams:
    """A mutable, ordered multi-map of query parameters, as in browsers.

    ``URLSearchParams("a=1&b=2&a=3")``, ``URLSearchParams({"a": "1"})`` and
    ``URLSearchParams([("a", "1"), ("a", "2")])`` are all accepted. When it
    belongs to a URL (``url.search_params``), every change rewrites that URL's
    query immediately.
    """

    __slots__ = ("_list", "_on_change")

    def __init__(self, init: str | Mapping[str, str] | Iterable[Iterable[str]] = "") -> None:
        self._list: list[tuple[str, str]] = []
        self._on_change: Callable[[str | None], None] | None = None
        if isinstance(init, str):
            text = to_scalar_values(init)
            self._list = parse_form_urlencoded(text[1:] if text.startswith("?") else text)
        elif isinstance(init, URLSearchParams):
            self._list = list(init._list)
        elif isinstance(init, Mapping):
            for name, value in init.items():
                self._list.append((_as_usv(name, "name"), _as_usv(value, "value")))
        elif isinstance(init, (bytes, bytearray)):
            raise TypeError("URLSearchParams() takes str, not bytes; decode it first")
        else:
            for pair in init:
                items = [pair] if isinstance(pair, str) else list(pair)
                if len(items) != 2:
                    raise TypeError(
                        f"each pair must have exactly 2 items, got {len(items)}: {pair!r}")
                self._list.append((_as_usv(items[0], "name"), _as_usv(items[1], "value")))

    # Internal hooks used by URL ------------------------------------------------

    @classmethod
    def _attached(cls, query: str | None,
                  on_change: Callable[[str | None], None]) -> URLSearchParams:
        params = cls()
        params._list = parse_form_urlencoded(query) if query else []
        params._on_change = on_change
        return params

    def _replace_from_query(self, query: str | None) -> None:
        self._list = parse_form_urlencoded(query) if query else []

    def _update(self) -> None:
        if self._on_change is not None:
            serialized = serialize_form_urlencoded(self._list)
            self._on_change(serialized or None)

    # Public API ----------------------------------------------------------------

    @property
    def size(self) -> int:
        return len(self._list)

    def __len__(self) -> int:
        return len(self._list)

    def append(self, name: str, value: str) -> None:
        self._list.append((_as_usv(name, "name"), _as_usv(value, "value")))
        self._update()

    def delete(self, name: str, value: object = _MISSING) -> None:
        name = _as_usv(name, "name")
        if value is _MISSING:
            self._list = [pair for pair in self._list if pair[0] != name]
        else:
            wanted = _as_usv(value, "value")
            self._list = [pair for pair in self._list if pair != (name, wanted)]
        self._update()

    def get(self, name: str) -> str | None:
        name = _as_usv(name, "name")
        return next((v for n, v in self._list if n == name), None)

    def get_all(self, name: str) -> list[str]:
        name = _as_usv(name, "name")
        return [v for n, v in self._list if n == name]

    def has(self, name: str, value: object = _MISSING) -> bool:
        name = _as_usv(name, "name")
        if value is _MISSING:
            return any(n == name for n, _ in self._list)
        return (name, _as_usv(value, "value")) in self._list

    def set(self, name: str, value: str) -> None:
        name, value = _as_usv(name, "name"), _as_usv(value, "value")
        result: list[tuple[str, str]] = []
        replaced = False
        for pair in self._list:
            if pair[0] != name:
                result.append(pair)
            elif not replaced:
                result.append((name, value))
                replaced = True
        if not replaced:
            result.append((name, value))
        self._list = result
        self._update()

    def sort(self) -> None:
        """Stable sort by name, comparing UTF-16 code units like browsers do."""
        self._list.sort(key=lambda pair: _utf16_code_units(pair[0]))
        self._update()

    def __iter__(self) -> Iterator[tuple[str, str]]:
        return iter(list(self._list))

    def items(self) -> list[tuple[str, str]]:
        return list(self._list)

    def keys(self) -> list[str]:
        return [n for n, _ in self._list]

    def values(self) -> list[str]:
        return [v for _, v in self._list]

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.has(name)

    def __str__(self) -> str:
        return serialize_form_urlencoded(self._list)

    def __repr__(self) -> str:
        return f"URLSearchParams({str(self)!r})"

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, URLSearchParams):
            return NotImplemented
        return self._list == other._list

    __hash__ = None  # type: ignore[assignment]  # mutable
