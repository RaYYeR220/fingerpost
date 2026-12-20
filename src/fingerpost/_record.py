"""The URL record, its serializer and its origin (URL Standard §4.1, §4.2, §4.5, §4.7)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final

from ._host import EmptyHost, Host
from ._infra import ASCII_ALPHA

SPECIAL_SCHEMES: Final[dict[str, int | None]] = {
    "ftp": 21,
    "file": None,
    "http": 80,
    "https": 443,
    "ws": 80,
    "wss": 443,
}


def default_port(scheme: str) -> int | None:
    return SPECIAL_SCHEMES.get(scheme)


@dataclass(slots=True)
class URLRecord:
    """The standard's URL struct. ``path`` is a list of segments, or a str for an opaque path."""

    scheme: str = ""
    username: str = ""
    password: str = ""
    host: Host | None = None
    port: int | None = None
    path: list[str] | str = field(default_factory=list)
    query: str | None = None
    fragment: str | None = None

    @property
    def is_special(self) -> bool:
        return self.scheme in SPECIAL_SCHEMES

    @property
    def includes_credentials(self) -> bool:
        return self.username != "" or self.password != ""

    @property
    def has_opaque_path(self) -> bool:
        return isinstance(self.path, str)

    @property
    def cannot_have_username_password_port(self) -> bool:
        return self.host is None or isinstance(self.host, EmptyHost) or self.scheme == "file"

    def copy(self) -> URLRecord:
        path = self.path if isinstance(self.path, str) else list(self.path)
        return URLRecord(self.scheme, self.username, self.password, self.host,
                         self.port, path, self.query, self.fragment)

    def shorten_path(self) -> None:
        """Remove the last path segment, except a lone normalized drive letter in a file URL."""
        path = self.path
        assert isinstance(path, list)
        if (self.scheme == "file" and len(path) == 1
                and is_normalized_windows_drive_letter(path[0])):
            return
        if path:
            path.pop()




def is_windows_drive_letter(text: str) -> bool:
    return len(text) == 2 and text[0] in ASCII_ALPHA and text[1] in ":|"


def is_normalized_windows_drive_letter(text: str) -> bool:
    return len(text) == 2 and text[0] in ASCII_ALPHA and text[1] == ":"


def starts_with_windows_drive_letter(text: str, start: int = 0) -> bool:
    """Does ``text[start:]`` start with a Windows drive letter (§4.2)?"""
    if len(text) - start < 2 or not is_windows_drive_letter(text[start : start + 2]):
        return False
    return len(text) - start == 2 or text[start + 2] in "/\\?#"


def serialize_path(url: URLRecord) -> str:
    if isinstance(url.path, str):
        return url.path
    return "".join("/" + segment for segment in url.path)


def serialize(url: URLRecord, *, exclude_fragment: bool = False) -> str:
    """The URL serializer."""
    out = [url.scheme, ":"]
    if url.host is not None:
        out.append("//")
        if url.includes_credentials:
            out.append(url.username)
            if url.password:
                out.append(":" + url.password)
            out.append("@")
        out.append(url.host.serialize())
        if url.port is not None:
            out.append(":" + str(url.port))
    elif isinstance(url.path, list) and len(url.path) > 1 and url.path[0] == "":
        # Without this, "web+demo:/.//not-a-host/" would serialize to
        # "web+demo://not-a-host/" and re-parse with a host it never had.
        out.append("/.")
    out.append(serialize_path(url))
    if url.query is not None:
        out.append("?" + url.query)
    if not exclude_fragment and url.fragment is not None:
        out.append("#" + url.fragment)
    return "".join(out)


@dataclass(frozen=True, slots=True)
class Origin:
    """A tuple origin, or an opaque origin when ``scheme`` is None.

    Every opaque origin is unique: it equals itself and nothing else (HTML,
    "same origin"), which is why ``__eq__`` compares identity for them instead
    of relying on the dataclass default.
    """

    scheme: str | None = None
    host: Host | None = None
    port: int | None = None

    @property
    def is_opaque(self) -> bool:
        return self.scheme is None

    def serialize(self) -> str:
        if self.scheme is None or self.host is None:
            return "null"
        result = f"{self.scheme}://{self.host.serialize()}"
        if self.port is not None:
            result += f":{self.port}"
        return result

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Origin):
            return NotImplemented
        if self.is_opaque or other.is_opaque:
            return self is other
        return (self.scheme, self.host, self.port) == (other.scheme, other.host, other.port)

    def __hash__(self) -> int:
        return hash((self.scheme, self.host, self.port)) if not self.is_opaque else id(self)


def origin_of(url: URLRecord) -> Origin:
    """The origin of ``url`` (§4.7). ``blob:`` URLs take the origin of the URL in their path.

    Blob URL entries (the blob URL store) only exist inside a browser, so a
    ``blob:`` URL here is always resolved through its path, which is what the
    standard does when the entry is null.
    """
    scheme = url.scheme
    if scheme == "blob":
        from ._parser import try_parse_record  # local import: parser depends on this module

        inner = try_parse_record(serialize_path(url))
        if inner is not None and inner.scheme in ("http", "https", "file"):
            return origin_of(inner)
        return Origin()
    if scheme in ("ftp", "http", "https", "ws", "wss"):
        return Origin(scheme, url.host, url.port)
    # "file" origins are left "as an exercise to the reader" by the standard;
    # browsers (and Node) report an opaque origin, serialized as "null".
    return Origin()
