"""Fingerpost: URL parsing that agrees with your browser.

A complete implementation of the WHATWG URL Standard (the algorithm every
browser and Node.js use) in pure Python, with no runtime dependencies.

    >>> from fingerpost import URL
    >>> URL("http:\\\\\\\\evil.example\\\\path", "https://example.org/").href
    'http://evil.example/path'

Python's ``urllib.parse`` follows RFC 3986 and reads that same string as a
path on example.org. That gap is what ``fingerpost diff`` reports.
"""

from ._errors import ERRORS, ErrorInfo, StrictModeError, URLParseError, ValidationError
from ._host import Domain, EmptyHost, Host, IPv4Address, IPv6Address, OpaqueHost
from ._record import Origin
from ._search import URLSearchParams
from ._url import URL, can_parse, parse

__all__ = [
    "ERRORS",
    "URL",
    "Domain",
    "EmptyHost",
    "ErrorInfo",
    "Host",
    "IPv4Address",
    "IPv6Address",
    "OpaqueHost",
    "Origin",
    "StrictModeError",
    "URLParseError",
    "URLSearchParams",
    "ValidationError",
    "can_parse",
    "parse",
]

__version__ = "0.1.0"
