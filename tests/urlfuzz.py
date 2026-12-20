"""A seeded generator of hostile URL-like strings for differential testing.

Inputs are assembled from pieces that are each known to be tricky for URL
parsers (backslashes, credentials, every IP spelling, dot segments, drive
letters, percent-escapes, IDNA, control characters...), then randomly mutated.
A quarter of the inputs are mutations of the WPT corpus itself, which keeps the
fuzzer close to the standard's own hard cases.

Everything is drawn from ``random.Random(seed)``, so a failing input can always
be regenerated from its seed and index.

Non-ASCII characters are limited to ones assigned in Unicode 15.0 or earlier,
so an IDNA disagreement can never come from the oracle simply predating a
newly assigned character.
"""

from __future__ import annotations

import json
import random
from collections.abc import Iterator
from pathlib import Path

SCHEMES = ["http", "https", "HTTP", "hTtPs", "ws", "wss", "ftp", "file", "FILE", "foo",
           "sc", "javascript", "data", "mailto", "blob", "git+ssh", "a1.+-", "h"]
SEPARATORS = ["://", ":/", ":", ":\\\\", ":/\\", ":///", ":////", ":\\/", "//", "/", "\\\\",
              ""]
USERINFO = ["", "", "", "user@", "user:pass@", ":@", "@", "u@v@", "a:b:c@", "%40@",
            "us\ter@", "\u00fc@", "@@", "user:@", ":pass@", "x\\@"]
HOSTS = [
    "example.com", "EXAMPLE.COM", "localhost", "LocalHost", "127.0.0.1", "0x7f.1", "0177.1",
    "4294967295", "4294967296", "1.2.3.4.5", "256.0.0.1", "1.256", "0x", "0x100000000",
    "09", "08.1", "[::1]", "[::ffff:1.2.3.4]", "[1:2:3:4:5:6:7:8]", "[1::2::3]", "[::1",
    "[0:0::1]", "[::127.0.0.1]", "[::127.0.0.01]", "[v1.foo]", "[::1]:8", "xn--fa-hia.example",
    "fa\u00df.example", "ex%41mple.com", "ex%zzmple", "b\u00fccher.example",
    "\uff25\uff38\uff21\uff2d\uff30\uff2c\uff25.com", "exa mple", "a<b", "a%2Fb",
    "\u2603.net", "xn--", "xn--a", "-x-.example", "a..b", "a.", "", ".", "..", "%30",
    "%e2%98%83", "\u00ad", "a\u200db", "\u0660\u0661\u0662", "example.com.", "1.2.3.", "0",
    "0.0.0.0", "[::]", "\uff10\uff58\uff17\uff46.1", "a%00b", "%41.com", "1.0x", "0x.0x.0",
    "\u05d0\u05d1.example", "a\u0301.example", "\u3002", "x\uff0ey", "123", "%31%32%33",
]
PORTS = ["", "", "", ":", ":80", ":443", ":8080", ":0", ":65535", ":65536", ":00080",
         ":-1", ":8a", ":99999999999", ": 80", ":21", "::"]
PATHS = ["", "/", "/a/b/c", "/./", "/../", "/a/../..", "/%2e/", "/%2E%2e/x", "/.%2e/",
         "/C|/", "/c:/x", "/a b", "/a%20b", "/\u00fc", "//", "/\\", "\\x\\y", "/a/./b/../c",
         "/%", "/%zz", "/\u0000", "/\t/", "/ ", "/{}`^", "/'\"<>", "C|", "c:/d", "..", ".",
         "%2e%2e", "/..//", "a/b"]
QUERIES = ["", "", "?", "?a=b", "?a=b&c", "?'", "?\"<>`", "?\u00fc", "? x", "?%", "?%zz",
           "?#"]
FRAGMENTS = ["", "", "#", "#f", "#a b", "#`", "#\u00fc", "#%", "##", "#?", "#<>"]
NOISE = ["\t", "\n", "\r", " ", "\x00", "\x1f", "\x7f", "%", "%2", "%41", "%2e", "\\", "/",
         "?", "#", "@", ":", "[", "]", "|", "^", "\u00fc", "\u00a0", "\ufeff", "\ud800",
         "\U0001f600", ".", "..", "\ufdd0", "\uffff", "xn--", "0x", "\u00ad", "\u200c"]
BASES = [None, None, "http://example.org/foo/bar", "https://user:pass@example.org:8443/a/b?c#d",
         "file:///C:/dir/file", "file://host/x/y", "file:///", "sc://h/a/b", "sc:opaque",
         "mailto:x@example.org", "about:blank", "http://[::1]/", "foo://host"]

_WPT = Path(__file__).parent / "wpt" / "urltestdata.json"


def _wpt_inputs() -> list[str]:
    with open(_WPT, encoding="utf-8") as handle:
        return [c["input"] for c in json.load(handle) if isinstance(c, dict)]


def _mutate(rng: random.Random, text: str) -> str:
    chars = list(text)
    for _ in range(rng.randint(1, 3)):
        operation = rng.random()
        position = rng.randint(0, len(chars))
        if operation < 0.5 or not chars:
            chars[position:position] = list(rng.choice(NOISE))
        elif operation < 0.75:
            del chars[min(position, len(chars) - 1)]
        else:
            chars[min(position, len(chars) - 1)] = rng.choice(NOISE)
    return "".join(chars)


def _assemble(rng: random.Random) -> str:
    parts = [rng.choice(SCHEMES) + rng.choice(SEPARATORS) if rng.random() < 0.8 else ""]
    parts.append(rng.choice(USERINFO))
    parts.append(rng.choice(HOSTS))
    parts.append(rng.choice(PORTS))
    parts.append(rng.choice(PATHS))
    parts.append(rng.choice(QUERIES))
    parts.append(rng.choice(FRAGMENTS))
    text = "".join(parts)
    if rng.random() < 0.15:
        text = rng.choice([" ", "\t", "\x00", "\n "]) + text + rng.choice(["", " ", "\x1f"])
    return text


def generate(seed: int, count: int) -> Iterator[tuple[str, str | None]]:
    """Yield ``count`` (input, base) pairs, deterministically for a given seed."""
    rng = random.Random(seed)
    corpus = _wpt_inputs()
    for _ in range(count):
        if rng.random() < 0.25:
            text = _mutate(rng, rng.choice(corpus))
        else:
            text = _assemble(rng)
            if rng.random() < 0.4:
                text = _mutate(rng, text)
        yield text, rng.choice(BASES)
