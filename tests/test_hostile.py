"""Hostile input: empty, malformed, huge and ambiguous.

The rule for all of them: the parser either returns the standard's answer or
raises ``URLParseError`` naming the problem. Nothing else may escape (no
IndexError, UnicodeEncodeError, RecursionError, ValueError from int(), ...),
and nothing may take more than linear time.
"""

from __future__ import annotations

import contextlib
import time
from collections.abc import Callable

import pytest

from fingerpost import URL, URLParseError, URLSearchParams, parse
from fingerpost._host import is_url_code_point
from fingerpost._parser import _NOT_URL_UNIT, MAX_RECORDED_ERRORS

# --------------------------------------------------------------------- empty


@pytest.mark.parametrize("text", ["", " ", "\t\n\r", "\x00", "\x00 \x1f"],
                         ids=["empty", "space", "tab-newlines", "NUL", "C0-only"])
def test_empty_and_blank_input_fail_cleanly(text: str) -> None:
    with pytest.raises(URLParseError) as raised:
        URL(text)
    assert raised.value.code == "missing-scheme-non-relative-URL"


def test_empty_input_with_a_base_is_the_base_without_fragment() -> None:
    """``new URL("", base)`` is the base minus its fragment: easy to get wrong."""
    assert URL("", "https://example.org/a?b#c").href == "https://example.org/a?b"


@pytest.mark.parametrize("value", [None, b"https://example.org/", 42, ["https://e.org/"]],
                         ids=["None", "bytes", "int", "list"])
def test_wrong_types_raise_type_error_not_something_random(value: object) -> None:
    with pytest.raises(TypeError) as raised:
        URL(value)  # type: ignore[arg-type]
    assert "must be str" in str(raised.value)


def test_bytes_error_says_how_to_fix_it() -> None:
    with pytest.raises(TypeError, match="decode it first"):
        URL(b"https://example.org/")  # type: ignore[arg-type]


# ----------------------------------------------------------------- malformed


@pytest.mark.parametrize("text", [
    "http://a%2Fb/", "http://a%00b/", "http://a%40b/", "http://a<b/", "http://a%25b/",
    "http://a b/", "http://exa\x7fmple/",
], ids=["pct-2F", "pct-00", "pct-40", "less-than", "pct-25", "space", "DEL"])
def test_forbidden_domain_code_points_fail_even_when_percent_encoded(text: str) -> None:
    """Decoding %2F into a host would let 'a/b' smuggle a path into the host."""
    with pytest.raises(URLParseError) as raised:
        URL(text)
    assert raised.value.code == "domain-to-ASCII"


def test_lone_surrogates_become_replacement_characters() -> None:
    """Python strings, like JavaScript ones, can contain lone surrogates."""
    url = URL("https://example.org/\ud800?\udfff#\ud83d")
    assert url.pathname == "/%EF%BF%BD"
    assert url.search == "?%EF%BF%BD"
    assert url.hash == "#%EF%BF%BD"


def test_surrogate_pair_written_as_two_code_points_is_joined() -> None:
    """'\\ud83d\\ude00' is how a JS string holds U+1F600; it must not become two U+FFFD."""
    assert URL("https://example.org/\ud83d\ude00").pathname == "/%F0%9F%98%80"


def test_lone_surrogate_in_host_fails_instead_of_crashing() -> None:
    with pytest.raises(URLParseError):
        URL("https://exa\ud800mple.org/")


def test_url_search_params_tolerate_invalid_percent_utf8() -> None:
    params = URLSearchParams("a=%FF%FE&%C3=%")
    assert params.items() == [("a", "\ufffd\ufffd"), ("\ufffd", "%")]


# ---------------------------------------------------------------- ambiguous


@pytest.mark.parametrize(("text", "href"), [
    ("http://0x7f.1/", "http://127.0.0.1/"),
    ("http://2130706433/", "http://127.0.0.1/"),
    ("http://0177.0.0.1/", "http://127.0.0.1/"),
    ("http://127.1/", "http://127.0.0.1/"),
    ("http://0x7F000001/", "http://127.0.0.1/"),
    ("http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/"),
    ("http://[0:0:0:0:0:0:0:1]/", "http://[::1]/"),
], ids=["hex-dotted", "decimal", "octal", "short", "hex-whole", "v4-mapped-v6", "long-v6"])
def test_every_spelling_of_an_ip_address_is_normalized(text: str, href: str) -> None:
    """SSRF filters that compare host strings miss these; the parsed host is one value."""
    assert URL(text).href == href


@pytest.mark.parametrize(("text", "host"), [
    ("http://evil.example\\@good.example/", "evil.example"),
    ("http://good.example@evil.example/", "evil.example"),
    ("http://good.example:80@evil.example/", "evil.example"),
    ("http:\\\\evil.example\\", "evil.example"),
    ("http:/\\/evil.example/", "evil.example"),
    ("http://evil.example#@good.example/", "evil.example"),
    ("http://evil.example?@good.example/", "evil.example"),
], ids=["backslash-before-at", "userinfo", "userinfo-port", "backslashes", "slash-backslash",
        "hash-at", "query-at"])
def test_host_confusion_resolves_the_way_browsers_do(text: str, host: str) -> None:
    assert URL(text).hostname == host


# --------------------------------------------------------------------- huge


def test_port_with_thousands_of_leading_zeros_is_still_port_80() -> None:
    """Valid per the standard; also proves the digits never reach int() whole."""
    assert URL("https://example.org:" + "0" * 5000 + "443/").port == ""
    assert URL("http://example.org:" + "0" * 5000 + "8080/").port == "8080"


def test_huge_port_fails_as_out_of_range_not_as_int_digit_limit() -> None:
    """CPython refuses int() on decimal strings over 4300 digits (CVE-2020-10735)."""
    with pytest.raises(URLParseError) as raised:
        URL("https://example.org:" + "9" * 5000 + "/")
    assert raised.value.code == "port-out-of-range"


@pytest.mark.parametrize("text", ["http://" + "9" * 5000 + "/",
                                  "http://0x" + "f" * 5000 + "/",
                                  "http://0" + "7" * 5000 + "/",
                                  "http://1." + "9" * 5000 + "/"],
                         ids=["decimal", "hex", "octal", "last-part"])
def test_huge_ipv4_numbers_fail_as_out_of_range(text: str) -> None:
    with pytest.raises(URLParseError) as raised:
        URL(text)
    assert raised.value.code == "IPv4-out-of-range-part"


def test_ipv4_with_thousands_of_leading_zeros_parses() -> None:
    assert URL("http://0x" + "0" * 5000 + "7f.1/").hostname == "127.0.0.1"


def test_one_hundred_thousand_double_dots_climb_to_root() -> None:
    assert URL("https://example.org/a/b/" + "../" * 100_000 + "c").href == \
        "https://example.org/c"


def test_error_list_is_capped_but_counted() -> None:
    text = "https://example.org/" + " " * 5000 + "x"  # inner spaces: trailing ones are stripped
    url = URL(text)
    assert len(url.validation_errors) == MAX_RECORDED_ERRORS
    assert url.pathname == "/" + "%20" * 5000 + "x"
    assert not url.is_valid
    with pytest.raises(URLParseError):
        parse(text, strict=True)


Builder = Callable[[int], str]

LINEAR_CASES: dict[str, Builder] = {
    "path": lambda n: "https://e.org/" + "a" * n,
    "segments": lambda n: "https://e.org/" + "a/" * n,
    "dot-segments": lambda n: "https://e.org/" + "../" * n,
    "query": lambda n: "https://e.org/?" + "q=1&" * n,
    "fragment": lambda n: "https://e.org/#" + "f" * n,
    "opaque-path": lambda n: "mailto:" + "a b" * n,
    "credentials": lambda n: "https://" + "u:p@" * n + "e.org/",
    "host": lambda n: "https://" + "a." * n + "com/",
    "ipv6-colons": lambda n: "https://[" + ":" * n + "]/",
    "brackets": lambda n: "foo://" + "[" * n,
    "invalid-units": lambda n: "https://e.org/" + "<" * n,
    "tabs": lambda n: "https://e.org/" + "\t" * n + "x",
    "scheme-like": lambda n: "a" * n,
}


def _seconds(text: str) -> float:
    """CPU time of one parse.

    Process CPU time, not wall-clock time: other programs competing for the
    machine (a busy CI runner, a reviewer's laptop mid-build) stretch wall time
    unpredictably, but barely move the CPU time this process itself uses.
    """
    start = time.process_time()
    with contextlib.suppress(URLParseError):
        URL(text)
    return time.process_time() - start


@pytest.mark.slow
@pytest.mark.parametrize("name", sorted(LINEAR_CASES))
def test_parse_time_grows_linearly(name: str) -> None:
    """Quadrupling the input must not take ~16x longer (the quadratic signature).

    The bound is loose (under 8x) so a busy CI machine does not flake, yet a
    quadratic implementation lands far above it at these sizes.
    """
    build = LINEAR_CASES[name]
    small, large = build(50_000), build(200_000)
    _seconds(small)  # warm-up: first call pays for regex compilation and imports
    t_small = min(_seconds(small) for _ in range(3))
    t_large = min(_seconds(large) for _ in range(3))
    assert t_large < max(8 * t_small, 0.05), (t_small, t_large)


@pytest.mark.slow
def test_ten_megabyte_url_parses_in_seconds() -> None:
    text = "https://example.org/" + ("segment/" * 1_250_000)
    assert len(text) > 10_000_000
    assert _seconds(text) < 30


# ------------------------------------------------- internal predicate parity


def test_url_unit_regex_agrees_with_the_spec_predicate_on_every_code_point() -> None:
    """The fast regex and the spec-shaped predicate are checked on all 1,114,112 code points."""
    for cp in range(0x110000):
        ch = chr(cp)
        assert (_NOT_URL_UNIT.match(ch) is None) == (is_url_code_point(ch) or ch == "%"), hex(cp)
