"""Cases the web-platform-tests corpus does not exercise, found by mutation testing.

Mutation testing (see ``pyproject.toml``, ``results/mutation.json``) changes the
code one small edit at a time and reruns the conformance suites; a change that
no test notices points at behaviour nothing checks. Each test here closes one
such gap. The expected values are derived by hand from the cited steps of the
URL Standard (for origins, the HTML Standard; for Python-only API such as
copies and ``components()``, the documented contract), not by running the
parser and copying its output.

Error indexes follow the library's rule: the index, in the string as written,
of the code point the parser was looking at (c) when it recorded the error.

Where a hand-derived expectation disagrees with the parser, the test is kept
and marked ``xfail(strict=True)`` with the reason, instead of being changed to
match: it records a suspected bug, and turns into a failure once fixed. (The two
such tests this produced were real bugs; both are fixed and the marks removed.)
"""

from __future__ import annotations

import copy
from typing import NamedTuple

import pytest

from fingerpost import (
    URL,
    Domain,
    Origin,
    StrictModeError,
    URLParseError,
    can_parse,
    parse,
)
from fingerpost._percent import (
    C0_CONTROL,
    COMPONENT,
    FORM_URLENCODED,
    FRAGMENT,
    PATH,
    QUERY,
    SPECIAL_QUERY,
    USERINFO,
    PercentEncodeSet,
    utf8_percent_encode,
)


@pytest.mark.parametrize("text", [
    "https://1.2.3.4/",
    "https://255.255.255.255/",
    "https://0.0.0.0/",
    "http://[::1]/",
    "http://[1:2:3:4:5:6:7:8]/",
    "http://[::ffff:1.2.3.4]/",
    "https://example.org:8080/a/b?c=d#e",
    "file:///C:/dir/file.txt",
    "mailto:someone@example.org",
    "https://example.org/%41/?q=%42#%43",
    "foo://example.org/x",
    "foo://a%41/x",
    "http://[10:0::255.255.255.255]/",
], ids=["ipv4", "ipv4-max", "ipv4-zero", "ipv6-loopback", "ipv6-full", "ipv6-mapped",
        "all-parts", "file-drive", "opaque", "percent-encoded-bytes", "opaque-host",
        "opaque-host-percent-encoded-byte", "ipv6-shortest-pieces-and-ipv4"])
def test_valid_url_strings_record_no_validation_errors(text: str) -> None:
    """§4.3: these are valid URL strings, so the parser must record nothing.

    A four-part decimal IPv4 address in particular must not trigger
    IPv4-too-few-parts (IPv4 parser step 3: "fewer than 4" parts).

    A '%' followed by two ASCII hex digits is a percent-encoded byte, which is a
    URL unit (§4.3), wherever it sits: right before a '/', at the very end of the
    input, or in an opaque host ("one or more URL units excluding forbidden host
    code points"). The path, query and fragment states only complain when
    "remaining does not start with two ASCII hex digits".

    In the IPv6 parser, '10' and '0' are shortest-form pieces: the
    IPv6-piece-leading-zero check needs "length greater than 1 and value less
    than 0x10^(length - 1)", and 0x10 is not less than 0x10^1. In the IPv4 part,
    255 is allowed ("If ipv4Piece is greater than 255 ... failure").
    """
    url = URL(text)
    assert url.validation_errors == ()
    assert url.validation_error_count == 0


@pytest.mark.parametrize("text", [
    "http://example.com/x", "//example.com/x", "/x", "x", "?q", "#f",
], ids=["same-scheme-absolute", "scheme-relative", "path-absolute", "path-relative",
        "query-only", "fragment-only"])
def test_valid_relative_references_record_no_validation_errors(text: str) -> None:
    """§4.3: valid relative-URL-with-fragment strings against a special base.

    "http://..." against an http base goes through the special relative or
    authority state, which only records an error when the two slashes are
    missing; "//..." reaches the relative slash state, which records
    invalid-reverse-solidus only "if c is U+005C (\\)".
    """
    url = URL(text, "http://example.org/a/b")
    assert url.validation_errors == ()


class Site(NamedTuple):
    """An input that records exactly ``errors`` and parses to ``href``."""

    input: str
    base: str | None
    href: str
    errors: list[tuple[str, int]]


# Each place in the basic URL parser that records a non-fatal validation error,
# with the complete list of errors the input produces: (code, index into the
# input). The index is that of c, the code point the state was looking at when
# it recorded the error (EOF counts as the index just past the input).
ERROR_SITES = {
    "file-scheme-without-slashes": Site(
        # scheme state: "If url's scheme is "file": If remaining does not start
        # with "//", special-scheme-missing-following-solidus validation error."
        # c is the ':' at 4; remaining starts at 5.
        "file:/x", None, "file:///x", [("special-scheme-missing-following-solidus", 5)]),
    "special-relative-or-authority": Site(
        # special relative or authority state: c is the '/' at 5 and remaining
        # does not start with '/': "Otherwise, special-scheme-missing-following-solidus".
        "http:/x", "http://example.org/", "http://example.org/x",
        [("special-scheme-missing-following-solidus", 5)]),
    "special-authority-ignore-slashes": Site(
        # special authority ignore slashes state: a third '/' (index 7) is
        # "Otherwise, special-scheme-missing-following-solidus validation error."
        "http:///x", None, "http://x/", [("special-scheme-missing-following-solidus", 7)]),
    "relative-state-backslash": Site(
        # relative state: "url is special and c is U+005C (\\), invalid-reverse-solidus".
        "\\x", "http://example.org/a", "http://example.org/x",
        [("invalid-reverse-solidus", 0)]),
    "relative-slash-state-backslash": Site(
        # relative slash state: "If c is U+005C (\\), invalid-reverse-solidus".
        "/\\x", "http://example.org/a", "http://x/", [("invalid-reverse-solidus", 1)]),
    "file-state-backslash": Site(
        # file state: "If c is U+005C (\\), invalid-reverse-solidus validation error."
        "\\x", "file:///a", "file:///x", [("invalid-reverse-solidus", 0)]),
    "file-slash-state-backslash": Site(
        # file slash state: "If c is U+005C (\\), invalid-reverse-solidus validation error."
        "/\\h/p", "file:///a", "file://h/p", [("invalid-reverse-solidus", 1)]),
    "path-state-backslash": Site(
        # path state: "If url is special and c is U+005C (\\), invalid-reverse-solidus".
        "http://example.org/a\\b", None, "http://example.org/a/b",
        [("invalid-reverse-solidus", 20)]),
    "opaque-path-space": Site(
        # opaque path state: "Otherwise, if c is U+0020 SPACE: Invalid-URL-unit".
        "sc:a b", None, "sc:a b", [("invalid-URL-unit", 4)]),
    "one-leading-space": Site(
        # basic URL parser step 1.2: "If input contains any leading or trailing
        # C0 control or space, invalid-URL-unit validation error." One is enough.
        " http://example.org/", None, "http://example.org/", [("invalid-URL-unit", 0)]),
    "trailing-space-only": Site(
        # The same step for a trailing space: it points at the space itself.
        "http://example.org/ ", None, "http://example.org/", [("invalid-URL-unit", 19)]),
    "index-after-two-removed-code-points": Site(
        # Step 2 (tab or newline) points at the first one; the '<' after both is
        # still reported at its index in the input as written (22), not in the
        # input with the tab and newline removed (20).
        "https://example.org/\t\n<", None, "https://example.org/%3C",
        [("invalid-URL-unit", 20), ("invalid-URL-unit", 22)]),
    "percent-in-a-later-segment-only": Site(
        # path state: the '%' check runs for c, so a segment without '%' records
        # nothing and the bad '%' in the next segment is reported once.
        "https://example.org/a/b%zz", None, "https://example.org/a/b%zz",
        [("invalid-URL-unit", 23)]),
    "every-bad-percent-in-one-segment": Site(
        # Each '%' is its own c: '%' then '%z' (20), '%zz' (21), '%zz' (24), '%zz' (27).
        "https://example.org/%%zz%zz%zz", None, "https://example.org/%%zz%zz%zz",
        [("invalid-URL-unit", 20), ("invalid-URL-unit", 21), ("invalid-URL-unit", 24),
         ("invalid-URL-unit", 27)]),
}


@pytest.mark.parametrize("site", list(ERROR_SITES.values()), ids=list(ERROR_SITES))
def test_each_error_site_records_its_code_at_its_index(site: Site) -> None:
    url = URL(site.input, site.base)
    assert url.href == site.href
    assert [(e.code, e.position) for e in url.validation_errors] == site.errors


@pytest.mark.parametrize(("text", "position"), [
    ("http://?x", 7), ("http://", 7),
], ids=["before-query", "at-eof"])
def test_special_url_with_an_empty_host_fails_where_the_host_ends(text: str,
                                                                   position: int) -> None:
    """host state: c is '?' or EOF, "If url is special and buffer is the empty
    string, host-missing validation error, return failure." EOF is the index
    just past the input."""
    with pytest.raises(URLParseError) as raised:
        URL(text)
    assert (raised.value.code, raised.value.position) == ("host-missing", position)
    assert [(e.code, e.position) for e in raised.value.errors] == [("host-missing", position)]


def test_backslash_ends_the_port_of_a_special_url() -> None:
    """Port state: "url is special and c is U+005C (\\)" ends the port like '/'.

    The port 80 is the default, so it becomes null; the path start state then
    records invalid-reverse-solidus for the same backslash.
    """
    url = URL("http://example.com:80\\x")
    assert url.href == "http://example.com/x"
    assert [(e.code, e.position) for e in url.validation_errors] == [
        ("invalid-reverse-solidus", 21)]


def test_backslash_does_not_end_the_port_of_a_non_special_url() -> None:
    """For a non-special URL '\\' is an ordinary code point, so the port state fails."""
    with pytest.raises(URLParseError) as raised:
        URL("foo://h:80\\x")
    assert raised.value.code == "port-invalid"
    assert raised.value.position == 10


def test_ipv6_with_seven_pieces_after_leading_compression() -> None:
    """IPv6 parser: '::' first sets compress = 1, then seven pieces fill indexes 1-7.

    Piece 0 is the only zero, a run of one, so the serializer does not compress
    it (RFC 5952 §4.2.2).
    """
    assert URL("http://[::1:2:3:4:5:6:7]/").hostname == "[0:1:2:3:4:5:6:7]"
    with pytest.raises(URLParseError) as raised:
        URL("http://[::1:2:3:4:5:6:7:8]/")
    assert raised.value.code == "IPv6-too-many-pieces"


def test_ipv6_piece_has_at_most_four_hex_digits() -> None:
    """IPv6 parser: at most 4 hex digits are read per piece; a fifth is then neither
    '.', ':' nor EOF, which is IPv6-invalid-code-point (pointing at the fifth digit)."""
    with pytest.raises(URLParseError) as raised:
        URL("http://[::12345]/")
    assert raised.value.code == "IPv6-invalid-code-point"
    assert raised.value.position == 14


@pytest.mark.parametrize(("text", "count"), [
    ("https://example.org/" + " " * 5000 + "x", 5000),
    ("https://example.org/?" + "<" * 3000, 3000),
    ("https://example.org/#" + "\u0000" * 1500 + "`" * 1500, 3000),
    ("sc:" + "a " * 1500 + "a", 1500),
], ids=["path-spaces", "query-less-than", "fragment-nul-backtick", "opaque-path-spaces"])
def test_every_validation_error_is_counted_past_the_cap(text: str, count: int) -> None:
    """The first 1,000 errors are kept, the rest counted; the total is exact.

    Space, '<', NUL and '`' are all outside the URL code points (§4.3), so each
    occurrence is one invalid-URL-unit. The NULs sit before the backticks on
    purpose: trailing C0 controls would be stripped instead. In an opaque path
    each space is its own step ("Otherwise, if c is U+0020 SPACE:
    Invalid-URL-unit validation error").
    """
    url = URL(text)
    assert url.validation_error_count == count
    assert len(url.validation_errors) == min(count, 1000)


def test_each_bad_percent_is_reported_once_at_its_own_index() -> None:
    """'%' not followed by two hex digits is one invalid-URL-unit per occurrence."""
    url = URL("https://example.org/a%zz/b%zz")
    assert [(e.code, e.position) for e in url.validation_errors] == [
        ("invalid-URL-unit", 21), ("invalid-URL-unit", 26)]


@pytest.mark.parametrize(("text", "href"), [
    ("#", "file:///a/b#"), ("?", "file:///a/b?"),
], ids=["fragment", "query"])
def test_empty_query_or_fragment_against_a_file_base(text: str, href: str) -> None:
    """file state with a file base: "If c is U+003F (?), then set url's query to
    the empty string"; "if c is U+0023 (#), set url's fragment to the empty
    string". An empty but non-null component is still serialized with its
    delimiter (URL serializer: "If url's query is non-null, append '?' ...")."""
    assert URL(text, "file:///a/b").href == href


def test_protocol_setter_refuses_only_file_urls_with_an_empty_host() -> None:
    """scheme state with a state override: "If url's scheme is "file" and its
    host is an empty host, then return." A non-special URL with an empty host
    may change its (non-special) scheme."""
    url = URL("foo://")
    url.protocol = "bar"
    assert url.href == "bar://"
    file_url = URL("file:///x")
    file_url.protocol = "http"
    assert file_url.href == "file:///x"


def test_file_host_may_start_with_any_code_point() -> None:
    """file host state: only EOF, '/', '\\', '?' and '#' end the host; every other
    code point is appended to buffer. The domain is then lowercased (UTS #46 mapping)."""
    assert URL("file://X/y").href == "file://x/y"


def test_windows_drive_letter_second_code_point_is_colon_or_bar() -> None:
    """§4.2: "A Windows drive letter is two code points, of which the first is an
    ASCII alpha and the second is either U+003A (:) or U+007C (|)." 'aX' is not
    one, so the path state keeps it as written."""
    assert URL("file:///aX/").pathname == "/aX/"
    assert URL("file:///a|/").pathname == "/a:/"


@pytest.mark.parametrize(("text", "href"), [
    ("/C:", "file:///C:"),
    ("/C:X", "file:///D:/C:X"),
], ids=["drive-letter-at-end-of-input", "drive-letter-followed-by-other"])
def test_file_slash_state_drive_letter_check(text: str, href: str) -> None:
    """file slash state with a file base: append base's path[0] only if the rest
    of the input does not start with a Windows drive letter. "Starts with" needs
    the length to be 2 or the third code point to be '/', '\\', '?' or '#' (§4.2):
    "C:" at the end of the input does start with one, "C:X" does not."""
    assert URL(text, "file:///D:/x").href == href


def test_domain_whose_last_label_is_digits_and_more_is_not_ipv4() -> None:
    """ends in a number checker: last = "1=" is not only ASCII digits, and
    parsing it as an IPv4 number fails ('=' is not a radix-10 digit), so it
    returns false and the host stays a domain."""
    url = URL("http://example.1=/")
    assert url.hostname == "example.1="
    assert url.record.host is not None and url.record.host.kind == "domain"


def test_ipv4_number_0x_alone_is_zero_and_non_decimal() -> None:
    """IPv4 number parser: "0x" loses its prefix (validationError = true, R = 16),
    then "If input is the empty string, then return (0, true)". One part is
    fewer than 4 (IPv4 parser step 3), so it is 0.0.0.0 with two errors."""
    url = URL("http://0x/")
    assert url.hostname == "0.0.0.0"
    assert [(e.code, e.position) for e in url.validation_errors] == [
        ("IPv4-too-few-parts", 7), ("IPv4-non-decimal-part", 7)]


def test_ipv4_errors_point_at_the_third_part() -> None:
    """IPv4 parser: the third part "0x3" is non-decimal; the error points at its
    first code point (index 11), after the parts "1." and "2." (4 code points)."""
    url = URL("http://1.2.0x3.4/")
    assert url.hostname == "1.2.3.4"
    assert [(e.code, e.position) for e in url.validation_errors] == [
        ("IPv4-non-decimal-part", 11)]
    with pytest.raises(URLParseError) as raised:
        URL("http://1.2.x.4/")
    assert (raised.value.code, raised.value.position) == ("IPv4-non-numeric-part", 11)


@pytest.mark.parametrize(("text", "code", "position"), [
    ("http://[::1.2.3x4]/", "IPv4-in-IPv6-invalid-code-point", 15),
    ("http://[::1.2.3.4.5]/", "IPv4-in-IPv6-invalid-code-point", 17),
    ("http://[::1.2.3.4.]/", "IPv4-in-IPv6-invalid-code-point", 17),
    ("http://[::1.2.3.256]/", "IPv4-in-IPv6-out-of-range-part", 18),
], ids=["non-dot-between-numbers", "fifth-number", "dot-after-fourth-number", "part-256"])
def test_ipv4_in_ipv6_failures(text: str, code: str, position: int) -> None:
    """IPv6 parser, IPv4 part: between numbers, "If c is a U+002E (.) and
    numbersSeen is less than 4, then increase pointer by 1. Otherwise,
    IPv4-in-IPv6-invalid-code-point"; and "If ipv4Piece is greater than 255,
    IPv4-in-IPv6-out-of-range-part" at the digit that takes it past 255."""
    with pytest.raises(URLParseError) as raised:
        URL(text)
    assert (raised.value.code, raised.value.position) == (code, position)


def test_ipv6_three_digit_piece_with_a_leading_zero() -> None:
    """IPv6 parser: "If length is greater than 1 and value is less than
    0x10^(length - 1), IPv6-piece-leading-zero". '0ff' has length 3 and value
    255 < 0x100; the error points at the piece's first code point."""
    url = URL("http://[::0ff]/")
    assert url.hostname == "[::ff]"
    assert [(e.code, e.position) for e in url.validation_errors] == [
        ("IPv6-piece-leading-zero", 10)]


def test_base_that_fails_to_parse_is_the_failure() -> None:
    """API URL parser step 1: "If base is non-null: let parsedBase be the result
    of running the basic URL parser on base. If parsedBase is failure, then
    return failure." The error is the base's; it has no index in ``url``."""
    with pytest.raises(URLParseError) as raised:
        URL("x", "not a url")
    error = raised.value
    assert (error.code, error.position, error.input) == (
        "missing-scheme-non-relative-URL", None, "not a url")
    assert [(e.code, e.position) for e in error.errors] == [
        ("missing-scheme-non-relative-URL", None)]


def test_parse_and_can_parse_use_the_base() -> None:
    """URL.parse(url, base) and URL.canParse(url, base) (§6.1) run the API URL
    parser with the base, like the constructor."""
    assert URL.parse("b", "http://example.org/a").href == "http://example.org/b"  # type: ignore[union-attr]
    assert URL.parse("b") is None
    assert can_parse("b", "http://example.org/a")
    assert not can_parse("b")


def test_parse_is_lenient_unless_strict() -> None:
    """Without strict, parse() is the constructor: validation errors are recorded,
    not raised. With strict=True the exception carries every recorded error."""
    lenient = parse("https://user@example.org/a b")
    assert [e.code for e in lenient.validation_errors] == ["invalid-credentials",
                                                           "invalid-URL-unit"]
    with pytest.raises(StrictModeError) as raised:
        parse("https://user@example.org/a b", strict=True)
    assert raised.value.errors == lenient.validation_errors


def test_urls_are_equal_when_their_serializations_are() -> None:
    """§4.6 URL equivalence: "Let serializedA be the result of serializing A
    ... Return true if serializedA is serializedB." A URL is never equal to a str."""
    assert URL("HTTP://EXAMPLE.org") == URL("http://example.org/")
    assert URL("http://example.org/") != URL("http://example.org/#")
    assert URL("http://example.org/") != "http://example.org/"


def test_components_are_the_getters() -> None:
    """``components()`` returns every getter of §6.1, keyed by its name, plus the
    kind of host; for https://user:pw@example.org:8080/p?q#f they are spelled out."""
    url = URL("https://user:pw@example.org:8080/p?q#f")
    assert url.components() == {
        "href": "https://user:pw@example.org:8080/p?q#f",
        "origin": "https://example.org:8080",
        "protocol": "https:",
        "username": "user",
        "password": "pw",
        "host": "example.org:8080",
        "hostname": "example.org",
        "host_kind": "domain",
        "port": "8080",
        "pathname": "/p",
        "search": "?q",
        "hash": "#f",
    }
    assert URL("sc:x").components()["host_kind"] is None


def test_record_is_an_independent_copy() -> None:
    """``url.record`` is the URL record of §4.1 (path a list, or a string when it
    is opaque); changing the copy does not change the URL."""
    url = URL("https://example.org:8080/a/b?q#f")
    record = url.record
    assert (record.scheme, record.username, record.password, record.port, record.path,
            record.query, record.fragment) == ("https", "", "", 8080, ["a", "b"], "q", "f")
    assert isinstance(record.path, list)
    record.path.append("c")
    assert url.pathname == "/a/b"
    assert URL("mailto:someone@example.org").record.path == "someone@example.org"


_C0_CONTROLS = {chr(i) for i in range(0x20)}
_SETS_IN_THE_STANDARD = {
    # §1.3, each set as the standard defines it: its parent set plus these.
    "C0 control": (C0_CONTROL, _C0_CONTROLS | {"\x7f"}),
    "fragment": (FRAGMENT, _C0_CONTROLS | {"\x7f"} | set(' "<>`')),
    "query": (QUERY, _C0_CONTROLS | {"\x7f"} | set(' "#<>')),
    "special-query": (SPECIAL_QUERY, _C0_CONTROLS | {"\x7f"} | set(' "#<>\'')),
    "path": (PATH, _C0_CONTROLS | {"\x7f"} | set(' "#<>?^`{}')),
    "userinfo": (USERINFO, _C0_CONTROLS | {"\x7f"} | set(' "#<>?^`{}/:;=@[\\]|')),
    "component": (COMPONENT, _C0_CONTROLS | {"\x7f"} | set(' "#<>?^`{}/:;=@[\\]|$%&+,')),
    "application-x-www-form-urlencoded": (
        FORM_URLENCODED, _C0_CONTROLS | {"\x7f"} | set(' "#<>?^`{}/:;=@[\\]|$%&+,!\'()~')),
}


@pytest.mark.parametrize("name", list(_SETS_IN_THE_STANDARD))
def test_percent_encode_sets_are_the_standards(name: str) -> None:
    """§1.3: every set holds the C0 controls and "all code points greater than
    U+007E (~)" (so DEL, U+0080 and above), plus the ASCII code points its
    definition adds. Membership and the encoder agree on every ASCII code point."""
    encode_set, ascii_members = _SETS_IN_THE_STANDARD[name]
    for code in range(0x80):
        ch = chr(code)
        assert (ch in encode_set) == (ch in ascii_members), repr(ch)
        assert utf8_percent_encode(ch, encode_set) == (
            f"%{code:02X}" if ch in ascii_members else ch)
    assert "\u0080" in encode_set and "\U0010ffff" in encode_set
    assert 0x41 not in encode_set  # only code points (str) can be members


def test_percent_encode_set_built_from_its_ascii_members() -> None:
    """A set is its ASCII members plus every code point above U+007E; extending
    one makes a new set and leaves the original as it was. UTF-8 percent-encode
    writes each UTF-8 byte of a member as %XX (§1.3)."""
    base = PercentEncodeSet("test", frozenset("a&"))
    assert base.name == "test"
    assert "a" in base and "b" not in base
    assert utf8_percent_encode("a&bX\x7f\u00e9", base) == "%61%26bX%7F%C3%A9"
    extended = base.extend("test plus b", "b")
    assert extended.name == "test plus b"
    assert utf8_percent_encode("abX&", extended) == "%61%62X%26"
    assert utf8_percent_encode("abX&", base) == "%61bX%26"


@pytest.mark.parametrize(("text", "position"), [
    ("http://1.0x2.3.4:81/", 9), ("file://1.0x2.3.4/x", 9),
], ids=["host-before-a-port", "file-host"])
def test_host_errors_point_into_the_host_wherever_it_ends(text: str, position: int) -> None:
    """The host state hands buffer to the host parser when it meets ':' (a port
    follows), the file host state when it meets '/'. Either way the IPv4 parser's
    IPv4-non-decimal-part for "0x2" points at that part: two code points ("1.")
    into the host, which starts at index 7."""
    url = URL(text)
    assert url.hostname == "1.2.3.4"
    assert [(e.code, e.position) for e in url.validation_errors] == [
        ("IPv4-non-decimal-part", position)]


@pytest.mark.parametrize(("text", "position"), [
    ("http://%41%zz/", 7), ("http://%zz%41%zz/", 10), ("http://%%41/", 8),
], ids=["first-of-two", "between-two-bad-ones", "after-a-bad-percent"])
def test_domain_percent_encoded_finds_the_percent_encoded_byte(text: str,
                                                               position: int) -> None:
    """Host parser: "If input contains a percent-encoded byte" ('%' and two ASCII
    hex digits), domain-percent-encoded validation error; it points at that byte.
    Here a bad '%' sits before or after it, so only a search past the first '%'
    finds it. Each host still contains a '%' after percent-decoding, a forbidden
    domain code point, so the parse then fails."""
    with pytest.raises(URLParseError) as raised:
        URL(text)
    first = raised.value.errors[0]
    assert (first.code, first.position) == ("domain-percent-encoded", position)


def test_tuple_origins_are_equal_when_scheme_host_and_port_are() -> None:
    """HTML "same origin": two tuple origins are the same origin if their schemes,
    hosts and ports are identical. Equal origins hash alike, so a set keeps one;
    an origin is never equal to its serialization (a str)."""
    first = Origin("https", Domain("example.org"), None)
    second = Origin("https", Domain("example.org"), None)
    assert first == second
    assert hash(first) == hash(second)
    assert len({first, second}) == 1
    assert first != Origin("https", Domain("example.org"), 8443)
    assert first != Origin("http", Domain("example.org"), None)
    assert first != Origin("https", Domain("example.com"), None)
    assert (first == "https://example.org") is False


def test_failure_on_an_empty_input_points_at_index_0() -> None:
    """no scheme state with no base: missing-scheme-non-relative-URL at c, which
    for the empty string is the EOF code point, just past the input: index 0."""
    with pytest.raises(URLParseError) as raised:
        URL("")
    assert raised.value.position == 0


def test_failure_on_a_blank_input_points_just_past_it() -> None:
    """Basic URL parser step 1.3 removes the two leading spaces, so the state
    machine starts after them and meets EOF there. The leading-space error points
    at the first space (0); the failure at EOF points at index 2, the same rule
    that makes "http://" fail at 7, just past the code points the parser read."""
    with pytest.raises(URLParseError) as raised:
        URL("  ")
    assert [(e.code, e.position) for e in raised.value.errors] == [
        ("invalid-URL-unit", 0), ("missing-scheme-non-relative-URL", 2)]


@pytest.mark.parametrize(("text", "position"), [
    ("foo://a%zz/", 7), ('foo://a"b/', 7),
], ids=["percent-without-hex-digits", "not-a-url-code-point"])
def test_opaque_host_records_invalid_url_units(text: str, position: int) -> None:
    """Opaque-host parser: "If input contains a code point that is not a URL code
    point and not U+0025 (%), invalid-URL-unit validation error"; "If input
    contains a U+0025 (%) and the two code points following it are not ASCII hex
    digits, invalid-URL-unit validation error". '"' is not a URL code point but
    not a forbidden host code point either, so parsing goes on. The host starts
    at 6; the error points at the offending code point."""
    url = URL(text)
    assert [(e.code, e.position) for e in url.validation_errors] == [
        ("invalid-URL-unit", position)]


def test_a_copy_reports_the_same_diagnostics() -> None:
    """A copy is the same URL, parse diagnostics included: the errors kept, and
    the count of all of them (1,500 spaces inside a path, one invalid-URL-unit each;
    the 'x' keeps them from being trailing spaces, which are stripped instead)."""
    url = URL("https://example.org/" + " " * 1500 + "x")
    clone = copy.copy(url)
    assert clone.validation_error_count == url.validation_error_count == 1500
    assert clone.validation_errors == url.validation_errors


def test_opaque_host_records_each_kind_of_invalid_url_unit_once() -> None:
    """Opaque-host parser steps 2 and 3 are each one test of the whole input:
    "If input contains a code point that is not a URL code point and not
    U+0025 (%), invalid-URL-unit validation error", and likewise for a '%' not
    followed by two ASCII hex digits. The parser's own pre-pass treats "If input
    contains any ASCII tab or newline" the same way: one error, at the first one."""
    url = URL('foo://a"b"c%zz%zz/')
    assert [(e.code, e.position) for e in url.validation_errors] == [
        ("invalid-URL-unit", 7), ("invalid-URL-unit", 11)]


def test_ipv4_failure_in_a_percent_encoded_host_points_at_the_host() -> None:
    """Host parser: "%32%35%36" is percent-decoded to "256" before the IPv4 parser
    runs, so domain-percent-encoded points at the first percent-encoded byte (9).
    IPv4 parser step 7 then signals IPv4-out-of-range-part and step 8 returns
    failure ("any but the last item ... greater than 255"); indexes inside the
    decoded text do not match the string as written, so it points at the host's
    start (7)."""
    with pytest.raises(URLParseError) as raised:
        URL("http://1.%32%35%36.0.1/")
    assert [(e.code, e.position) for e in raised.value.errors] == [
        ("domain-percent-encoded", 9), ("IPv4-out-of-range-part", 7)]
