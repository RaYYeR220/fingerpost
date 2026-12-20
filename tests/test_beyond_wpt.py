"""Cases the web-platform-tests corpus does not exercise, found by mutation testing.

Mutation testing (see ``pyproject.toml``, ``results/mutation.json``) changes the
code one small edit at a time and reruns the conformance suites; a change that
no test notices points at behaviour nothing checks. Each test here closes one
such gap. The expected values are derived by hand from the cited steps of the
URL Standard, not by running the parser and copying its output.
"""

from __future__ import annotations

import pytest

from fingerpost import URL, URLParseError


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
], ids=["ipv4", "ipv4-max", "ipv4-zero", "ipv6-loopback", "ipv6-full", "ipv6-mapped",
        "all-parts", "file-drive", "opaque"])
def test_valid_url_strings_record_no_validation_errors(text: str) -> None:
    """§4.3: these are valid URL strings, so the parser must record nothing.

    A four-part decimal IPv4 address in particular must not trigger
    IPv4-too-few-parts (IPv4 parser step 3: "fewer than 4" parts).
    """
    url = URL(text)
    assert url.validation_errors == ()
    assert url.validation_error_count == 0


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
], ids=["path-spaces", "query-less-than", "fragment-nul-backtick"])
def test_every_validation_error_is_counted_past_the_cap(text: str, count: int) -> None:
    """The first 1,000 errors are kept, the rest counted; the total is exact.

    Space, '<', NUL and '`' are all outside the URL code points (§4.3), so each
    occurrence is one invalid-URL-unit. The NULs sit before the backticks on
    purpose: trailing C0 controls would be stripped instead.
    """
    url = URL(text)
    assert url.validation_error_count == count
    assert len(url.validation_errors) == min(count, 1000)


def test_each_bad_percent_is_reported_once_at_its_own_index() -> None:
    """'%' not followed by two hex digits is one invalid-URL-unit per occurrence."""
    url = URL("https://example.org/a%zz/b%zz")
    assert [(e.code, e.position) for e in url.validation_errors] == [
        ("invalid-URL-unit", 21), ("invalid-URL-unit", 26)]
