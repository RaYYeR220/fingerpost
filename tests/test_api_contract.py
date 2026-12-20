"""The API's own promises: diagnostics, copying, hashing, equality, argument checks.

These pin behaviour the conformance corpora cannot see because it is about the
Python API around the parser: where an error points when the host was
percent-encoded, what a failure reports after thousands of errors, whether a
copy is independent, and so on.
"""

from __future__ import annotations

import copy

import pytest

from fingerpost import URL, Origin, URLParseError
from fingerpost._explain import explain


def _codes(url: URL) -> list[tuple[str, int | None]]:
    return [(e.code, e.position) for e in url.validation_errors]


def test_fatal_error_is_kept_even_past_the_error_cap() -> None:
    """1,500 '@' signs give 1,500 invalid-credentials errors (authority state, one per
    '@'); then the port 99999 fails. The failure must still end with its own error."""
    with pytest.raises(URLParseError) as raised:
        URL("http://" + "@" * 1500 + "a:99999/")
    error = raised.value
    assert error.code == "port-out-of-range"
    assert error.errors[-1].code == "port-out-of-range"
    assert len(error.errors) == 1001  # 1,000 kept + the fatal one
    assert error.dropped_errors == 500


def test_errors_inside_a_percent_encoded_host_point_at_the_host() -> None:
    """After percent-decoding, indexes into the decoded domain no longer match the
    caller's string, so such errors point at the start of the host instead."""
    url = URL("http://%31%32%37.0x1/")
    assert url.hostname == "127.0.0.1"
    assert _codes(url) == [("domain-percent-encoded", 7), ("IPv4-too-few-parts", 7),
                           ("IPv4-non-decimal-part", 7)]


def test_errors_inside_a_plain_host_point_at_the_part() -> None:
    """Without decoding, the IPv4 part '0x1' starts at index 11 of the input."""
    assert ("IPv4-non-decimal-part", 11) in _codes(URL("http://127.0x1/"))


def test_ipv4_range_error_is_signalled_once_even_when_fatal() -> None:
    """IPv4 parser step 7 signals the error; steps 8-9 only return failure."""
    with pytest.raises(URLParseError) as raised:
        URL("http://256.0.0.1/")
    assert [e.code for e in raised.value.errors] == ["IPv4-out-of-range-part"]
    assert raised.value.position == 7


@pytest.mark.parametrize(("text", "position"), [
    ("http://[01::]/", 8),
    ("http://[::01:1]/", 10),
    ("http://[::01]/", 10),
], ids=["first-piece", "followed-by-colon", "last-piece"])
def test_ipv6_leading_zero_points_at_the_piece(text: str, position: int) -> None:
    assert _codes(URL(text)) == [("IPv6-piece-leading-zero", position)]


def test_errors_of_one_run_are_in_input_order() -> None:
    """'%zz' at 9 comes before '^' at 12, although they are found by different checks."""
    assert _codes(URL("http://a/%zz^")) == [("invalid-URL-unit", 9), ("invalid-URL-unit", 12)]


def test_href_setter_replaces_the_diagnostics() -> None:
    url = URL("http://a/^")
    assert not url.is_valid
    url.href = "http://b/"
    assert url.is_valid
    assert url.validation_errors == ()


def test_url_is_mutable_so_not_hashable() -> None:
    """Hashing by href would break sets and dicts as soon as a setter ran."""
    with pytest.raises(TypeError):
        hash(URL("http://a/"))
    assert URL("http://a/") == URL("HTTP://A/")


@pytest.mark.parametrize("copier", [copy.copy, copy.deepcopy], ids=["copy", "deepcopy"])
def test_copies_are_independent(copier: object) -> None:
    original = URL("https://example.org/a?x=1")
    clone = copier(original)  # type: ignore[operator]
    clone.pathname = "/b"
    clone.search_params.append("y", "2")
    assert original.href == "https://example.org/a?x=1"
    assert clone.href == "https://example.org/b?x=1&y=2"
    assert clone.validation_errors == original.validation_errors


def test_opaque_origins_equal_only_themselves() -> None:
    """HTML: an opaque origin is same origin with itself and with nothing else."""
    first, second = Origin(), Origin()
    assert first == first
    assert first != second
    assert URL("data:,x").origin == "null"
    tuple_origin = Origin("https", None, None)
    assert tuple_origin != first


def test_explain_checks_arguments_like_url() -> None:
    with pytest.raises(TypeError, match="must be str"):
        explain(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="decode it first"):
        explain(b"http://a/")  # type: ignore[arg-type]
    assert explain(URL("http://a/")).href == "http://a/"


def test_explain_reports_a_bad_base_without_a_position() -> None:
    """The position of a base failure would index the base, not the input, so it is
    None, as for URL()."""
    with pytest.raises(URLParseError) as raised:
        explain("x", "https://[::1/")
    assert raised.value.position is None
    assert raised.value.code == "IPv6-unclosed"
