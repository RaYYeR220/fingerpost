"""Property-based tests (Hypothesis): invariants that must hold for EVERY input.

The example-based suites check answers the standard's authors wrote down;
these check promises the standard makes in general, on inputs nobody wrote
down. Hypothesis shrinks any counterexample to its smallest form.
"""

from __future__ import annotations

import ipaddress
import string

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from fingerpost import URL, URLParseError, URLSearchParams
from fingerpost._explain import explain
from fingerpost._host import serialize_ipv6
from fingerpost._percent import to_scalar_values

# Characters that matter to URL parsing, weighted far above their natural
# frequency, mixed with arbitrary Unicode (including lone surrogates).
_SIGNIFICANT = list(":/\\?#[]@%.!$&'()*+,;=-_~ \t\n\r\x00\x1f\x7f|^`{}<>\"") + [
    "%2e", "%2E", "..", "xn--", "0x", "::", "//", "\\\\", "http:", "https:", "file:",
    "\u00ad", "\u200d", "\uff0e", "\u3002", "\u00df", "\ufffd", "\ud800", "\U0001f600",
]
url_ish = st.lists(
    st.one_of(st.sampled_from(_SIGNIFICANT), st.text(string.ascii_letters + string.digits,
                                                      max_size=4), st.characters()),
    max_size=40,
).map("".join)
prefixed = st.tuples(st.sampled_from(["http://", "https://", "file://", "foo://", "ws:", "",
                                      "mailto:", "blob:https://a/"]), url_ish).map("".join)
bases = st.sampled_from([None, "http://example.org/a/b?c#d", "file:///C:/x/y", "sc://h/p",
                         "about:blank", "https://user:pw@[::1]:8443/x"])

COMMON = settings(max_examples=600, deadline=None,
                  suppress_health_check=[HealthCheck.too_slow])


def _parse(text: str, base: str | None = None) -> URL | None:
    try:
        return URL(text, base)
    except URLParseError:
        return None


@COMMON
@given(prefixed, bases)
def test_only_url_parse_error_ever_escapes(text: str, base: str | None) -> None:
    """Any input: a URL or URLParseError. Never IndexError, UnicodeError, ValueError..."""
    _parse(text, base)


@COMMON
@given(prefixed, bases)
def test_serialization_is_a_fixed_point(text: str, base: str | None) -> None:
    """§4: parsing the serializer's output gives back the same URL."""
    url = _parse(text, base)
    if url is not None:
        again = URL(url.href)
        assert again.href == url.href
        assert again.components() == url.components()


@COMMON
@given(prefixed, bases)
def test_href_is_ascii_without_controls(text: str, base: str | None) -> None:
    """The serializer emits ASCII with no C0 controls or DEL. A literal space can only
    survive inside an opaque path ('mailto:a b'), and never at its end, where a
    re-parse would strip it."""
    url = _parse(text, base)
    if url is not None:
        href = url.href
        assert href.isascii()
        assert not any(ch < " " or ch == "\x7f" for ch in href)
        if " " in href:
            assert url.record.has_opaque_path
            assert " " not in href.replace(url.pathname, "", 1)
            assert not url.pathname.endswith(" ")


@COMMON
@given(prefixed, bases)
def test_can_parse_and_parse_agree_with_the_constructor(text: str, base: str | None) -> None:
    url = _parse(text, base)
    assert URL.can_parse(text, base) == (url is not None)
    parsed = URL.parse(text, base)
    assert (parsed is None) == (url is None)
    if url is not None and parsed is not None:
        assert parsed.href == url.href


@COMMON
@given(prefixed)
def test_special_urls_never_get_opaque_hosts(text: str) -> None:
    """Scheme/host table (§4.1): special schemes get domains or IPs, others opaque hosts."""
    url = _parse(text)
    if url is not None and url.record.host is not None:
        kind = url.record.host.kind
        if url.protocol in ("http:", "https:", "ws:", "wss:", "ftp:"):
            assert kind in ("domain", "ipv4", "ipv6")
        elif url.protocol == "file:":
            assert kind in ("domain", "ipv4", "ipv6", "empty")
        else:
            assert kind in ("opaque", "ipv6", "empty")


@COMMON
@given(prefixed, bases)
def test_explain_reaches_the_same_answer_as_parse(text: str, base: str | None) -> None:
    url = _parse(text, base)
    result = explain(text, base) if base is None or _parse(base) is not None else None
    if result is not None:
        assert result.href == (url.href if url is not None else None)


@COMMON
@given(st.integers(min_value=0, max_value=2**32 - 1))
def test_every_ipv4_spelling_of_a_number_is_the_same_host(n: int) -> None:
    dotted = str(ipaddress.IPv4Address(n))
    for spelling in (str(n), hex(n), f"0{n:o}" if n else "0", dotted):
        assert URL(f"http://{spelling}/").hostname == dotted


@COMMON
@given(st.lists(st.integers(min_value=0, max_value=0xFFFF), min_size=8, max_size=8))
def test_ipv6_serialization_matches_rfc_5952_and_round_trips(pieces: list[int]) -> None:
    serialized = serialize_ipv6(tuple(pieces))
    assert URL(f"http://[{serialized}]/").hostname == f"[{serialized}]"
    value = int("".join(f"{p:04x}" for p in pieces), 16)
    reference = ipaddress.IPv6Address(value)
    if reference.ipv4_mapped is None:  # Python 3.13+ prints those with a dotted IPv4 tail
        assert serialized == reference.compressed


pairs = st.lists(st.tuples(st.text(), st.text()), max_size=8)


@COMMON
@given(pairs)
def test_form_urlencoded_round_trips_any_pairs(items: list[tuple[str, str]]) -> None:
    params = URLSearchParams(items)
    clean = [(to_scalar_values(n), to_scalar_values(v)) for n, v in items]
    assert URLSearchParams(str(params)).items() == clean


@COMMON
@given(pairs, st.sampled_from(["https://example.org/p", "foo://h/p", "https://e.org/?x=1#f"]))
def test_search_params_edits_write_through_to_href(items: list[tuple[str, str]],
                                                   href: str) -> None:
    url = URL(href)
    for name, value in items:
        url.search_params.append(name, value)
    reparsed = URL(url.href)
    assert reparsed.search_params.items() == url.search_params.items()


@COMMON
@given(url_ish)
def test_hash_setter_round_trips_through_href(fragment: str) -> None:
    url = URL("https://example.org/")
    url.hash = fragment
    assert URL(url.href).hash == url.hash
