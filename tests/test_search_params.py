"""URLSearchParams and application/x-www-form-urlencoded.

The parser and sort tables are ported verbatim from web-platform-tests
(``url/urlencoded-parser.any.js`` and ``url/urlsearchparams-sort.any.js`` at
db49fbe8); the JavaScript tests keep their data inline, so it is copied here
rather than vendored as JSON.
"""

from __future__ import annotations

import pytest

from fingerpost import URL, URLSearchParams

# url/urlencoded-parser.any.js
PARSER_CASES = [
    ("test", [("test", "")]),
    ("\ufefftest=\ufeff", [("\ufefftest", "\ufeff")]),
    ("%EF%BB%BFtest=%EF%BB%BF", [("\ufefftest", "\ufeff")]),
    ("%EF%BF%BF=%EF%BF%BF", [("\uffff", "\uffff")]),
    ("%FE%FF", [("\ufffd\ufffd", "")]),
    ("%FF%FE", [("\ufffd\ufffd", "")]),
    ("\u2020&\u2020=x", [("\u2020", ""), ("\u2020", "x")]),
    ("%C2", [("\ufffd", "")]),
    ("%C2x", [("\ufffdx", "")]),
    ("_charset_=windows-1252&test=%C2x", [("_charset_", "windows-1252"), ("test", "\ufffdx")]),
    ("", []),
    ("a", [("a", "")]),
    ("a=b", [("a", "b")]),
    ("a=", [("a", "")]),
    ("=b", [("", "b")]),
    ("&", []),
    ("&a", [("a", "")]),
    ("a&", [("a", "")]),
    ("a&a", [("a", ""), ("a", "")]),
    ("a&b&c", [("a", ""), ("b", ""), ("c", "")]),
    ("a=b&c=d", [("a", "b"), ("c", "d")]),
    ("a=b&c=d&", [("a", "b"), ("c", "d")]),
    ("&&&a=b&&&&c=d&", [("a", "b"), ("c", "d")]),
    ("a=a&a=b&a=c", [("a", "a"), ("a", "b"), ("a", "c")]),
    ("a==a", [("a", "=a")]),
    ("a=a+b+c+d", [("a", "a b c d")]),
    ("%=a", [("%", "a")]),
    ("%a=a", [("%a", "a")]),
    ("%a_=a", [("%a_", "a")]),
    ("%61=a", [("a", "a")]),
    ("%61+%4d%4D=", [("a MM", "")]),
    ("id=0&value=%", [("id", "0"), ("value", "%")]),
    ("b=%2sf%2a", [("b", "%2sf*")]),
    ("b=%2%2af%2a", [("b", "%2*f*")]),
    ("b=%%2a", [("b", "%*")]),
]

# url/urlsearchparams-sort.any.js
SORT_CASES = [
    ("z=b&a=b&z=a&a=a", [("a", "b"), ("a", "a"), ("z", "b"), ("z", "a")]),
    ("\ufffd=x&\ufffc&\ufffd=a", [("\ufffc", ""), ("\ufffd", "x"), ("\ufffd", "a")]),
    # U+1F308 is above U+FB03 as a code point, but its first UTF-16 code unit
    # (0xD83C) is below 0xFB03, and the standard sorts by code units.
    ("\ufb03&\U0001f308", [("\U0001f308", ""), ("\ufb03", "")]),
    ("\u00e9&e\ufffd&e\u0301", [("e\u0301", ""), ("e\ufffd", ""), ("\u00e9", "")]),
    ("z=z&a=a&z=y&a=b&z=x&a=c&z=w&a=d&z=v&a=e&z=u&a=f&z=t&a=g",
     [("a", "a"), ("a", "b"), ("a", "c"), ("a", "d"), ("a", "e"), ("a", "f"), ("a", "g"),
      ("z", "z"), ("z", "y"), ("z", "x"), ("z", "w"), ("z", "v"), ("z", "u"), ("z", "t")]),
    ("bbb&bb&aaa&aa=x&aa=y", [("aa", "x"), ("aa", "y"), ("aaa", ""), ("bb", ""), ("bbb", "")]),
    ("z=z&=f&=t&=x", [("", "f"), ("", "t"), ("", "x"), ("z", "z")]),
    ("a\U0001f308&a\U0001f4a9", [("a\U0001f308", ""), ("a\U0001f4a9", "")]),
]


@pytest.mark.parametrize(("text", "expected"), PARSER_CASES, ids=[c[0] or "(empty)"
                                                                  for c in PARSER_CASES])
def test_urlencoded_parser(text: str, expected: list[tuple[str, str]]) -> None:
    assert URLSearchParams(text).items() == expected


@pytest.mark.parametrize(("text", "expected"), SORT_CASES, ids=[c[0] for c in SORT_CASES])
def test_sort_is_stable_and_by_utf16_code_units(text: str,
                                               expected: list[tuple[str, str]]) -> None:
    params = URLSearchParams(text)
    params.sort()
    assert params.items() == expected
    url = URL("?" + text, "https://example/")
    url.search_params.sort()
    assert URLSearchParams(url.search).items() == expected


def test_sorting_an_empty_query_removes_the_question_mark() -> None:
    url = URL("http://example.com/?")
    url.search_params.sort()
    assert url.href == "http://example.com/"


# url/urlsearchparams-stringifier.any.js
@pytest.mark.parametrize(("pairs", "serialized"), [
    ([("a", "b c")], "a=b+c"),
    ([("a b", "c")], "a+b=c"),
    ([("a", ""), ("a", ""), ("", "b"), ("", "")], "a=&a=&=b&="),
    ([("a", "b+c"), ("a+b", "c")], "a=b%2Bc&a%2Bb=c"),
    ([("=", "a"), ("b", "=")], "%3D=a&b=%3D"),
    ([("&", "a"), ("b", "&")], "%26=a&b=%26"),
    ([("a", "*-._"), ("*-._", "c")], "a=*-._&*-._=c"),
    ([("a", "b%c"), ("a%b", "c")], "a=b%25c&a%25b=c"),
    ([("a", "b\x00c"), ("a\x00b", "c")], "a=b%00c&a%00b=c"),
    ([("a", "b\U0001f4a9c")], "a=b%F0%9F%92%A9c"),
    ([("a", "b\ud83d\udca9c")], "a=b%F0%9F%92%A9c"),
    ([("a", "\ud800")], "a=%EF%BF%BD"),
    ([("!'()~", "x")], "%21%27%28%29%7E=x"),
], ids=["space", "space-name", "empties", "plus", "equals", "ampersand", "safe", "percent",
        "nul", "astral", "surrogate-pair", "lone-surrogate", "form-reserved"])
def test_stringifier(pairs: list[tuple[str, str]], serialized: str) -> None:
    params = URLSearchParams()
    for name, value in pairs:
        params.append(name, value)
    assert str(params) == serialized


def test_constructor_forms() -> None:
    assert URLSearchParams("?a=1").items() == [("a", "1")]
    assert URLSearchParams("??a=1").items() == [("?a", "1")]  # only one '?' is stripped
    assert URLSearchParams({"a": "1", "b": "2"}).items() == [("a", "1"), ("b", "2")]
    assert URLSearchParams([("a", "1"), ("a", "2")]).get_all("a") == ["1", "2"]
    copy = URLSearchParams(URLSearchParams("x=1"))
    assert copy.items() == [("x", "1")]


@pytest.mark.parametrize("bad", [[("a",)], [("a", "b", "c")], ["ab"]], ids=["one", "three", "str"])
def test_pairs_must_have_exactly_two_items(bad: list[object]) -> None:
    with pytest.raises(TypeError, match="exactly 2 items"):
        URLSearchParams(bad)  # type: ignore[arg-type]


def test_methods() -> None:
    params = URLSearchParams("a=1&b=2&a=3")
    assert params.get("a") == "1" and params.get("zz") is None
    assert params.has("a") and params.has("a", "3") and not params.has("a", "9")
    params.set("a", "x")
    assert params.items() == [("a", "x"), ("b", "2")]
    params.delete("b", "nope")
    assert params.size == 2
    params.delete("b")
    assert len(params) == 1 and "a" in params and "b" not in params
    assert list(params) == [("a", "x")] and params.keys() == ["a"] and params.values() == ["x"]


def test_search_params_and_search_stay_in_sync() -> None:
    url = URL("https://example.org/?a=b%20~")
    assert url.search == "?a=b%20~"
    url.search_params.append("c", "d e")
    assert url.search == "?a=b+%7E&c=d+e"  # rewritten with form encoding
    url.search = "?x=1"
    assert url.search_params.items() == [("x", "1")]
    url.search_params.delete("x")
    assert url.href == "https://example.org/"


def test_href_setter_refreshes_search_params() -> None:
    url = URL("https://example.org/?a=1")
    params = url.search_params
    url.href = "https://example.org/?b=2"
    assert params.items() == [("b", "2")]
    assert url.search_params is params  # [SameObject] in the standard


def test_non_string_values_are_rejected() -> None:
    with pytest.raises(TypeError):
        URLSearchParams().append("a", 1)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="decode it first"):
        URLSearchParams(b"a=1")  # type: ignore[arg-type]
