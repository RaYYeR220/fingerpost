# Fingerpost

**URL parsing that agrees with your browser.** A complete implementation of the
[WHATWG URL Standard](https://url.spec.whatwg.org/) (the algorithm in every browser, Node.js,
Deno and Bun) in pure Python, with no runtime dependencies.

> Python's `urllib.parse` sends **44 of the 312 web URLs** in the URL Standard's own test suite
> somewhere a browser would not, and finds a host in **173 of the 305 strings** browsers refuse
> to parse. Fingerpost matches the standard on all of them.

**Code Olympics Winter Championship 2026 · Discipline: Precision** (correct before clever).

```sh
git clone https://github.com/RaYYeR220/fingerpost && cd fingerpost
python run_tests.py                     # the whole test suite, one command (Python 3.11+)
```

Live playground (your browser checks our answers): **https://rayyer220.github.io/fingerpost/playground/**
· Demo video (98 s): **https://youtu.be/DG2d25oeI04**

[![The playground: your browser's new URL(), Fingerpost and urllib.parse on the same input](docs/playground.png)](https://rayyer220.github.io/fingerpost/playground/)

---

## The problem, in one redirect

A Python service only redirects to its own site. It checks the target with the standard library:

```python
>>> from urllib.parse import urlsplit
>>> urlsplit("http:\\\\evil.example\\").netloc  # no host, so "it must be a local path"
''
```

The browser that follows the redirect reads the same string with the URL Standard:

```python
>>> from fingerpost import URL
>>> URL("http:\\\\evil.example\\", "https://shop.example/").href  # a different site
'http://evil.example/'
```

Neither parser is broken. `urllib.parse` follows RFC 3986, browsers follow the URL Standard, and
the two disagree on backslashes, credentials, IP spellings, whitespace, brackets and more. Python
has shipped three CVEs from this gap in three years
([CVE-2023-24329](https://nvd.nist.gov/vuln/detail/CVE-2023-24329) leading blanks,
[CVE-2024-11168](https://nvd.nist.gov/vuln/detail/CVE-2024-11168) bracketed hosts,
[CVE-2025-0938](https://nvd.nist.gov/vuln/detail/CVE-2025-0938) brackets in domains). The
backslash case above is still there in Python 3.14, because by RFC 3986 it is correct.

Fingerpost gives Python the browser's answer, and shows exactly where the two disagree:

```text
$ python -m fingerpost diff 'http:\\evil.example\' --base https://shop.example/

            URL Standard (browsers, Node.js)  urllib.parse (Python 3.14.3)
  scheme    http                              http
  host      evil.example                      (none)  <-- differs
  ...
verdict: browsers go to 'evil.example'; urllib.parse finds no host, so a check like
`if not urlsplit(u).netloc: treat as same-site` lets it through.
```

## What is in the box

| | |
|---|---|
| `fingerpost.URL` | The browser's `URL` class: `href`, `origin`, `protocol`, `username`, `password`, `host`, `hostname`, `port`, `pathname`, `search`, `search_params`, `hash`, all setters with the standard's exact (sometimes surprising) rules, `URL.parse()`, `URL.can_parse()`. |
| `fingerpost.URLSearchParams` | Ordered multi-map with `append`/`delete`/`get`/`get_all`/`has`/`set`/`sort`, live-linked to its URL. |
| `parse(url, base, strict=True)` | Rejects anything a browser would merely repair: the input must be a *valid URL string*. |
| Validation errors | All 31 errors the standard names, each with the index of the offending character in **your original string**. |
| `python -m fingerpost …` | `parse`, `explain` (replays the standard's state machine step by step), `diff` (vs `urllib.parse`), `check` (strict, many URLs), `batch` (JSON lines). |

```text
$ python -m fingerpost parse 'https://example.org:7z/'
invalid URL: port-invalid (unexpected 'z' in port) - The port is not a number.
  https://example.org:7z/
                       ^
```

## How we know it is right

The lane's rule is that judges run the tests, read them, then try to break the program. So the
expected values in this suite are, wherever possible, **not written by us**:

| Layer | Who wrote the expected answers | Result |
|---|---|---|
| WPT `urltestdata.json`: parse + every getter | the standard's editors and browser engineers ([web-platform-tests](https://github.com/web-platform-tests/wpt), pinned) | **987 / 987** (305 must fail) |
| WPT `setters_tests.json`: every setter | same | **284 / 284** |
| WPT `IdnaTestV2.json`, `toascii.json` through a full URL and both host setters | same | **2,675 / 2,675** and **87 × 3** |
| Unicode 18.0 `NormalizationTest.txt` (NFC) and `IdnaTestV2.txt` (UTS #46, strict and lenient flags) for our own Unicode tables | the Unicode Consortium | **20,171 / 20,171** and **6,396 / 6,396** lines |
| Differential: 1,000,000 generated hostile inputs vs **ada 4.1** (the parser inside Node.js) | an independent C++ implementation | **0 disagreements** |
| Same 1,000,000 inputs vs **Node.js 24.13** (bundles ada 3.3.0) | an older build of it | 0 unexplained; 4 classes of Node bugs, below |
| 31 named validation errors, each triggered on purpose with its exact index | the standard's error table | **31 / 31** |
| Hypothesis properties (serialize→parse is a fixed point, only `URLParseError` escapes, ASCII output, IPv6 = RFC 5952 = Python's `ipaddress`, …) | general promises in the standard | 11 properties × 600 examples |
| Hostile input: empty, malformed, huge (10 MB, 100,000 `../`, 5,000-digit ports), ambiguous (every IP spelling) | the standard; time bounds for linearity | see [EDGE_CASES.md](EDGE_CASES.md) |
| The fast URL-unit regex vs the standard's predicate | exhaustive | **all 1,114,112 code points** |
| Mutation testing (mutmut): 2,719 small edits to the parsing modules, each run against the suites | each edit must make a test fail, or be shown harmless by hand | **89.4%** caught; the other 289 are all classified: 101 equivalent, 188 change only error-message wording, **0 untested behaviour** ([`results/mutation.json`](results/mutation.json)) |

### The differential run found bugs, just not in Fingerpost

Running the same million inputs through Node.js's own `new URL()` produced disagreements, all
from four well-defined classes. In every class the standard's text, the WPT corpus and the
current ada release agree with Fingerpost, so these are bugs in the ada 3.3.0 that Node 24.13
bundles (fixed in ada 4):

| Class | Inputs | Smallest reproducer | Node 24.13 | Standard |
|---|---:|---|---|---|
| `opaque-base-with-hash` | 66,061 | `new URL("a#", "about:blank")` | `about:blank/a#` | failure: only input *starting* with `#` resolves against an opaque path |
| `ascii-xn--label` | 2,701 | `new URL("http://xn--a.example/")` | throws | accepted and lowercased (8 December 2026 change) |
| `bidi-rule` | 876 | `new URL("http://٠١٢/")` | `http://xn--8hbcd/` | failure: UTS #46 CheckBidi, RFC 5893 rule 1 |
| `drive-letter-prefix` | 117 | `new URL("file:///a:b/../x")` | `file:///a:b/x` | `file:///x`: a drive letter is exactly two code points |

Each has a pinned reproducer in `tests/test_oracle_deviations.py`; anything outside these
classes fails the suite.

### Mutation testing found what the corpus does not reach

The WPT corpus checks results, not every rule that produces them. Mutation testing changes the
code one small edit at a time and reruns the suites; an edit nobody notices is a rule nothing
checks. The first run caught only 81% of 2,681 edits. Every behaviour it showed unchecked (a `\`
ending the port of a special URL, `[::1:2:3:4:5:6:7]`, a five-digit IPv6 piece, error counts past
the cap, the exact index of every error site...) now has a test in
[`tests/test_beyond_wpt.py`](tests/test_beyond_wpt.py) whose expected value is derived by hand
from the cited step of the standard. Two of those tests disagreed with the parser and exposed real
bugs, both fixed. Reproduce with `mutmut run` (Linux/macOS; config in `pyproject.toml`) and
`python tools/mutation_report.py`. Reproduce the whole run with `python tools/differential.py`
(numbers: [`results/differential.json`](results/differential.json)).

## Run it

Python 3.11 or newer; nothing to install for the library itself.

```sh
python run_tests.py                        # everything (creates .venv-test with pinned pytest,
                                           # hypothesis and ada-url on first run)
python run_tests.py -m "not slow"          # skip the timing tests
python run_tests.py tests/test_wpt_url.py  # any pytest arguments work
```

The suite takes about a minute. The Node.js differential tests run when `node` is on `PATH` and
are skipped with a message otherwise; everything else needs only Python.

Try your own inputs:

```sh
export PYTHONPATH=src                      # or: pip install -e .
python -m fingerpost parse 'https://user@EXAMPLE.com:0443/a/./b/../c?q=ü#top'
python -m fingerpost explain 'http://good.example@evil.example/'
python -m fingerpost diff 'http://0x7f.1/'
python -m fingerpost parse --escapes 'https://exa\x00mple.org/'     # type control characters
printf 'https://a.example/\nhttps://bad example/\n' | python -m fingerpost check -
```

Inputs with backslashes or control characters are easiest through `--escapes` or `-` (stdin):
some shells rewrite backslashes in arguments (Git Bash on Windows does; set
`MSYS_NO_PATHCONV=1`).

## Decisions

1. **A transcription, not an interpretation.** `src/fingerpost/_parser.py` has one method per
   state of the standard's state machine, with the standard's variable names. Reviewing a branch
   means reading one step of the spec next to it, and a future spec change maps one-to-one.
2. **Linear time on any input.** Appending one character at a time to a Python string attribute
   copies the string each time; a 1 MB fragment would take minutes. States that only accumulate
   ordinary characters consume a whole run per step instead. The output is identical (proven by
   the WPT and differential suites); 13 input shapes are timed to grow linearly.
3. **Our own Unicode tables.** `unicodedata` is frozen at the interpreter's Unicode version
   (Python 3.11 ships Unicode 14), so IDNA results would change with the Python version.
   `tools/gen_unicode.py` generates NFC, IDNA mapping, Bidi and joining tables for Unicode 18.0,
   checked against Unicode's own conformance files. Same answer on every Python.
4. **Errors point into your string.** The parser strips leading/trailing controls and deletes tabs
   and newlines before it starts. Error positions are mapped back through those edits, so a caret
   always lands on the character you typed.
5. **Setters mutate like browsers do.** `url.host = "example.com:99999"` changes the hostname and
   then rejects the port; it does not roll back. The WPT setter corpus checks exactly that.
6. **Lone surrogates become U+FFFD at the boundary.** A Python `str` can hold them, like a
   JavaScript string; Web IDL replaces them before `new URL()` runs, and so do we.
7. **Typed hosts.** A host is a `Domain`, `IPv4Address`, `IPv6Address`, `OpaqueHost` or
   `EmptyHost`, not a string, because the standard treats each differently.
8. **Fail closed in `diff`.** When `urllib.parse`'s host does not canonicalize to the standard's,
   the verdict is "different destination", never "probably fine".

## Honest limits

- **Pure Python speed.** About 30 µs for `https://example.org/`, 55–65 µs for a URL with every
  component or a Unicode host, and 3.6 s for a 10 MB URL (CPython 3.11 and 3.14 on a laptop).
  ada (C++) is one to two orders of magnitude faster. Use Fingerpost where agreement with
  browsers matters more than raw throughput.
- **Punycode labels are capped like browsers cap them:** decoding stops at 2,000 code points and
  encoding at 1,000 (the limits ICU and Firefox use; UTS #46 itself has none). Longer labels fail.
- **No legacy encodings.** The basic URL parser's `encoding` argument only matters for HTML
  documents in non-UTF-8 encodings; Fingerpost always uses UTF-8, as the standard says non-browser
  implementations may.
- **No `blob:` URL store, no Public Suffix List**, and `file:` origins are opaque (`"null"`), as
  in browsers and Node. Details and the rest: [EDGE_CASES.md](EDGE_CASES.md#not-handled-on-purpose).
- **`diff` compares against `urllib.parse` only**, and its numbers depend on the Python version:
  [`results/urllib_gap-py3.14.json`](results/urllib_gap-py3.14.json) (Python 3.14.3) and
  [`results/urllib_gap-py3.11.json`](results/urllib_gap-py3.11.json).
- **Browsers are not all standard-compliant.** The playground compares with *your* browser; where
  it differs from Fingerpost, check [wpt.fyi](https://wpt.fyi/results/url) for your browser's
  failures before assuming ours.

## How AI tools were used

The contest allows AI tools and asks entries to say how they were used. This project was built
with Claude Code (Anthropic) as a pair programmer: it transcribed the standard's algorithms into
code, generated the Unicode tables script, drafted tests and the playground, and ran the
measurements, under the author's direction and review. The design decisions above are the
author's. The part that matters for trust does not depend on any of that: the expected values in
the conformance tests come from the web-platform-tests, the Unicode Consortium and an independent
parser (ada), not from the code or the assistant that wrote it.

## Layout

```text
src/fingerpost/
  _parser.py      the basic URL parser (state machine)        _host.py     hosts, IPv4, IPv6
  _url.py         URL class and setters                       _search.py   URLSearchParams
  _idna.py        UTS #46 (domain to ASCII / Unicode)         _punycode.py RFC 3492
  _normalize.py   NFC                                          _unicode_data.py  generated tables
  _errors.py      the 31 named validation errors              _percent.py  percent-encode sets
  _explain.py     step-by-step trace                          _diff.py     vs urllib.parse
  __main__.py     CLI
tests/            pytest suite; tests/wpt and tests/unicode hold the vendored corpora
tools/            gen_unicode.py, differential.py, urllib_gap.py
playground/       the browser playground (Pyodide)
results/          measurement outputs quoted in this README
```

## License

MIT. The vendored web-platform-tests data is BSD-3-Clause (see `tests/wpt/README.md`); Unicode
data files are under the [Unicode License v3](https://www.unicode.org/license.txt).
