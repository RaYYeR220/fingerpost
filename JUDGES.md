# Reviewing Fingerpost in five minutes

Discipline: **Precision**. Everything below runs from a clean checkout with Python 3.11+.

## 1. Run the tests (one command, ~1 minute)

```sh
git clone https://github.com/RaYYeR220/fingerpost && cd fingerpost
python run_tests.py
```

It creates `.venv-test/` with pinned pytest, Hypothesis and ada-url on first run, then runs about
14,700 tests. If `node` is on your PATH, the Node.js differential tests run too; otherwise they
are skipped with a message.

## 2. Read the tests that matter most

| File | Why it matters |
|---|---|
| `tests/test_wpt_url.py`, `tests/test_wpt_setters.py`, `tests/test_wpt_hosts.py` | The URL Standard's own corpus (web-platform-tests, pinned): expected values we did not write. |
| `tests/test_validation_errors.py` | All 31 named validation errors, each with the exact index it points at; a meta-test fails if the standard's list and ours drift. |
| `tests/test_hostile.py` | Empty, malformed, huge and ambiguous input; linear-time checks; an exhaustive check over all 1,114,112 code points. |
| `tests/test_differential.py`, `tests/test_oracle_deviations.py` | Same inputs through ada 4.1 (0 disagreements on 1,000,000) and Node.js (4 documented Node bugs, each with a reproducer). |
| `tests/test_properties.py` | Hypothesis invariants (fixed point, only `URLParseError` escapes, RFC 5952 IPv6). |
| `tests/test_beyond_wpt.py` | Rules the corpus never exercises, found by mutation testing; every expected value derived from a cited spec step. |
| `tests/test_claims.py` | Every row of EDGE_CASES.md and every measured number in the README must match the code and `results/`. |

## 3. Try to break it

The quickest way is the playground, where **your browser's own `new URL()` is the referee**:
https://rayyer220.github.io/fingerpost/playground/ (a 98-second tour: https://youtu.be/DG2d25oeI04)

Or from the checkout:

```sh
export PYTHONPATH=src
python -m fingerpost parse  'https://user@EXAMPLE.com:0443/a/./b/../c?q=ü#top'
python -m fingerpost explain 'http://good.example@evil.example/'
python -m fingerpost diff   'http://0x7f.1/'
python -m fingerpost parse --escapes 'https://exa\x00mple.org/'    # \t \x00 \ud800 ...
python -m fingerpost parse - < some-file.txt                       # exact bytes from stdin
```

Wrong input fails loudly: the standard's error name, the index, and a caret under the character.
`--strict` also rejects what browsers would silently repair.

## 4. Where the claims come from

| Claim | Evidence |
|---|---|
| 987/987, 284/284, 2,675/2,675 WPT cases | `python run_tests.py tests/test_wpt_url.py tests/test_wpt_setters.py tests/test_wpt_hosts.py` |
| 1,000,000 inputs, 0 disagreements with ada 4.1 | `results/differential.json`, rerun with `.venv-test/bin/python tools/differential.py` |
| 44 of 312 web URLs go elsewhere with `urllib.parse` | `results/urllib_gap-py3.14.json`, rerun with `python tools/urllib_gap.py` |
| 89.4% mutation score, every survivor classified (0 untested behaviour) | `results/mutation.json`; rerun with `mutmut run` (Linux/macOS, config in `pyproject.toml`), then `python tools/mutation_report.py` |
| What is not handled | README "Honest limits" and the last table of EDGE_CASES.md |
