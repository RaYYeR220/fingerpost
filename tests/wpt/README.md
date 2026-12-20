# Vendored web-platform-tests data

These files are unmodified copies of
[`web-platform-tests/wpt/url/resources`](https://github.com/web-platform-tests/wpt/tree/master/url/resources)
at commit [`db49fbe837e09ba20962e232f6cd5c5085e5cde3`](https://github.com/web-platform-tests/wpt/tree/db49fbe837e09ba20962e232f6cd5c5085e5cde3/url/resources)
(9 December 2026), the corpus browsers run to prove they implement the URL Standard.

| File | Cases | What it checks |
|---|---:|---|
| `urltestdata.json` | 987 (305 must fail) | parse `input` against `base`, every getter |
| `urltestdata-javascript-only.json` | 3 | lone surrogates in the input |
| `setters_tests.json` | 284 | every URL setter |
| `IdnaTestV2.json` | 2,676 | UTS #46 processing as the URL Standard uses it |
| `IdnaTestV2-removed.json` | 3 | cases dropped from newer Unicode test files |
| `toascii.json` | 87 | hosts through the full URL parser |
| `percent-encoding.json` | 2 | percent-encoding per output encoding |

They are licensed under the 3-Clause BSD License by the web-platform-tests contributors.
To refresh them, download the same file names from a newer commit and update the hash above;
`test_corpus_is_the_pinned_size` will tell you that the counts changed.
