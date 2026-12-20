# Edge cases

Every edge case Fingerpost claims to handle, the rule that decides it, and the test that proves it.
`tests/test_claims.py` parses this table and fails if any listed test stops existing, so the table
cannot drift away from the suite.

Spec references are to the [URL Standard](https://url.spec.whatwg.org/) (8 December 2026) unless
marked UTS #46 or RFC.

## Empty and blank input

| Edge case | Rule | Test |
|---|---|---|
| `""`, `" "`, `"\t\n"`, `"\x00"` with no base | no scheme state: no base → `missing-scheme-non-relative-URL`, failure | `tests/test_hostile.py::test_empty_and_blank_input_fail_cleanly` |
| `""` with a base | relative state: the base without its fragment | `tests/test_hostile.py::test_empty_input_with_a_base_is_the_base_without_fragment` |
| `None`, `bytes`, `int`, `list` | not a string: `TypeError` naming the type (bytes: "decode it first") | `tests/test_hostile.py::test_wrong_types_raise_type_error_not_something_random` |
| Empty host after `@` / before `:` | `host-missing`, failure | `tests/test_validation_errors.py::test_named_error` |
| Empty opaque host (`sc://`) | the empty host, which cannot carry credentials or a port | `tests/test_wpt_setters.py::test_setter` |

## Malformed input

| Edge case | Rule | Test |
|---|---|---|
| Leading/trailing C0 controls and spaces | stripped, `invalid-URL-unit` recorded | `tests/test_validation_errors.py::test_named_error` |
| Tabs and newlines anywhere (`ht\ttps://`) | removed before parsing, error points at the original index | `tests/test_validation_errors.py::test_named_error` |
| `%` not followed by two hex digits | kept literally, `invalid-URL-unit` | `tests/test_validation_errors.py::test_named_error` |
| Forbidden domain code points, also when percent-encoded (`a%2Fb`, `a%00b`, `a%40b`, `a<b`) | domain parser: forbidden domain code point → failure | `tests/test_hostile.py::test_forbidden_domain_code_points_fail_even_when_percent_encoded` |
| Lone surrogates in a Python `str` | converted to U+FFFD at the API boundary (USVString) | `tests/test_hostile.py::test_lone_surrogates_become_replacement_characters` |
| A surrogate pair written as two code points | joined into one scalar value, as JavaScript does | `tests/test_hostile.py::test_surrogate_pair_written_as_two_code_points_is_joined` |
| Lone surrogate inside a host | U+FFFD is disallowed by UTS #46 → failure, never `UnicodeEncodeError` | `tests/test_hostile.py::test_lone_surrogate_in_host_fails_instead_of_crashing` |
| Invalid UTF-8 after percent-decoding a query | U+FFFD, never an exception | `tests/test_hostile.py::test_url_search_params_tolerate_invalid_percent_utf8` |
| Ports: letters, `-1`, `65536`, `99999999999` | `port-invalid` / `port-out-of-range`, failure | `tests/test_validation_errors.py::test_named_error` |
| Every one of the 31 named validation errors | the standard's name, fatal or not, exact index | `tests/test_validation_errors.py::test_every_named_error_is_covered` |

## Huge input

| Edge case | Rule | Test |
|---|---|---|
| Port with 5,000 leading zeros | valid (it is port 80 / 443); digits never reach `int()` whole | `tests/test_hostile.py::test_port_with_thousands_of_leading_zeros_is_still_port_80` |
| 5,000-digit port | `port-out-of-range`, not CPython's 4,300-digit `int()` limit | `tests/test_hostile.py::test_huge_port_fails_as_out_of_range_not_as_int_digit_limit` |
| 5,000-digit IPv4 parts (decimal, hex, octal, last part) | `IPv4-out-of-range-part` | `tests/test_hostile.py::test_huge_ipv4_numbers_fail_as_out_of_range` |
| IPv4 part with 5,000 leading zeros | still parses (`0x000…07f.1` is 127.0.0.1) | `tests/test_hostile.py::test_ipv4_with_thousands_of_leading_zeros_parses` |
| 100,000 `../` segments | climbs to the root, no recursion | `tests/test_hostile.py::test_one_hundred_thousand_double_dots_climb_to_root` |
| 5,000 invalid code points | first 1,000 errors kept, the rest counted; strict mode still rejects | `tests/test_hostile.py::test_error_list_is_capped_but_counted` |
| 13 shapes of long input (paths, segments, credentials, `[[[`, `:::`, tabs…) | parse time grows linearly (4× input < 8× time) | `tests/test_hostile.py::test_parse_time_grows_linearly` |
| A 10 MB URL | parses in seconds | `tests/test_hostile.py::test_ten_megabyte_url_parses_in_seconds` |

## Ambiguous input

| Edge case | Rule | Test |
|---|---|---|
| `0x7f.1`, `2130706433`, `0177.0.0.1`, `127.1`, `0x7F000001` | IPv4 parser: all are 127.0.0.1 | `tests/test_hostile.py::test_every_spelling_of_an_ip_address_is_normalized` |
| Any 32-bit number in decimal, hex, octal and dotted form | same host | `tests/test_properties.py::test_every_ipv4_spelling_of_a_number_is_the_same_host` |
| `1.256` vs `1.256.1.1` | a last part may span the remaining bytes; a middle part over 255 fails | `tests/test_validation_errors.py::test_named_error` |
| `09`, `08.1` | ends in a number but not valid octal → failure | `tests/test_wpt_url.py::test_urltestdata` |
| Backslashes in special URLs (`http:\\evil\`) | `\` acts as `/` for special schemes only | `tests/test_hostile.py::test_host_confusion_resolves_the_way_browsers_do` |
| `@` in userinfo, `\@`, `#@`, `?@` | the last `@` before the authority ends wins | `tests/test_hostile.py::test_host_confusion_resolves_the_way_browsers_do` |
| IPv6 compression, embedded IPv4, leading zeros | RFC 5952 serialization, round-trips | `tests/test_properties.py::test_ipv6_serialization_matches_rfc_5952_and_round_trips` |
| `%2e`, `%2E%2e`, `.%2e` path segments | single/double-dot segments | `tests/test_wpt_url.py::test_urltestdata` |
| Windows drive letters (`C|`, `c:`) in `file:` URLs, and `a:b` which is not one | quirks of §4.4; a drive letter is exactly two code points | `tests/test_oracle_deviations.py::test_drive_letter_is_exactly_two_code_points` |
| Relative input against `about:blank` / `mailto:` | only `#fragment` resolves | `tests/test_oracle_deviations.py::test_opaque_base_only_accepts_a_fragment` |
| Spaces in opaque paths (`mailto:a b`) | kept, but written `%20` before `?`/`#` so a re-parse keeps them | `tests/test_properties.py::test_href_is_ascii_without_controls` |
| ASCII `xn--` hosts with invalid Punycode | accepted, lowercased (8 Dec 2026 change); recorded as `domain-to-ASCII` | `tests/test_oracle_deviations.py::test_fingerpost_follows_the_standard` |
| Hosts of Arabic-Indic digits only | Bidi Rule (UTS #46 CheckBidi) → failure | `tests/test_oracle_deviations.py::test_bidi_rule_applies_to_hosts` |
| Setters that fail half-way (`host = "example.com:99999"`) | the hostname still changes; the port does not | `tests/test_wpt_setters.py::test_setter` |
| Sorting `URLSearchParams` with astral characters | by UTF-16 code units, stable | `tests/test_search_params.py::test_sort_is_stable_and_by_utf16_code_units` |
| Serializing then re-parsing any URL | identical URL (fixed point) | `tests/test_properties.py::test_serialization_is_a_fixed_point` |

## Diagnostics and the Python API

| Edge case | Rule | Test |
|---|---|---|
| A failure after more than 1,000 repaired errors | the fatal error is always the last entry; the rest are counted in `dropped_errors` | `tests/test_api_contract.py::test_fatal_error_is_kept_even_past_the_error_cap` |
| Errors inside a percent-encoded host (`%31%32%37.0x1`) | indexes into the decoded host would be wrong, so they point at the host's start | `tests/test_api_contract.py::test_errors_inside_a_percent_encoded_host_point_at_the_host` |
| An out-of-range IPv4 part that also fails | one `IPv4-out-of-range-part`, not two (IPv4 parser steps 7–9) | `tests/test_api_contract.py::test_ipv4_range_error_is_signalled_once_even_when_fatal` |
| Two kinds of bad unit in one path segment | errors come out in input order | `tests/test_api_contract.py::test_errors_of_one_run_are_in_input_order` |
| Assigning `href` | a new parse: its diagnostics replace the old ones | `tests/test_api_contract.py::test_href_setter_replaces_the_diagnostics` |
| A URL used as a dict key, then changed | URLs are mutable, so unhashable (equality still works) | `tests/test_api_contract.py::test_url_is_mutable_so_not_hashable` |
| `copy.copy(url)` | an independent URL, search params included | `tests/test_api_contract.py::test_copies_are_independent` |
| Opaque origins | each equals itself and nothing else (HTML "same origin") | `tests/test_api_contract.py::test_opaque_origins_equal_only_themselves` |
| A valid URL string | records no validation error at all, including a plain four-part IPv4 | `tests/test_beyond_wpt.py::test_valid_url_strings_record_no_validation_errors` |
| `\` after a port | ends the port for special URLs, fails for others | `tests/test_beyond_wpt.py::test_backslash_ends_the_port_of_a_special_url` |
| IPv6 pieces of five hex digits | `IPv6-invalid-code-point` at the fifth digit | `tests/test_beyond_wpt.py::test_ipv6_piece_has_at_most_four_hex_digits` |

## Internationalized hosts (UTS #46)

| Edge case | Rule | Test |
|---|---|---|
| `．`, `。`, `｡` between labels | they map to `.` and separate labels (UTS #46 §2.3) | `tests/test_idna.py::test_label_separators` |
| Soft hyphen and other "ignored" code points | removed; a host of only those becomes empty → failure | `tests/test_idna.py::test_ignored_code_points` |
| ZWJ / ZWNJ | kept (Nontransitional), then CheckJoiners (RFC 5892 ContextJ) | `tests/test_idna.py::test_joiners` |
| `xn--` labels with invalid Punycode, or decoding to ASCII | strict run fails; non-ASCII input fails, ASCII input is only lowercased | `tests/test_idna.py::test_invalid_ace_labels` |
| `XN--` in capitals | mapped to `xn--` before the prefix check | `tests/test_idna.py::test_uppercase_ace_prefix_is_mapped_first` |
| A label that starts with a combining mark | UTS #46 §4.1 criterion 6 → failure | `tests/test_idna.py::test_label_starting_with_combining_mark` |
| Mixed-direction labels (Hebrew, Arabic, Arabic-Indic digits) | Bidi Rule, RFC 5893 §2, only in Bidi domain names | `tests/test_idna.py::test_bidi_rule` |
| Trailing dot, empty labels | survive in the URL; the strict run records `A4_2` | `tests/test_idna.py::test_empty_labels` |
| Very long Punycode labels | capped at 2,000 / 1,000 code points, like ICU and Firefox | `tests/test_idna.py::test_punycode_length_limits` |
| A 1,000,000-code-point domain | linear-ish time | `tests/test_idna.py::test_million_character_domain` |
| Any string at all through IDNA | success or `IdnaError`, nothing else | `tests/test_idna.py::test_only_idna_error_escapes` |
| Punycode overflow, invalid digits, truncation | RFC 3492 §6.2 "fail" steps | `tests/test_punycode.py::test_decode_failures` |

## Not handled (on purpose)

| Case | Why |
|---|---|
| Non-UTF-8 query encodings (`encoding` argument of the basic URL parser) | Only HTML documents in legacy encodings need it; the standard says non-browser implementations only need the basic URL parser with UTF-8. |
| `blob:` URL store | A browser-only object store; `blob:` origins are derived from the inner URL, as the standard does when the store has no entry. |
| Public Suffix List (registrable domain) | Not part of parsing; needs a list that changes weekly. |
| Origin of `file:` URLs | The standard leaves it to implementations; Fingerpost returns an opaque origin (`"null"`), like browsers and Node. |
| Code points assigned after Unicode 18.0 | IDNA tables are generated for Unicode 18.0; newer characters are treated as unassigned. |
