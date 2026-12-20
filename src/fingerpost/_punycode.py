"""Punycode (RFC 3492), the Bootstring profile used for IDNA "xn--" labels.

Written from the RFC's pseudocode (§6.2 decoding, §6.3 encoding) with its
overflow checks (§6.4). Inputs and outputs are code points, not bytes.
"""

from __future__ import annotations

import re

# RFC 3492 §5: parameter values for Punycode.
BASE = 36
TMIN = 1
TMAX = 26
SKEW = 38
DAMP = 700
INITIAL_BIAS = 72
INITIAL_N = 0x80
DELIMITER = "-"

# §6.4 leaves the integer width to the implementation. Like ICU and punycode.js,
# use a signed 32-bit limit; 26 bits already suffice for every valid IDNA label.
MAXINT = 0x7FFFFFFF

# §5: digit values 0-25 are a-z and 26-35 are 0-9; the encoder emits lowercase.
_DIGITS = "abcdefghijklmnopqrstuvwxyz0123456789"
_MAX_CODE_POINT = 0x10FFFF
_SURROGATES = range(0xD800, 0xE000)
_SURROGATE = re.compile("[\ud800-\udfff]")


class PunycodeError(ValueError):
    """The input cannot be converted (RFC 3492 says the conversion must "fail")."""


def _digit_value(character: str) -> int:
    """§5: A-Z and a-z are 0-25 (case-insensitively), 0-9 are 26-35."""
    if "a" <= character <= "z":
        return ord(character) - ord("a")
    if "A" <= character <= "Z":
        return ord(character) - ord("A")
    if "0" <= character <= "9":
        return ord(character) - ord("0") + 26
    raise PunycodeError(f"invalid Punycode digit {character!r}")


def _threshold(k: int, bias: int) -> int:
    """§6.2/§6.3: t = tmin if k <= bias, tmax if k >= bias + tmax, else k - bias."""
    if k <= bias:
        return TMIN
    if k >= bias + TMAX:
        return TMAX
    return k - bias


def _adapt(delta: int, num_points: int, first_time: bool) -> int:
    """§6.1: bias adaptation after each delta."""
    delta = delta // DAMP if first_time else delta // 2
    delta += delta // num_points
    k = 0
    while delta > ((BASE - TMIN) * TMAX) // 2:
        delta //= BASE - TMIN
        k += BASE
    return k + ((BASE - TMIN + 1) * delta) // (delta + SKEW)


def decode(text: str) -> str:
    """Decode a Punycode string (without the "xn--" prefix) to Unicode. RFC 3492 §6.2.

    Each decoded code point is inserted into a list, an O(n) move, so callers
    bound the input (IDNA processing caps it at 2000 code points, as ICU does).
    """
    delimiter_index = text.rfind(DELIMITER)
    # "consume all code points before the last delimiter (if there is one) and
    # copy them to output, fail on any non-basic code point; if more than zero
    # code points were consumed then consume one more (the last delimiter)".
    if delimiter_index > 0:
        basic = text[:delimiter_index]
        if not basic.isascii():
            raise PunycodeError("non-basic code point before the last delimiter")
        output = list(basic)
        position = delimiter_index + 1
    else:
        output = []
        position = 0

    n = INITIAL_N
    i = 0
    bias = INITIAL_BIAS
    length = len(text)
    while position < length:
        old_i = i
        w = 1
        k = BASE
        while True:
            if position >= length:
                raise PunycodeError("truncated Punycode input")
            digit = _digit_value(text[position])
            position += 1
            if digit > (MAXINT - i) // w:
                raise PunycodeError("Punycode overflow")
            i += digit * w
            t = _threshold(k, bias)
            if digit < t:
                break
            if w > MAXINT // (BASE - t):
                raise PunycodeError("Punycode overflow")
            w *= BASE - t
            k += BASE
        bias = _adapt(i - old_i, len(output) + 1, old_i == 0)
        if i // (len(output) + 1) > MAXINT - n:
            raise PunycodeError("Punycode overflow")
        n += i // (len(output) + 1)
        i %= len(output) + 1
        # The RFC works on abstract code points; a Python str (and every Unicode
        # encoding form) can only carry scalar values.
        if n > _MAX_CODE_POINT or n in _SURROGATES:
            raise PunycodeError(f"Punycode decodes to U+{n:X}, which is not a scalar value")
        output.insert(i, chr(n))
        i += 1
    return "".join(output)


def encode(text: str) -> str:
    """Encode Unicode text as Punycode (without the "xn--" prefix). RFC 3492 §6.3."""
    if _SURROGATE.search(text):
        raise PunycodeError("lone surrogates cannot be encoded")
    output = [character for character in text if character < "\x80"]
    basic_count = len(output)
    if basic_count:
        output.append(DELIMITER)

    # §6.3 rescans the whole input once per distinct code point m, adding one to
    # delta for each code point smaller than m and emitting delta at each m. The
    # count of smaller code points before every position gives the same deltas
    # without the rescans, so hostile input costs O(n log n), not O(n * distinct).
    code_points = [ord(character) for character in text]
    smaller_before = _count_smaller_before(code_points)
    occurrences = sorted(
        (cp, position) for position, cp in enumerate(code_points) if cp >= INITIAL_N
    )

    n = INITIAL_N
    delta = 0
    bias = INITIAL_BIAS
    handled = basic_count  # h in the RFC
    smaller_total = basic_count  # code points < m anywhere in the input
    index = 0
    while index < len(occurrences):
        m = occurrences[index][0]
        if m - n > (MAXINT - delta) // (handled + 1):
            raise PunycodeError("Punycode overflow")
        delta += (m - n) * (handled + 1)
        n = m
        previous_smaller = 0
        while index < len(occurrences) and occurrences[index][0] == m:
            position = occurrences[index][1]
            # Code points < m between the previous occurrence of m and this one.
            delta += smaller_before[position] - previous_smaller
            if delta > MAXINT:
                raise PunycodeError("Punycode overflow")
            previous_smaller = smaller_before[position]
            _append_integer(output, delta, bias)
            bias = _adapt(delta, handled + 1, handled == basic_count)
            delta = 0
            handled += 1
            index += 1
        # Code points < m after the last occurrence, then the RFC's final increment.
        delta += smaller_total - previous_smaller + 1
        smaller_total = handled
        n += 1
    return "".join(output)


def _append_integer(output: list[str], q: int, bias: int) -> None:
    """§6.3: append q as a generalized variable-length integer."""
    k = BASE
    while True:
        t = _threshold(k, bias)
        if q < t:
            break
        output.append(_DIGITS[t + (q - t) % (BASE - t)])
        q = (q - t) // (BASE - t)
        k += BASE
    output.append(_DIGITS[q])


def _count_smaller_before(values: list[int]) -> list[int]:
    """For each index p, count indexes q < p with values[q] < values[p] (Fenwick tree)."""
    ranks = {value: rank for rank, value in enumerate(sorted(set(values)), start=1)}
    tree = [0] * (len(ranks) + 1)
    counts = []
    for value in values:
        rank = ranks[value]
        total = 0
        node = rank - 1
        while node:
            total += tree[node]
            node &= node - 1
        counts.append(total)
        node = rank
        while node < len(tree):
            tree[node] += 1
            node += node & -node
    return counts
