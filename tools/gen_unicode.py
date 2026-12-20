#!/usr/bin/env python3
"""Generate Fingerpost's Unicode tables from one pinned Unicode Character Database.

    python tools/gen_unicode.py           # download (cached) and regenerate
    python tools/gen_unicode.py --check   # exit 1 if the committed outputs are stale

Python's ``unicodedata`` follows the Unicode version of whichever interpreter runs
it, so IDNA mapping and NFC computed with it would change between Python releases.
This script pins one Unicode version instead and writes:

* ``src/fingerpost/_unicode_data.py``: the tables used at runtime by
  ``fingerpost._normalize`` (NFC) and ``fingerpost._idna`` (UTS #46);
* ``tests/unicode/*.txt.gz``: Unicode's own conformance files for the same version.

Every source file is checked against a pinned SHA-256 digest, so a regenerated
table can only differ from the committed one if this script changed. Downloads
are cached in ``tools/ucd-cache/`` (gitignored). Only the standard library is used.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import re
import sys
import urllib.request
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TypeVar

UNICODE_VERSION = "18.0.0"
BASE_URL = f"https://www.unicode.org/Public/{UNICODE_VERSION}"
ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT / "tools" / "ucd-cache" / UNICODE_VERSION
OUTPUT = ROOT / "src" / "fingerpost" / "_unicode_data.py"
TEST_DATA_DIR = ROOT / "tests" / "unicode"

CODE_POINT_LIMIT = 0x110000
LINE_LIMIT = 100


@dataclass(frozen=True)
class Source:
    name: str
    path: str
    sha256: str

    @property
    def url(self) -> str:
        return f"{BASE_URL}/{self.path}"


IDNA_MAPPING_TABLE = Source(
    "IdnaMappingTable.txt",
    "idna/IdnaMappingTable.txt",
    "a03b1eb38032268c696406a83f0972d6a815acd2c8d4151d42ec0fda70ffced1",
)
IDNA_TEST = Source(
    "IdnaTestV2.txt",
    "idna/IdnaTestV2.txt",
    "0236b75c5b20dfd857b3b5cf75509887959d6ab00d6c7bda9b7dc3df518c1fde",
)
UNICODE_DATA = Source(
    "UnicodeData.txt",
    "ucd/UnicodeData.txt",
    "0736451de439ae7baf1425136617da495e09ee5afbe6e394374db7009ea08950",
)
NORMALIZATION_PROPS = Source(
    "DerivedNormalizationProps.txt",
    "ucd/DerivedNormalizationProps.txt",
    "98ac7f67d985fe781e317f6182e885e94cabb0c314769e6dd73e48b226931ccd",
)
NORMALIZATION_TEST = Source(
    "NormalizationTest.txt",
    "ucd/NormalizationTest.txt",
    "25a50d816764b04abfb4a646d3eb2b2a803284c3873d9a06757b94fe4513dde3",
)
PROPERTY_VALUE_ALIASES = Source(
    "PropertyValueAliases.txt",
    "ucd/PropertyValueAliases.txt",
    "06c4c8eaf7b0bf34abe73b113da1215bd784ac254d4c223600b90267caa4bbbd",
)
BIDI_CLASS = Source(
    "DerivedBidiClass.txt",
    "ucd/extracted/DerivedBidiClass.txt",
    "d9e23222522551348ea1ccfbb4f62efbf98982afb95840f8959c08ed992c5607",
)
JOINING_TYPE = Source(
    "DerivedJoiningType.txt",
    "ucd/extracted/DerivedJoiningType.txt",
    "e2408ff2c92b175b0f7bf62c989bbb54c7b077528fe31f8d69b96fa09e7d61ed",
)

TABLE_SOURCES = (
    IDNA_MAPPING_TABLE,
    UNICODE_DATA,
    NORMALIZATION_PROPS,
    PROPERTY_VALUE_ALIASES,
    BIDI_CLASS,
    JOINING_TYPE,
)
VENDORED_TEST_FILES = (IDNA_TEST, NORMALIZATION_TEST)

# Status values of the IDNA Mapping Table (UTS #46 §5). "mapped" ranges are
# stored as their replacement string instead of a status number.
IDNA_STATUS_CODES = {"valid": 0, "ignored": 1, "deviation": 2, "disallowed": 3}

# --------------------------------------------------------------------------- sources


def fetch(source: Source) -> str:
    """Return the text of ``source``, downloading it into the cache on first use."""
    cached = CACHE_DIR / source.name
    if not cached.exists():
        print(f"[gen_unicode] downloading {source.url}", flush=True)
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(source.url, timeout=60) as response:
            data = response.read()
        cached.write_bytes(data)
    data = cached.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != source.sha256:
        raise SystemExit(
            f"[gen_unicode] {source.name}: SHA-256 {digest} does not match the pinned "
            f"{source.sha256}. Delete {cached} to download it again."
        )
    return data.decode("utf-8")


@dataclass(frozen=True)
class Record:
    first: int
    last: int
    fields: tuple[str, ...]


def parse_code_points(text: str) -> tuple[int, int]:
    """Parse ``XXXX`` or ``XXXX..YYYY`` into an inclusive range."""
    first, _, last = text.strip().partition("..")
    return int(first, 16), int(last or first, 16)


def records(text: str) -> Iterator[Record]:
    """Yield the data lines of a UCD file in the ``range ; field ; field # comment`` format."""
    for line in text.splitlines():
        data = line.partition("#")[0].strip()
        if not data:
            continue
        code_points, *fields = (part.strip() for part in data.split(";"))
        first, last = parse_code_points(code_points)
        yield Record(first, last, tuple(fields))


MISSING_LINE = re.compile(r"^# @missing: ([0-9A-F.]+)\s*;\s*(.+?)\s*$")


def missing_defaults(text: str) -> Iterator[tuple[int, int, str]]:
    """Yield the ``@missing`` default-value lines, in file order (later lines win)."""
    for line in text.splitlines():
        match = MISSING_LINE.match(line)
        if match:
            first, last = parse_code_points(match.group(1))
            yield first, last, match.group(2)


def property_aliases(text: str, property_name: str) -> dict[str, str]:
    """Map long property value names (``Right_To_Left``) to short ones (``R``)."""
    aliases: dict[str, str] = {}
    for line in text.splitlines():
        fields = [field.strip() for field in line.partition("#")[0].split(";")]
        if len(fields) >= 3 and fields[0] == property_name:
            short_name, long_name = fields[1], fields[2]
            aliases[long_name] = short_name
            aliases[short_name] = short_name
    return aliases


# --------------------------------------------------------------------------- tables


def enumerated_property(source_text: str, aliases: dict[str, str]) -> list[str]:
    """Return a per-code-point list of an enumerated property from a Derived*.txt file."""
    values = [""] * CODE_POINT_LIMIT
    for first, last, value in missing_defaults(source_text):
        values[first : last + 1] = [aliases[value]] * (last - first + 1)
    for record in records(source_text):
        value = aliases[record.fields[0]]
        values[record.first : record.last + 1] = [value] * (record.last - record.first + 1)
    if "" in values:
        raise SystemExit("[gen_unicode] property file leaves code points without a value")
    return values


def idna_values(text: str) -> list[int | str]:
    values: list[int | str | None] = [None] * CODE_POINT_LIMIT
    for record in records(text):
        status = record.fields[0]
        value: int | str
        if status == "mapped":
            value = "".join(chr(int(cp, 16)) for cp in record.fields[1].split())
        elif status in IDNA_STATUS_CODES:
            value = IDNA_STATUS_CODES[status]
        else:
            raise SystemExit(f"[gen_unicode] unexpected IDNA status {status!r}")
        values[record.first : record.last + 1] = [value] * (record.last - record.first + 1)
    if None in values:
        raise SystemExit("[gen_unicode] IdnaMappingTable.txt does not cover every code point")
    return [value for value in values if value is not None]


@dataclass(frozen=True)
class CharacterData:
    general_category: list[str]
    combining_class: list[int]
    decomposition: dict[int, tuple[int, ...]]


def unicode_data(text: str) -> CharacterData:
    """Read general category, combining class and canonical decompositions."""
    general_category = ["Cn"] * CODE_POINT_LIMIT
    combining_class = [0] * CODE_POINT_LIMIT
    decomposition: dict[int, tuple[int, ...]] = {}
    range_first: int | None = None
    for line in text.splitlines():
        if not line:
            continue
        fields = line.split(";")
        code_point = int(fields[0], 16)
        name, category, ccc, mapping = fields[1], fields[2], int(fields[3]), fields[5]
        # Large blocks are listed as a <..., First> / <..., Last> pair of lines.
        if name.endswith(", First>"):
            range_first = code_point
            continue
        first = code_point
        if name.endswith(", Last>"):
            assert range_first is not None
            first, range_first = range_first, None
        general_category[first : code_point + 1] = [category] * (code_point - first + 1)
        combining_class[first : code_point + 1] = [ccc] * (code_point - first + 1)
        # Compatibility mappings start with a <tag>; NFC only uses canonical ones.
        if mapping and not mapping.startswith("<"):
            decomposition[code_point] = tuple(int(cp, 16) for cp in mapping.split())
    return CharacterData(general_category, combining_class, decomposition)


def full_decomposition(code_point: int, single: dict[int, tuple[int, ...]]) -> list[int]:
    if code_point not in single:
        return [code_point]
    return [part for cp in single[code_point] for part in full_decomposition(cp, single)]


def binary_property(text: str, name: str) -> set[int]:
    members: set[int] = set()
    for record in records(text):
        if record.fields[0] == name:
            members.update(range(record.first, record.last + 1))
    return members


def nfc_quick_check_not_yes(text: str) -> set[int]:
    members: set[int] = set()
    for record in records(text):
        if record.fields[0] == "NFC_QC" and record.fields[1] in ("N", "M"):
            members.update(range(record.first, record.last + 1))
    return members


@dataclass(frozen=True)
class Tables:
    idna: list[int | str]
    bidi_class: list[str]
    joining_type: list[str]
    marks: set[int]
    combining_class: dict[int, int]
    decomposition: dict[int, list[int]]
    composition: dict[tuple[int, int], int]
    nfc_unstable: set[int]


def build_tables() -> Tables:
    aliases_text = fetch(PROPERTY_VALUE_ALIASES)
    characters = unicode_data(fetch(UNICODE_DATA))
    normalization_props = fetch(NORMALIZATION_PROPS)

    exclusions = binary_property(normalization_props, "Full_Composition_Exclusion")
    # Primary composites (UAX #15 §3): two-code-point canonical decompositions of
    # characters that are not excluded from composition.
    composition = {
        (parts[0], parts[1]): code_point
        for code_point, parts in characters.decomposition.items()
        if len(parts) == 2 and code_point not in exclusions
    }
    combining_class = {cp: ccc for cp, ccc in enumerate(characters.combining_class) if ccc != 0}
    # The NFC quick check answers "yes" when every character has NFC_QC=Yes and
    # canonical combining class 0 (UAX #15 §9); these are the code points that fail it.
    nfc_unstable = nfc_quick_check_not_yes(normalization_props) | set(combining_class)
    return Tables(
        idna=idna_values(fetch(IDNA_MAPPING_TABLE)),
        bidi_class=enumerated_property(fetch(BIDI_CLASS), property_aliases(aliases_text, "bc")),
        joining_type=enumerated_property(fetch(JOINING_TYPE), property_aliases(aliases_text, "jt")),
        marks={cp for cp, gc in enumerate(characters.general_category) if gc in ("Mn", "Mc", "Me")},
        combining_class=combining_class,
        decomposition={
            cp: full_decomposition(cp, characters.decomposition)
            for cp in sorted(characters.decomposition)
        },
        composition=composition,
        nfc_unstable=nfc_unstable,
    )


# --------------------------------------------------------------------------- output


T = TypeVar("T")


def runs(values: Sequence[T]) -> tuple[list[int], list[T]]:
    """Compress a per-code-point list into parallel (range start, value) lists."""
    starts: list[int] = []
    run_values: list[T] = []
    for code_point, value in enumerate(values):
        if not run_values or value != run_values[-1]:
            starts.append(code_point)
            run_values.append(value)
    return starts, run_values


def boundaries(members: set[int]) -> list[int]:
    """Encode a set as sorted [start, stop, start, stop, ...] (half-open ranges)."""
    edges: list[int] = []
    for code_point in sorted(members):
        if edges and edges[-1] == code_point:
            edges[-1] = code_point + 1
        else:
            edges.extend((code_point, code_point + 1))
    return edges


def string_literal(text: str) -> str:
    # ascii() escapes every non-ASCII and non-printable code point, so the
    # generated source never contains combining marks or bidi controls.
    return ascii(text)


def wrapped(items: Sequence[str], indent: str = "    ") -> list[str]:
    lines: list[str] = []
    current = indent
    for item in items:
        piece = item + ","
        if current != indent and len(current) + 1 + len(piece) > LINE_LIMIT:
            lines.append(current)
            current = indent
        current += piece if current == indent else " " + piece
    if current != indent:
        lines.append(current)
    return lines


def tuple_block(name: str, annotation: str, items: Sequence[str]) -> list[str]:
    return [f"{name}: {annotation} = (", *wrapped(items), ")"]


def dict_block(name: str, annotation: str, items: Sequence[str]) -> list[str]:
    return [f"{name}: {annotation} = {{", *wrapped(items), "}"]


def render(tables: Tables) -> str:
    sources = "\n".join(
        f"    {source.url}\n        sha256 {source.sha256}" for source in TABLE_SOURCES
    )
    lines = [
        f'"""Unicode {UNICODE_VERSION} tables for NFC and UTS #46 processing.',
        "",
        f"Generated by tools/gen_unicode.py from Unicode {UNICODE_VERSION}. Do not edit.",
        "",
        "Sources:",
        sources,
        '"""',
        "",
        f'UNICODE_VERSION = "{UNICODE_VERSION}"',
        "",
        "# The tables below are laid out by the generator, not by a code formatter.",
        "# fmt: off",
        "",
        "# IDNA Mapping Table (UTS #46 section 5). Code points IDNA_STARTS[i] up to",
        "# IDNA_STARTS[i + 1] - 1 share IDNA_VALUES[i]: one of the status numbers below,",
        "# or, for status 'mapped', the replacement string.",
        *(f"IDNA_{name.upper()} = {code}" for name, code in IDNA_STATUS_CODES.items()),
        "",
    ]
    starts, values = runs(tables.idna)
    lines += tuple_block("IDNA_STARTS", "tuple[int, ...]", [hex(cp) for cp in starts])
    lines += tuple_block(
        "IDNA_VALUES",
        "tuple[int | str, ...]",
        [string_literal(v) if isinstance(v, str) else str(v) for v in values],
    )

    lines += ["", "# Bidi_Class short names (UAX #44), including the @missing defaults."]
    starts, names = runs(tables.bidi_class)
    lines += tuple_block("BIDI_CLASS_STARTS", "tuple[int, ...]", [hex(cp) for cp in starts])
    lines += tuple_block("BIDI_CLASS_VALUES", "tuple[str, ...]", [f'"{n}"' for n in names])

    lines += ["", "# Joining_Type short names (UAX #44), U for code points not listed."]
    starts, names = runs(tables.joining_type)
    lines += tuple_block("JOINING_TYPE_STARTS", "tuple[int, ...]", [hex(cp) for cp in starts])
    lines += tuple_block("JOINING_TYPE_VALUES", "tuple[str, ...]", [f'"{n}"' for n in names])

    lines += [
        "",
        "# General_Category=Mark (Mn, Mc, Me) as half-open ranges [start, stop, start, stop, ...]:",
        "# a code point is a mark when bisect_right(MARK_BOUNDARIES, cp) is odd.",
    ]
    lines += tuple_block(
        "MARK_BOUNDARIES", "tuple[int, ...]", [hex(cp) for cp in boundaries(tables.marks)]
    )

    lines += [
        "",
        "# Code points that fail the NFC quick check (NFC_QC is No or Maybe, or the",
        "# canonical combining class is not 0), in the same boundary encoding.",
    ]
    lines += tuple_block(
        "NFC_UNSTABLE_BOUNDARIES",
        "tuple[int, ...]",
        [hex(cp) for cp in boundaries(tables.nfc_unstable)],
    )

    lines += ["", "# Canonical_Combining_Class for every character where it is not 0."]
    lines += dict_block(
        "COMBINING_CLASS",
        "dict[str, int]",
        [f"{string_literal(chr(cp))}: {ccc}" for cp, ccc in sorted(tables.combining_class.items())],
    )

    lines += [
        "",
        "# Full canonical decompositions (Decomposition_Mapping applied recursively, not",
        "# yet canonically ordered). Hangul syllables are decomposed algorithmically.",
    ]
    lines += dict_block(
        "CANONICAL_DECOMPOSITION",
        "dict[str, str]",
        [
            f"{string_literal(chr(cp))}: {string_literal(''.join(map(chr, parts)))}"
            for cp, parts in tables.decomposition.items()
        ],
    )

    lines += [
        "",
        "# Primary composites keyed by their two-character canonical decomposition,",
        "# excluding Full_Composition_Exclusion. Hangul is composed algorithmically.",
    ]
    lines += dict_block(
        "CANONICAL_COMPOSITION",
        "dict[str, str]",
        [
            f"{string_literal(chr(first) + chr(second))}: {string_literal(chr(composite))}"
            for (first, second), composite in sorted(tables.composition.items())
        ],
    )
    return "\n".join(lines) + "\n"


def gzipped(text: str) -> bytes:
    # mtime=0 and no file name keep the archive byte-for-byte reproducible.
    return gzip.compress(text.encode("utf-8"), compresslevel=9, mtime=0)


def outputs() -> dict[Path, bytes]:
    result = {OUTPUT: render(build_tables()).encode("utf-8")}
    for source in VENDORED_TEST_FILES:
        result[TEST_DATA_DIR / f"{source.name}.gz"] = gzipped(fetch(source))
    return result


def stale(path: Path, wanted: bytes) -> bool:
    if not path.exists():
        return True
    current = path.read_bytes()
    if path.suffix == ".gz":
        # Compare contents: different zlib builds may compress differently.
        return gzip.decompress(current) != gzip.decompress(wanted)
    return current != wanted


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check", action="store_true", help="report stale outputs instead of writing them"
    )
    args = parser.parse_args(argv)
    stale_outputs = {path: data for path, data in outputs().items() if stale(path, data)}
    for path, data in stale_outputs.items():
        if args.check:
            print(f"[gen_unicode] stale: {path.relative_to(ROOT)}")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        print(f"[gen_unicode] wrote {path.relative_to(ROOT)} ({len(data):,} bytes)")
    return 1 if args.check and stale_outputs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
