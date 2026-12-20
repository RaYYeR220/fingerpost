"""Command-line interface: ``python -m fingerpost <command> ...`` (``fingerpost`` if installed).

Commands:
  parse    show every component of a URL, or why it is not one
  explain  replay the standard's state machine step by step
  diff     compare with Python's urllib.parse: where does the request really go?
  check    exit 0 only for valid URL strings (strict mode); one URL per line on stdin with '-'
  batch    JSON lines in ({"input": ..., "base": ...}), JSON lines out

Hostile input is easier to type with --escapes, which reads Python-style
escapes in the arguments ('http://a\\x00b', '\\t', '\\ud800'), or by passing
'-' to read the input verbatim from stdin.

Exit codes: 0 success; 1 the input is not a (valid) URL, or for ``diff`` the
two parsers disagree (any verdict other than "agree" and "both-reject");
2 usage error (bad arguments, an undecodable escape, a malformed batch line).
"""

from __future__ import annotations

import argparse
import codecs
import json
import sys
from collections.abc import Sequence
from typing import Any, TextIO

from ._diff import compare, render
from ._errors import URLParseError
from ._explain import explain
from ._url import URL, parse

EXIT_OK, EXIT_INVALID, EXIT_USAGE = 0, 1, 2


def _decode_escapes(text: str) -> str:
    # 'unicode_escape' works on bytes; going through latin-1 keeps non-ASCII
    # arguments intact only if they are first escaped themselves.
    return codecs.decode(text.encode("unicode_escape").replace(b"\\\\", b"\\"),
                         "unicode_escape")


def _read_input(value: str, escapes: bool, stdin: TextIO) -> str:
    if value == "-":
        data = stdin.read()
        # A shell 'echo' or here-string adds one newline that is not part of the URL.
        return data[:-1] if data.endswith("\n") else data
    return _decode_escapes(value) if escapes else value


def _print_components(url: URL, out: TextIO) -> None:
    components = url.components()
    width = max(len(name) for name in components)
    for name, value in components.items():
        out.write(f"{name:>{width}}  {value if value is not None else '(null)'}\n")
    if url.validation_errors:
        out.write("\nrepaired (not a valid URL string):\n")
        for error in url.validation_errors:
            out.write(f"  {error}\n")
    else:
        out.write("\nvalid URL string: yes\n")


def _error_json(error: URLParseError) -> dict[str, Any]:
    return {"failure": True, "code": error.code, "position": error.position,
            "detail": error.detail}


def cmd_parse(args: argparse.Namespace, out: TextIO, stdin: TextIO) -> int:
    text = _read_input(args.url, args.escapes, stdin)
    base = _read_input(args.base, args.escapes, stdin) if args.base is not None else None
    try:
        url = parse(text, base, strict=args.strict)
    except URLParseError as exc:
        if args.json:
            out.write(json.dumps(_error_json(exc)) + "\n")
        else:
            out.write(str(exc) + "\n")
        return EXIT_INVALID
    if args.json:
        payload = url.components()
        payload["validation_errors"] = [
            {"code": e.code, "position": e.position, "detail": e.detail}
            for e in url.validation_errors]
        out.write(json.dumps(payload, ensure_ascii=False) + "\n")
    else:
        _print_components(url, out)
    return EXIT_OK


def cmd_explain(args: argparse.Namespace, out: TextIO, stdin: TextIO) -> int:
    text = _read_input(args.url, args.escapes, stdin)
    base = _read_input(args.base, args.escapes, stdin) if args.base is not None else None
    try:
        result = explain(text, base)
    except URLParseError as exc:
        out.write(str(exc) + "\n")
        return EXIT_INVALID
    out.write(result.render() + "\n")
    return EXIT_OK if result.failure is None else EXIT_INVALID


def cmd_diff(args: argparse.Namespace, out: TextIO, stdin: TextIO) -> int:
    text = _read_input(args.url, args.escapes, stdin)
    base = _read_input(args.base, args.escapes, stdin) if args.base is not None else None
    result = compare(text, base)
    if args.json:
        out.write(json.dumps(result.as_dict(), ensure_ascii=False) + "\n")
    else:
        out.write(render(result) + "\n")
    return EXIT_OK if result.verdict in ("agree", "both-reject") else EXIT_INVALID


def cmd_check(args: argparse.Namespace, out: TextIO, stdin: TextIO) -> int:
    if args.urls == ["-"]:
        items = [line.rstrip("\r\n") for line in stdin]
    else:
        items = [_decode_escapes(u) if args.escapes else u for u in args.urls]
    status = EXIT_OK
    for text in items:
        try:
            parse(text, args.base, strict=True)
            out.write(f"ok       {text}\n")
        except URLParseError as exc:
            status = EXIT_INVALID
            first = str(exc).splitlines()[0]
            out.write(f"INVALID  {text!r}  {first}\n")
    return status


def cmd_batch(args: argparse.Namespace, out: TextIO, stdin: TextIO) -> int:
    status = EXIT_OK
    for number, line in enumerate(stdin, 1):
        if not line.strip():
            continue
        try:
            request = json.loads(line)
            text, base = request["input"], request.get("base")
        except (ValueError, KeyError, TypeError) as exc:
            sys.stderr.write(f"line {number}: expected {{\"input\": ..., \"base\": ...}}: {exc}\n")
            status = EXIT_USAGE
            continue
        try:
            url = URL(text, base)
            result: dict[str, Any] = url.components()
            result["validation_errors"] = [e.code for e in url.validation_errors]
        except (URLParseError, TypeError) as exc:
            result = (_error_json(exc) if isinstance(exc, URLParseError)
                      else {"failure": True, "code": "TypeError", "detail": str(exc)})
        out.write(json.dumps(result, ensure_ascii=True) + "\n")
    return status


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fingerpost",
        description="URL parsing that agrees with your browser (WHATWG URL Standard).",
        epilog="Use '-' as the URL to read it verbatim from stdin.")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=help_text, description=help_text)
        sub.add_argument("--escapes", action="store_true",
                         help="interpret Python-style escapes such as \\t, \\x00, \\ud800")
        return sub

    sub = add("parse", "show every component of a URL, or why it is not one")
    sub.add_argument("url")
    sub.add_argument("--base", help="base URL for relative input")
    sub.add_argument("--json", action="store_true", help="machine-readable output")
    sub.add_argument("--strict", action="store_true",
                     help="fail on anything a browser would have to repair")
    sub.set_defaults(handler=cmd_parse)

    sub = add("explain", "replay the standard's state machine step by step")
    sub.add_argument("url")
    sub.add_argument("--base")
    sub.set_defaults(handler=cmd_explain)

    sub = add("diff", "compare with urllib.parse: where does the request really go?")
    sub.add_argument("url")
    sub.add_argument("--base")
    sub.add_argument("--json", action="store_true")
    sub.set_defaults(handler=cmd_diff)

    sub = add("check", "exit 0 only if every URL is a valid URL string")
    sub.add_argument("urls", nargs="+", metavar="url")
    sub.add_argument("--base")
    sub.set_defaults(handler=cmd_check)

    sub = commands.add_parser("batch", help="JSON lines in, JSON lines out")
    sub.set_defaults(handler=cmd_batch)
    return parser


def main(argv: Sequence[str] | None = None, out: TextIO | None = None,
         stdin: TextIO | None = None) -> int:
    out = out if out is not None else sys.stdout
    stdin = stdin if stdin is not None else sys.stdin
    for stream in (out, stdin):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            # URLs are Unicode; a Windows console defaults to a legacy code page.
            reconfigure(encoding="utf-8", errors="backslashreplace" if stream is out
                        else "surrogateescape")
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_USAGE if exc.code not in (0, None) else EXIT_OK
    try:
        result: int = args.handler(args, out, stdin)
    except UnicodeDecodeError as exc:
        sys.stderr.write(f"fingerpost: could not decode input: {exc}\n")
        return EXIT_USAGE
    return result


if __name__ == "__main__":
    sys.exit(main())
