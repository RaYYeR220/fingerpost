"""The command-line interface, in-process and as a real subprocess."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from fingerpost.__main__ import EXIT_INVALID, EXIT_OK, EXIT_USAGE, main
from fingerpost._explain import explain

ROOT = Path(__file__).resolve().parent.parent


def run(*argv: str, stdin: str = "") -> tuple[int, str]:
    out = io.StringIO()
    code = main(list(argv), out=out, stdin=io.StringIO(stdin))
    return code, out.getvalue()


def test_parse_prints_components() -> None:
    code, out = run("parse", "HTTPS://EXAMPLE.com:443/a/../b?q#f")
    assert code == EXIT_OK
    assert "href  https://example.com/b?q#f" in out
    assert "valid URL string: yes" in out


def test_parse_failure_shows_caret_and_exit_code() -> None:
    code, out = run("parse", "https://example.org:7z/")
    assert code == EXIT_INVALID
    assert "port-invalid" in out and "^" in out


def test_parse_json_includes_validation_errors() -> None:
    code, out = run("parse", "--json", "https://user@example.org/")
    payload = json.loads(out)
    assert code == EXIT_OK
    assert payload["username"] == "user"
    assert payload["validation_errors"][0]["code"] == "invalid-credentials"


def test_parse_json_failure() -> None:
    code, out = run("parse", "--json", "nope")
    assert code == EXIT_INVALID
    assert json.loads(out)["code"] == "missing-scheme-non-relative-URL"


def test_strict_flag() -> None:
    assert run("parse", "--strict", "https://user@example.org/")[0] == EXIT_INVALID
    assert run("parse", "--strict", "https://example.org/")[0] == EXIT_OK


def test_escapes_let_you_type_control_characters() -> None:
    code, out = run("parse", "--escapes", "--json", "https://example.org/a\\tb\\x00c")
    assert code == EXIT_OK
    assert json.loads(out)["pathname"] == "/ab%00c"  # tab removed, NUL encoded


def test_bad_escape_is_a_usage_error() -> None:
    assert run("parse", "--escapes", "https://e.org/\\x")[0] == EXIT_USAGE


def test_stdin_input_is_taken_verbatim() -> None:
    _code, out = run("parse", "--json", "-", stdin="https://example.org/\u00e9\n")
    assert json.loads(out)["pathname"] == "/%C3%A9"


def test_base_option() -> None:
    _code, out = run("parse", "--json", "../c", "--base", "https://example.org/a/b/")
    assert json.loads(out)["href"] == "https://example.org/a/c"


def test_explain_shows_states_and_result() -> None:
    code, out = run("explain", "https://user@example.org/x")
    assert code == EXIT_OK
    assert "authority state" in out and "host state" in out
    assert "result: https://user@example.org/x" in out


def test_explain_failure_links_the_spec() -> None:
    code, out = run("explain", "https://[::1/")
    assert code == EXIT_INVALID
    assert "FAILURE   IPv6-unclosed" in out
    assert "https://url.spec.whatwg.org/#ipv6-unclosed" in out


def test_diff_flags_a_different_destination() -> None:
    code, out = run("diff", "http://a.example\\@b.example/")
    assert code == EXIT_INVALID
    assert "DIFFERENT DESTINATION" in out


def test_diff_json() -> None:
    _code, out = run("diff", "--json", "http://0x7f.1/")
    payload = json.loads(out)
    assert payload["verdict"] == "same-destination"
    assert payload["standard"]["host"] == "127.0.0.1"


def test_check_reads_many_urls_from_stdin() -> None:
    code, out = run("check", "-", stdin="https://ok.example/\nhttps://bad example/\n")
    assert code == EXIT_INVALID
    assert out.splitlines()[0].startswith("ok")
    assert out.splitlines()[1].startswith("INVALID")


def test_batch_round_trip() -> None:
    lines = [json.dumps({"input": "a", "base": "http://x/y/z"}),
             json.dumps({"input": "\ud800://x"}),
             "not json"]
    code, out = run("batch", stdin="\n".join(lines) + "\n")
    results = [json.loads(line) for line in out.splitlines()]
    assert results[0]["href"] == "http://x/y/a"
    assert results[1]["failure"] is True
    assert code == EXIT_USAGE  # the malformed line is reported, the rest still processed


def test_usage_error_exit_code() -> None:
    assert run()[0] == EXIT_USAGE
    assert run("parse")[0] == EXIT_USAGE


@pytest.mark.parametrize("argv", [["parse", "https://example.org/"], ["--help"]])
def test_runs_as_a_module_from_a_clean_checkout(argv: list[str]) -> None:
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONIOENCODING="utf-8")
    completed = subprocess.run([sys.executable, "-m", "fingerpost", *argv], cwd=ROOT,
                               capture_output=True, text=True, env=env, timeout=60)
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout


def _rows(text: str, base: str | None = None) -> list[tuple[str, int | None, str]]:
    return [(row.state.value, row.start, row.text) for row in explain(text, base).rows]


def test_explain_rows_follow_the_state_machine() -> None:
    """Each row is one state of §4.4's basic URL parser: where it started reading
    and what it moved past, consecutive steps in that state merged.

    "foo:x?y#z": scheme start appends 'f'; the scheme state reads "oo" and, at
    ':', picks the opaque path state because remaining does not start with '/';
    '?' and '#' switch to the query and fragment states.
    """
    assert _rows("foo:x?y#z") == [
        ("scheme start state", 0, "f"),
        ("scheme state", 1, "oo:"),
        ("opaque path state", 4, "x?"),
        ("query state", 6, "y#"),
        ("fragment state", 8, "z"),
    ]


def test_explain_shows_steps_that_read_nothing_and_the_eof_step() -> None:
    """A step that only switches state and "decreases pointer by 1" moves past
    nothing (""), and the next state starts at the same index. A state first
    entered at the EOF code point has no index (None).

    "#f" against "about:blank": scheme start sees '#' (not an ASCII alpha) and
    hands it to the no scheme state, which, because the base has an opaque path
    and c is '#', goes straight to the fragment state.
    """
    assert _rows("#f", "about:blank") == [
        ("scheme start state", 0, ""),
        ("no scheme state", 0, "#"),
        ("fragment state", 1, "f"),
    ]
    assert _rows("a:") == [
        ("scheme start state", 0, "a"),
        ("scheme state", 1, ":"),
        ("opaque path state", None, ""),
    ]
