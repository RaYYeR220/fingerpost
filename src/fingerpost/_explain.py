"""``explain``: show how the standard's state machine read an input, step by step.

The parser emits one ``TraceStep`` per state-machine step. Consecutive steps in
the same state are merged into one row, so a 40-character URL explains itself
in about ten lines; the states it went through are listed at the end with links
to their definitions in the standard.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ._errors import URLParseError, ValidationError
from ._parser import ParseFailure, State, TraceStep, parse_record
from ._record import URLRecord, serialize
from ._url import URL, _coerce


@dataclass
class Row:
    state: State
    start: int | None
    text: str = ""
    notes: list[str] = field(default_factory=list)


@dataclass
class Explanation:
    input: str
    base: str | None
    rows: list[Row]
    href: str | None
    errors: tuple[ValidationError, ...]
    failure: ValidationError | None

    def render(self) -> str:
        lines = [f"input: {_show(self.input)}"]
        if self.base is not None:
            lines.append(f"base:  {_show(self.base)}")
        lines.append("")
        width = max((len(row.state.value) for row in self.rows), default=10)
        for row in self.rows:
            where = "EOF" if row.start is None else f"@{row.start}"
            consumed = _show(row.text) if row.text else ""
            lines.append(f"  {row.state.value:<{width}}  {where:>6}  {consumed}")
            for note in row.notes:
                lines.append(f"  {'':<{width}}          -> {note}")
        lines.append("")
        for error in self.errors:
            if error is not self.failure:
                lines.append(f"  repaired  {error}")
        if self.failure is not None:
            lines.append(f"  FAILURE   {self.failure}")
            lines.append(f"            {self.failure.info.spec_link}")
        else:
            lines.append(f"result: {self.href}")
            lines.append("valid URL string: " + ("yes" if not self.errors else "no"))
        lines.append("")
        lines.append("states, as defined in the standard:")
        for state in dict.fromkeys(row.state for row in self.rows):
            lines.append(f"  {state.value:<{width}}  {state.spec_anchor}")
        return "\n".join(lines)


def _show(text: str) -> str:
    return repr(text)[1:-1] if not text.isprintable() else text


def _merge(steps: list[TraceStep]) -> list[Row]:
    rows: list[Row] = []
    for step in steps:
        if rows and rows[-1].state is step.state:
            rows[-1].text += step.consumed or ""
            rows[-1].notes.extend(step.notes)
            continue
        rows.append(Row(step.state, step.position, step.consumed or "", list(step.notes)))
    return rows


def explain(url: str | URL, base: str | URL | None = None) -> Explanation:
    """Parse ``url`` (against ``base``) and return the step-by-step explanation.

    Arguments are checked and converted exactly as ``URL()`` does; an invalid
    base raises ``URLParseError`` with ``position=None``, as ``URL()`` does.
    """
    text = _coerce(url, "url")
    base_record: URLRecord | None = None
    base_text: str | None = None
    if base is not None:
        base_text = _coerce(base, "base")
        try:
            base_record = parse_record(base_text).url
        except ParseFailure as exc:
            assert exc.error is not None
            error = ValidationError(exc.error.code, None, f"base URL: {exc.error.detail}".strip())
            raise URLParseError(error, base_text, (error,)) from None
    steps: list[TraceStep] = []
    try:
        result = parse_record(text, base_record, tracer=steps.append)
    except ParseFailure as exc:
        return Explanation(text, base_text, _merge(steps), None, exc.errors, exc.error)
    return Explanation(text, base_text, _merge(steps), serialize(result.url), result.errors,
                       None)
