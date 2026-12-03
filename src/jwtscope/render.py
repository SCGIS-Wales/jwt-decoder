"""Render a report as text or JSON."""

import codecs
import io
import json
import re
import textwrap
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any, Final, TextIO

import click

from jwtscope.report import Report, TimeInfo, humanize_delta
from jwtscope.summary import VERIFY_LABEL

INDENT: Final = "  "
CUSTOM_CLAIM: Final = "custom claim"
TREE_DEPTH: Final = 4
_STATE_TEXT: Final = {
    "active": "ACTIVE",
    "expired": "EXPIRED",
    "not_yet_valid": "NOT YET VALID",
    "no_expiry": "NO EXPIRY",
    "unknown": "UNKNOWN",
}
_STATE_COLOUR: Final = {
    "active": "green",
    "expired": "red",
    "not_yet_valid": "red",
    "no_expiry": "yellow",
    "unknown": "yellow",
}
_TIME_LABELS: Final = {"exp": "Expires", "nbf": "Not before"}
_MIN_VALUE_WIDTH: Final = 20
_MAX_ALIGNED_VALUE: Final = 48
_MAX_KEY_WIDTH: Final = 24
_PLACEHOLDER: Final = re.compile(r"<[^<>\s][^<>]{0,62}>")  # <your tenant id>, bounded
_GLUE: Final = "\x1f"  # joins a placeholder's words while wrapping; escaped text never has it
_MIN_TEXT: Final = 8
_ESCAPED: Final = frozenset(("Cc", "Cf", "Zl", "Zp", "Cs"))
UNCHECKED: Final = "signature not checked (decode only)"
INNER_UNCHECKED: Final = "inner signature not checked"
VERIFY_NOTE: Final = "fill in the angle brackets with values you trust, never ones from this token"
SAME_AS_X5T: Final = "Key ID; x5t (certificate thumbprint) has the same value"


def escape_control(text: str) -> str:
    """Replace every control, format, line or paragraph separator and lone surrogate
    character with a ``\\uXXXX`` escape."""
    return "".join(
        f"\\u{ord(ch):04x}" if unicodedata.category(ch) in _ESCAPED else ch for ch in text
    )


def use_colour(setting: str, *, isatty: bool, env: Mapping[str, str]) -> bool:
    """Decide whether to emit ANSI colour."""
    if setting == "never":
        return False
    if setting == "always":
        return True
    return isatty and not env.get("NO_COLOR")


def stream_is_utf8(stream: TextIO) -> bool:
    """Return True when ``stream`` encodes text as UTF-8."""
    try:
        return codecs.lookup(getattr(stream, "encoding", None) or "ascii").name == "utf-8"
    except LookupError:
        return False


def configure_streams(streams: Iterable[TextIO]) -> None:
    """Make output streams escape characters they cannot encode instead of failing.

    Redirected output on Windows often uses a legacy code page such as cp1252.
    """
    for stream in streams:
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")


def render_json(report: Report, *, ascii_only: bool = False) -> str:
    """Render the report as stable, indented JSON; ``ascii_only`` escapes every non ASCII
    character, for streams that cannot encode them."""
    return json.dumps(report, indent=2, ensure_ascii=ascii_only)


def _style(text: str, colour: bool, **styles: Any) -> str:
    return click.style(text, **styles) if colour else text


def _is_scalar(value: Any) -> bool:
    return value is None or isinstance(value, str | int | float | bool)


def _plain(value: Any) -> str:
    """Text as it is (``""`` when empty), anything else as compact JSON; always escaped."""
    if isinstance(value, str):
        return escape_control(value) if value else '""'
    return escape_control(json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def _fill(text: str, width: int, first: str = "", rest: str = "") -> list[str]:
    """Wrap ``text`` behind ``first`` and then ``rest``, breaking long words, losing nothing.
    A placeholder such as ``<your tenant id>`` stays on one line when it fits."""
    glued = _GLUE not in text and _PLACEHOLDER.search(text) is not None
    source = _PLACEHOLDER.sub(lambda m: m.group().replace(" ", _GLUE), text) if glued else text
    lines = textwrap.wrap(
        source,
        width=max(width, 1),
        initial_indent=first,
        subsequent_indent=rest,
        break_long_words=True,
        break_on_hyphens=False,
    )
    if glued:
        lines = [line.replace(_GLUE, " ") for line in lines]
    return lines or [first.rstrip()]


def _inline(items: Sequence[Any]) -> str | None:
    """Scalars joined with commas, or None when a member is not a scalar or has a comma."""
    if not all(_is_scalar(item) for item in items):
        return None
    texts = [_plain(item) for item in items]
    return None if any("," in t for t in texts) else ", ".join(texts)


def _labelled(label: str, text: str, width: int, indent: str) -> list[str]:
    """``label text`` with a hanging indent; a label too long to share a line gets its own."""
    first = f"{indent}{label} "
    hang = indent + INDENT
    if len(first) + _MIN_TEXT > width:
        return _fill(label, width, indent, hang) + _fill(text, width, hang, hang)
    return _fill(text, width, first, hang)


def _tree(
    value: Mapping[str, Any] | Sequence[Any], width: int, depth: int, indent: str
) -> list[str]:
    """Lines for an object (``name: value``) or a list (``- member``), nested to TREE_DEPTH."""
    if isinstance(value, Mapping):
        pairs = [(f"{escape_control(str(k))}:", v) for k, v in value.items()]
    else:
        pairs = [("-", v) for v in value]
    lines: list[str] = []
    for label, item in pairs:
        if not (isinstance(item, Mapping | list) and item and depth < TREE_DEPTH):
            lines.extend(_labelled(label, _plain(item), width, indent))
            continue
        inline = _inline(item) if isinstance(item, list) else None
        if inline is not None and len(indent) + len(label) + 1 + len(inline) <= width:
            lines.append(f"{indent}{label} {inline}")
            continue
        nested = _tree(item, width, depth + 1, indent + INDENT)
        if label == "-":
            nested[0] = f"{indent}- {nested[0][len(indent) + len(INDENT) :]}"
        else:
            lines.extend(_fill(label, width, indent, indent + INDENT))
        lines.extend(nested)
    return lines


def format_value(value: Any, width: int) -> list[str]:
    """Lay out a value in lines of at most ``width`` characters (never fewer than 20),
    losing nothing.

    Lists of scalars that fit on one line are comma separated, other lists put one member
    per line, and objects become indented trees to depth four, then compact JSON. Every
    character that could control a terminal is escaped.
    """
    width = max(width, _MIN_VALUE_WIDTH)
    if isinstance(value, Mapping | list) and value:
        inline = _inline(value) if isinstance(value, list) else None
        if inline is not None and len(inline) <= width:
            return [inline]
        return _tree(value, width, 1, "")
    return _fill(_plain(value), width)


def _beside(prefix: str, line: str, note: str, note_col: int, width: int) -> str | None:
    """The value padded so its note can follow on the same line, or None when it cannot."""
    for value in (line.ljust(note_col), line):
        if len(prefix) + len(value) + 2 + len(note) <= width:
            return value
    return None


def _rows(entries: Sequence[tuple[str, Any, str]], width: int, colour: bool) -> list[str]:
    """Lay out ``(name, value, note)`` rows in aligned columns that never exceed ``width``."""
    if not entries:
        return []
    names = [escape_control(name) for name, _, _ in entries]
    key_width = min(max(len(name) for name in names), _MAX_KEY_WIDTH)
    value_col = len(INDENT) + key_width + 2
    value_width = max(width - value_col, _MIN_VALUE_WIDTH)
    pad = " " * value_col
    laid = [
        (name, format_value(value, value_width), escape_control(note))
        for name, (_, value, note) in zip(names, entries, strict=True)
    ]
    single = [len(lines[0]) for _, lines, note in laid if note and len(lines) == 1]
    note_col = min(max(single, default=0), _MAX_ALIGNED_VALUE)
    out: list[str] = []
    for name, lines, note in laid:
        prefix = f"{INDENT}{name.ljust(key_width)}  "
        if len(prefix) > value_col:
            out.extend(_fill(name, width, INDENT, INDENT))
            prefix = pad
        padded = _beside(prefix, lines[0], note, note_col, width) if note else None
        if padded is not None:
            out.append(f"{prefix}{padded}  {_style(note, colour, dim=True)}")
            out.extend(pad + line for line in lines[1:])
            continue
        out.append(f"{prefix}{lines[0]}")
        out.extend(pad + line for line in lines[1:])
        if note:
            out.extend(pad + _style(line, colour, dim=True) for line in _fill(note, value_width))
    return out


def readable_time(iso: str) -> str:
    """An ISO 8601 moment as ``2026-12-03 09:45:02 UTC``, or with its offset outside UTC."""
    moment = datetime.fromisoformat(iso)
    text = moment.strftime("%Y-%m-%d %H:%M:%S")
    offset = moment.utcoffset()
    if offset is None or offset == timedelta(0):
        return f"{text} UTC"
    return f"{text} {moment.isoformat()[-6:]}"


def _time_note(name: str, info: TimeInfo, label: str) -> str:
    if info["iso"] is None:
        return f"{label}, out of range"
    relative = info["relative"] or ""
    if info["note"]:
        return f"{label}, {relative} ({info['note']})"
    moment = readable_time(info["iso"])
    if name == "exp":
        word = "Expired" if relative.endswith("ago") else "Expires"
        return f"{moment}  {word} {relative}"
    return f"{moment}  {label}, {relative}"


def _claim_note(report: Report, name: str) -> str:
    """The label of a claim (``custom claim`` when nobody knows it), its value's meaning,
    and for a time claim the moment it names."""
    info = report["claim_info"].get(name)
    label = info["label"] if info is not None else None
    time = report["times"].get(name)
    if time is not None:
        return _time_note(name, time, label or _TIME_LABELS.get(name, CUSTOM_CLAIM))
    value_note = info["value_note"] if info is not None else None
    label = label or CUSTOM_CLAIM
    if value_note:
        return f"{label}: {value_note}"
    value = (report["claims"] or {}).get(name)
    return f"{label}, {len(value)} values" if isinstance(value, list) and len(value) > 1 else label


def _signature_state(report: Report, colour: bool, unchecked: str) -> str:
    signature = report["signature"]
    if signature["verified"]:
        state = _style("signature VERIFIED", colour, fg="green", bold=True)
        return f"{state} ({escape_control(signature['detail'])})"
    if signature["state"] == "failed":
        state = _style("verification FAILED", colour, fg="red", bold=True)
        return f"{state}: {escape_control(signature['detail'])}"
    return _style(unchecked, colour, fg="yellow", bold=True)


def _banner(report: Report, colour: bool) -> str:
    alg = escape_control(report["algorithm"]["alg"] or "?")
    encryption = report["encryption"]
    if encryption is None:
        state = _signature_state(report, colour, UNCHECKED)
        return f"JWT  {alg}  {state}"
    algorithms = f"{alg} {escape_control(report['algorithm']['enc'] or '?')}"
    if not encryption["decrypted"]:
        return f"JWE  {algorithms}  {_style('payload is encrypted', colour, fg='yellow')}"
    if report["inner"] is None:
        unsigned = _style("NOT signed", colour, fg="red", bold=True)
        return f"JWE  {algorithms}  decrypted, {unsigned}"
    state = _signature_state(report, colour, INNER_UNCHECKED)
    return f"JWE  {algorithms}  decrypted, {state}"


def _header_rows(header: Mapping[str, Any], description: str | None) -> list[tuple[str, Any, str]]:
    """Header members, with the algorithm's description beside ``alg``. An x5t equal to the
    kid, as AD FS sends, is shown once, beside the kid."""
    kid = header.get("kid")
    same = isinstance(kid, str) and header.get("x5t") == kid
    notes = {"alg": description or "", "kid": SAME_AS_X5T if same else ""}
    return [
        (name, value, notes.get(name, ""))
        for name, value in header.items()
        if not (same and name == "x5t")
    ]


def status_text(report: Report) -> str:
    """The state of the token in words, for example ``EXPIRED 3 min ago``."""
    state = report["status"]["state"]
    text = _STATE_TEXT[state]
    exp_info = report["times"].get("exp")
    relative = exp_info["relative"] if exp_info else None
    nbf_info = report["times"].get("nbf")
    if state == "active" and relative:
        return f"{text}, expires {relative}"
    if state == "expired" and relative:
        return f"{text} {relative}"
    if state == "not_yet_valid" and nbf_info and nbf_info["relative"]:
        return f"{text}, becomes valid {nbf_info['relative']}"
    if state == "unknown" and report["encryption"] and not report["encryption"]["decrypted"]:
        return f"{text}, claims are encrypted"
    return text


def clock_note(report: Report) -> str | None:
    """Explain an issue time slightly ahead of this computer's clock, or None."""
    status = report["status"]
    ahead = status["clock_ahead_seconds"]
    if not ahead:
        return None
    allowance = humanize_delta(status["leeway_seconds"])
    return (
        f"issued {humanize_delta(ahead)} ahead of this computer's clock, within the {allowance} "
        "allowance (verify.leeway_seconds)"
    )


def _status_lines(report: Report, colour: bool, width: int) -> list[str]:
    colour_name = _STATE_COLOUR[report["status"]["state"]]
    lines = [INDENT + _style(status_text(report), colour, fg=colour_name, bold=True)]
    note = clock_note(report)
    if note:
        lines.extend(_style(line, colour, dim=True) for line in _fill(note, width, INDENT, INDENT))
    return lines


def _summary_rows(report: Report) -> list[tuple[str, Any, str]]:
    """The Summary rows; a verify hint with placeholders says why they are there."""
    return [
        (
            row["label"],
            row["text"],
            VERIFY_NOTE
            if row["label"] == VERIFY_LABEL and _PLACEHOLDER.search(row["text"])
            else "",
        )
        for row in report["summary"]
    ]


def render_text(report: Report, *, colour: bool, width: int, show_summary: bool = True) -> str:
    """Render the report for a person reading a terminal."""
    width = max(width, 40)
    out: list[str] = [_banner(report, colour), ""]

    def section(title: str, lines: list[str]) -> None:
        out.append(_style(title, colour, bold=True))
        out.extend(lines)
        out.append("")

    if show_summary and report["summary"]:
        section("Summary", _rows(_summary_rows(report), width, colour))

    header_rows = _header_rows(report["header"], report["algorithm"]["description"])
    section("Header", _rows(header_rows, width, colour))

    encryption = report["encryption"]
    if encryption is not None and encryption["decrypted"]:
        section("Encryption", _fill(escape_control(encryption["detail"]), width, INDENT, INDENT))

    inner = report["inner"]
    if inner is not None:
        inner_rows = _header_rows(inner["header"], inner["algorithm"]["description"])
        section("Inner header", _rows(inner_rows, width, colour))

    claims = report["claims"]
    if claims is not None:
        rows = [(name, value, _claim_note(report, name)) for name, value in claims.items()]
        section("Claims", _rows(rows, width, colour))
    elif report["payload_text"] is not None:
        payload = escape_control(report["payload_text"])
        section("Payload", _fill(payload, width, INDENT, INDENT))

    out.append(_style("Status", colour, bold=True))
    out.extend(_status_lines(report, colour, width))

    checks = report["signature"]["checks"]
    if checks:
        out.append("")
        out.append(_style("Checks", colour, bold=True))
        out.extend(_rows([(k, v, "") for k, v in checks.items()], width, colour))

    if report["warnings"]:
        out.append("")
        out.append(_style("Warnings", colour, bold=True))
        for warning in report["warnings"]:
            for line in _fill(escape_control(warning), width, f"{INDENT}- ", f"{INDENT}  "):
                out.append(_style(line, colour, fg="yellow"))
    return "\n".join(out)
