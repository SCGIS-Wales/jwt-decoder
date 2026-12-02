"""Render a report as text or JSON."""

import codecs
import io
import json
import textwrap
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any, Final, TextIO

import click

from jwtscope.report import Report, TimeInfo

INDENT: Final = "  "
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


def escape_control(text: str) -> str:
    """Replace every Unicode control or format character with a ``\\uXXXX`` escape."""
    return "".join(
        f"\\u{ord(ch):04x}" if unicodedata.category(ch) in ("Cc", "Cf") else ch for ch in text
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


def _scalar(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return " ".join(value)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _wrap(text: str, width: int) -> list[str]:
    width = max(width, 1)
    lines: list[str] = []
    for paragraph in text.split("\n") or [""]:
        wrapped = textwrap.wrap(
            paragraph,
            width=width,
            break_long_words=True,
            break_on_hyphens=False,
            drop_whitespace=True,
        )
        lines.extend(wrapped or [""])
    return lines


def _rows(entries: list[tuple[str, str, str]], width: int, colour: bool) -> list[str]:
    """Lay out ``(name, value, note)`` rows in aligned columns that never exceed ``width``."""
    if not entries:
        return []
    key_width = min(max(len(k) for k, _, _ in entries), 24)
    value_col = len(INDENT) + key_width + 2
    value_width = max(width - value_col, _MIN_VALUE_WIDTH)
    single = [len(v) for _, v, n in entries if n and len(v) <= value_width]
    note_col = min(max(single, default=0), _MAX_ALIGNED_VALUE)
    lines: list[str] = []
    for key, value, note in entries:
        prefix = f"{INDENT}{key.ljust(key_width)}  "
        if len(prefix) > value_col:
            lines.extend(_wrap(f"{INDENT}{key}", width))
            prefix = " " * value_col
        wrapped = _wrap(value, value_width)
        if len(wrapped) == 1 and note:
            padded = wrapped[0].ljust(note_col)
            if len(prefix) + len(padded) + 2 + len(note) <= width:
                lines.append(f"{prefix}{padded}  {_style(note, colour, dim=True)}")
                continue
            if len(prefix) + len(wrapped[0]) + 2 + len(note) <= width:
                lines.append(f"{prefix}{wrapped[0]}  {_style(note, colour, dim=True)}")
                continue
        lines.append(f"{prefix}{wrapped[0]}")
        lines.extend(" " * value_col + chunk for chunk in wrapped[1:])
        if note:
            lines.extend(
                " " * value_col + _style(chunk, colour, dim=True)
                for chunk in _wrap(note, value_width)
            )
    return lines


def _time_note(name: str, info: TimeInfo, label: str) -> str:
    if info["iso"] is None:
        return f"{label}, out of range"
    relative = info["relative"] or ""
    if name == "exp":
        word = "Expired" if relative.endswith("ago") else "Expires"
        return f"{info['iso']}  {word} {relative}"
    return f"{info['iso']}  {label}, {relative}"


def _signature_state(report: Report, colour: bool, unchecked: str) -> str:
    signature = report["signature"]
    if signature["verified"]:
        state = _style("signature VERIFIED", colour, fg="green", bold=True)
        return f"{state} ({escape_control(signature['detail'])})"
    if signature["state"] == "failed":
        state = _style("verification FAILED", colour, fg="red", bold=True)
        return f"{state}: {escape_control(signature['detail'])}"
    return _style(unchecked, colour, fg="red", bold=True)


def _banner(report: Report, colour: bool) -> str:
    alg = escape_control(report["algorithm"]["alg"] or "?")
    encryption = report["encryption"]
    if encryption is None:
        state = _signature_state(report, colour, "signature NOT verified (decode only)")
        return f"JWT  {alg}  {state}"
    algorithms = f"{alg} {escape_control(report['algorithm']['enc'] or '?')}"
    if not encryption["decrypted"]:
        return f"JWE  {algorithms}  {_style('payload is encrypted', colour, fg='yellow')}"
    if report["inner"] is None:
        unsigned = _style("NOT signed", colour, fg="red", bold=True)
        return f"JWE  {algorithms}  decrypted, {unsigned}"
    state = _signature_state(report, colour, "inner signature NOT verified")
    return f"JWE  {algorithms}  decrypted, {state}"


def _header_rows(header: Mapping[str, Any], description: str | None) -> list[tuple[str, str, str]]:
    note = escape_control(description or "")
    return [
        (escape_control(k), escape_control(_scalar(v)), note if k == "alg" else "")
        for k, v in header.items()
    ]


def _status_line(report: Report, colour: bool) -> str:
    status = report["status"]
    state = status["state"]
    text = _STATE_TEXT[state]
    exp_info = report["times"].get("exp")
    relative = exp_info["relative"] if exp_info else None
    if state == "active" and relative:
        text = f"{text}, expires {relative}"
    elif state == "expired" and relative:
        text = f"{text} {relative}"
    elif state == "not_yet_valid" and "nbf" in report["times"]:
        text = f"{text}, valid from {report['times']['nbf']['relative']}"
    elif state == "unknown" and report["encryption"] and not report["encryption"]["decrypted"]:
        text = f"{text}, claims are encrypted"
    return INDENT + _style(text, colour, fg=_STATE_COLOUR[state], bold=True)


def render_text(report: Report, glossary: Mapping[str, str], *, colour: bool, width: int) -> str:
    """Render the report for a person reading a terminal."""
    width = max(width, 40)
    out: list[str] = [_banner(report, colour), ""]

    def section(title: str) -> None:
        out.append(_style(title, colour, bold=True))

    section("Header")
    out.extend(
        _rows(_header_rows(report["header"], report["algorithm"]["description"]), width, colour)
    )
    out.append("")

    encryption = report["encryption"]
    if encryption is not None and encryption["decrypted"]:
        section("Encryption")
        out.extend(INDENT + line for line in _wrap(escape_control(encryption["detail"]), width - 2))
        out.append("")

    inner = report["inner"]
    if inner is not None:
        section("Inner header")
        inner_rows = _header_rows(inner["header"], inner["algorithm"]["description"])
        out.extend(_rows(inner_rows, width, colour))
        out.append("")

    if report["claims"] is not None:
        section("Claims")
        rows: list[tuple[str, str, str]] = []
        for key, value in report["claims"].items():
            label = glossary.get(key, "")
            info = report["times"].get(key)
            if info is not None:
                value_text = _scalar(info["epoch"])
                note = _time_note(key, info, label or _TIME_LABELS.get(key, key))
            else:
                value_text = _scalar(value)
                note = label
            rows.append((escape_control(key), escape_control(value_text), escape_control(note)))
        out.extend(_rows(rows, width, colour))
        out.append("")
    elif report["payload_text"] is not None:
        section("Payload")
        out.extend(
            INDENT + line for line in _wrap(escape_control(report["payload_text"]), width - 2)
        )
        out.append("")

    section("Status")
    out.append(_status_line(report, colour))

    if report["signature"]["checks"]:
        out.append("")
        section("Checks")
        out.extend(
            _rows([(k, v, "") for k, v in report["signature"]["checks"].items()], width, colour)
        )

    if report["warnings"]:
        out.append("")
        section("Warnings")
        for warning in report["warnings"]:
            wrapped = _wrap(escape_control(warning), width - 4)
            out.append(_style(f"{INDENT}- {wrapped[0]}", colour, fg="yellow"))
            out.extend(_style(f"{INDENT}  {line}", colour, fg="yellow") for line in wrapped[1:])
    return "\n".join(out)
