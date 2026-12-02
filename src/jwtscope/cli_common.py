"""Helpers shared by the commands: configuration, token input and report output."""

import os
import shutil
import sys
from collections.abc import Iterable, Sequence
from datetime import datetime, tzinfo
from pathlib import Path
from typing import Any, Final, TypedDict

import click

from jwtscope.config import (
    Config,
    load_algorithm_glossary,
    load_claim_glossary,
    load_config,
)
from jwtscope.errors import KeyMaterialError, OutputClosedError
from jwtscope.inputs import read_token
from jwtscope.log import configure_logging, get_logger
from jwtscope.render import render_json, render_text, stream_is_utf8, use_colour
from jwtscope.report import Report, build_report, parse_timezone
from jwtscope.tokens import ParsedToken, extract_token, parse_token

FILE: Final = click.Path(path_type=Path, dir_okay=False)

logger = get_logger("cli")


class Decoded(TypedDict):
    """A token as read from its source, parsed, and reported on without any key."""

    token: str
    parsed: ParsedToken
    report: Report
    tz: tzinfo


def load_cfg(config_path: Path | None) -> Config:
    """Load the effective configuration and apply its logging level."""
    cfg = load_config(config_path)
    configure_logging(cfg["logging"]["level"])
    return cfg


def decode_input(
    token_arg: str | None, *, clipboard: bool, cfg: Config, tz_name: str | None, now: datetime
) -> Decoded:
    """Read, extract, parse and report on a token. Shared by every command that reads one."""
    if clipboard and token_arg is not None:
        raise click.UsageError("give the token as an argument or use --clipboard, not both")
    tz = parse_timezone(tz_name or cfg["output"]["timezone"])
    max_bytes = cfg["limits"]["max_token_bytes"]
    raw = read_token(token_arg, clipboard=clipboard, stdin=sys.stdin, max_bytes=max_bytes)
    token = extract_token(raw)
    parsed = parse_token(token, max_bytes)
    report = build_report(parsed, cfg, now, tz, load_algorithm_glossary())
    claims = report["claims"]
    logger.debug(
        "decoded a %s with %d header members and %s claims",
        parsed["kind"],
        len(parsed["header"]),
        "no" if claims is None else len(claims),
    )
    return Decoded(token=token, parsed=parsed, report=report, tz=tz)


def write_out(text: str, *, colour: bool | None = None, newline: bool = True) -> None:
    """Write to standard output. A reader that went away (``| head``) is reported, not
    swallowed: click itself would turn it into a silent exit status 0."""
    try:
        click.echo(text, color=colour, nl=newline)
    except BrokenPipeError:
        raise OutputClosedError("standard output was closed") from None


def emit_report(report: Report, cfg: Config, *, as_json: bool, no_colour: bool) -> None:
    """Write the report to standard output in the selected format."""
    if as_json or cfg["output"]["format"] == "json":
        write_out(render_json(report, ascii_only=not stream_is_utf8(sys.stdout)))
        return
    setting = "never" if no_colour else cfg["output"]["colour"]
    colour = use_colour(setting, isatty=sys.stdout.isatty(), env=os.environ)
    width = shutil.get_terminal_size((100, 24)).columns
    text = render_text(report, load_claim_glossary(cfg), colour=colour, width=width)
    write_out(text, colour=colour)


def add_warnings(report: Report, warnings: Iterable[str]) -> Report:
    """Return a copy of ``report`` with ``warnings`` appended, without repeating any."""
    combined = list(dict.fromkeys([*report["warnings"], *warnings]))
    return {**report, "warnings": combined}


def canonical(name: str, choices: Sequence[str]) -> str:
    """Return the spelling of ``name`` used in ``choices``, ignoring case."""
    return next(c for c in choices if c.lower() == name.lower())


def password_from_env(env_name: str | None) -> bytes | None:
    """Read the password of an encrypted private key file from an environment variable."""
    if env_name is None:
        return None
    value = os.environ.get(env_name)
    if not value:
        raise KeyMaterialError(f"environment variable {env_name} is not set or is empty")
    return value.encode("utf-8")


def config_option(func: Any) -> Any:
    """The ``--config`` option."""
    return click.option("--config", "config_path", type=FILE, help="Configuration file to use.")(
        func
    )


def token_options(func: Any) -> Any:
    """Options shared by every command that reads a token."""
    for decorator in reversed(
        (
            click.argument("token", required=False),
            click.option(
                "-c", "--clipboard", is_flag=True, help="Read the token from the clipboard."
            ),
            click.option("--json", "as_json", is_flag=True, help="Print the report as JSON."),
            click.option("--tz", "tz_name", metavar="ZONE", help="utc, local or +HH:MM."),
            click.option(
                "--no-colour", "--no-color", "no_colour", is_flag=True, help="Disable colour."
            ),
            config_option,
        )
    ):
        func = decorator(func)
    return func
