"""Helpers shared by the commands: configuration, token input and report output."""

import functools
import json
import os
import shutil
import sys
from collections.abc import Iterable, Sequence
from datetime import datetime, tzinfo
from pathlib import Path
from typing import Any, Final, TypedDict

import click

from jwtscope.config import Config, Knowledge, load_config, load_knowledge
from jwtscope.errors import KeyMaterialError, NotActiveError, OutputClosedError, TokenFormatError
from jwtscope.inputs import read_token
from jwtscope.log import configure_logging, get_logger
from jwtscope.render import (
    escape_control,
    render_json,
    render_text,
    status_text,
    stream_is_utf8,
    use_colour,
)
from jwtscope.report import Report, build_report, parse_timezone
from jwtscope.timezones import ZONE_HELP
from jwtscope.tokens import ParsedToken, parse_token, prepare_token

FILE: Final = click.Path(path_type=Path, dir_okay=False)
INACTIVE_STATES: Final = ("expired", "not_yet_valid")
HEADER_PREFIXES: Final = ("header.", "inner.")

logger = get_logger("cli")


class Decoded(TypedDict):
    """A token as read from its source, parsed, and reported on without any key."""

    token: str
    parsed: ParsedToken
    report: Report
    tz: tzinfo
    knowledge: Knowledge


class OutputChoices(TypedDict):
    """How a command presents its report: the options every token command shares."""

    as_json: bool
    no_colour: bool
    no_summary: bool
    get: tuple[str, ...]
    require_active: bool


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
    token, cleaning = prepare_token(raw)
    parsed = parse_token(token, max_bytes)
    parsed = {**parsed, "warnings": [*cleaning, *parsed["warnings"]]}
    knowledge = load_knowledge(cfg)
    report = build_report(parsed, cfg, now, tz, knowledge)
    claims = report["claims"]
    logger.debug(
        "decoded a %s with %d header members and %s claims",
        parsed["kind"],
        len(parsed["header"]),
        "no" if claims is None else len(claims),
    )
    return Decoded(token=token, parsed=parsed, report=report, tz=tz, knowledge=knowledge)


def write_out(text: str, *, colour: bool | None = None, newline: bool = True) -> None:
    """Write to standard output. A reader that went away (``| head``) is reported, not
    swallowed: click itself would turn it into a silent exit status 0."""
    try:
        click.echo(text, color=colour, nl=newline)
    except BrokenPipeError:
        raise OutputClosedError("standard output was closed") from None


def emit_report(
    report: Report, cfg: Config, *, as_json: bool, no_colour: bool, no_summary: bool = False
) -> None:
    """Write the report to standard output in the selected format."""
    if as_json or cfg["output"]["format"] == "json":
        write_out(render_json(report, ascii_only=not stream_is_utf8(sys.stdout)))
        return
    setting = "never" if no_colour else cfg["output"]["colour"]
    colour = use_colour(setting, isatty=sys.stdout.isatty(), env=os.environ)
    width = shutil.get_terminal_size((100, 24)).columns
    show_summary = cfg["output"]["summary"] and not no_summary
    text = render_text(report, colour=colour, width=width, show_summary=show_summary)
    write_out(text, colour=colour)


def check_choices(choices: OutputChoices) -> None:
    """Refuse combinations of output options that cannot both be honoured."""
    if choices["get"] and choices["as_json"]:
        raise click.UsageError("use --get or --json, not both")


def lookup(report: Report, name: str) -> Any:
    """The value of a claim, or of a header member written ``header.NAME`` (``inner.NAME``
    for the signed token inside an encrypted one). A claim whose name is exactly ``name``
    wins, so claims with dots in their names stay readable."""
    claims = report["claims"] or {}
    if name in claims:
        return claims[name]
    inner = report["inner"]
    headers = {"header.": report["header"], "inner.": inner["header"] if inner else {}}
    for prefix in HEADER_PREFIXES:
        member = name.removeprefix(prefix)
        if member != name and member in headers[prefix]:
            return headers[prefix][member]
    hint = "" if name.startswith(HEADER_PREFIXES) else "; read header members as header.NAME"
    raise TokenFormatError(f"the token has no {name}{hint}")


def value_text(value: Any, *, terminal: bool) -> str:
    """Text as it is and anything else as compact JSON; escaped for a terminal."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    return escape_control(text) if terminal else text


def write_values(report: Report, names: Sequence[str]) -> None:
    """Print the value of each name on its own line, or nothing when one is missing."""
    values = [lookup(report, name) for name in names]
    terminal = sys.stdout.isatty()
    for value in values:
        # colour=True stops click removing escape sequences: a pipe gets the exact value,
        # and a terminal gets it escaped by value_text.
        write_out(value_text(value, terminal=terminal), colour=True)


def present(report: Report, cfg: Config, choices: OutputChoices) -> None:
    """Print the report (or only the ``--get`` values), then enforce ``--require-active``."""
    if choices["get"]:
        write_values(report, choices["get"])
    else:
        emit_report(
            report,
            cfg,
            as_json=choices["as_json"],
            no_colour=choices["no_colour"],
            no_summary=choices["no_summary"],
        )
    if choices["require_active"] and report["status"]["state"] in INACTIVE_STATES:
        raise NotActiveError(f"token is not active: {status_text(report)}")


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


def _collect_choices(func: Any) -> Any:
    """Gather the output options into one ``choices`` argument."""

    @functools.wraps(func)
    def wrapper(**kwargs: Any) -> Any:
        choices = OutputChoices(
            as_json=kwargs.pop("as_json"),
            no_colour=kwargs.pop("no_colour"),
            no_summary=kwargs.pop("no_summary"),
            get=kwargs.pop("get"),
            require_active=kwargs.pop("require_active"),
        )
        check_choices(choices)
        return func(choices=choices, **kwargs)

    return wrapper


def token_options(func: Any) -> Any:
    """Options shared by every command that reads a token. The command receives the output
    options together as ``choices``."""
    func = _collect_choices(func)
    for decorator in reversed(
        (
            click.argument("token", required=False),
            click.option(
                "-c", "--clipboard", is_flag=True, help="Read the token from the clipboard."
            ),
            click.option("--json", "as_json", is_flag=True, help="Print the report as JSON."),
            click.option(
                "--get",
                "get",
                multiple=True,
                metavar="NAME",
                help="Print only this claim, or header.NAME, for scripts (repeatable).",
            ),
            click.option(
                "--require-active",
                is_flag=True,
                help="Exit with status 5 when the token is expired or not yet valid.",
            ),
            click.option("--no-summary", is_flag=True, help="Leave out the Summary section."),
            click.option(
                "--tz", "tz_name", metavar="ZONE", help=f"{ZONE_HELP[:1].upper()}{ZONE_HELP[1:]}."
            ),
            click.option(
                "--no-colour", "--no-color", "no_colour", is_flag=True, help="Disable colour."
            ),
            config_option,
        )
    ):
        func = decorator(func)
    return func
