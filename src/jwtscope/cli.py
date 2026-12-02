"""Command line interface."""

import os
import shutil
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypedDict

import click
import yaml

from jwtscope.config import (
    CONFIG_FILE_NAME,
    Config,
    default_config_dir,
    load_algorithm_glossary,
    load_claim_glossary,
    load_config,
    user_config_path,
)
from jwtscope.constants import (
    APP_NAME,
    COMMANDS,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_USAGE,
    ROOT_OPTIONS,
)
from jwtscope.errors import JwtScopeError
from jwtscope.inputs import read_token
from jwtscope.log import configure_logging, get_logger
from jwtscope.render import render_json, render_text, use_colour
from jwtscope.report import Report, build_report, parse_timezone
from jwtscope.tokens import ParsedToken, extract_token, parse_token

COMPLETION_SHELLS = ("bash", "zsh", "fish")
PROG_NAMES = ("jwtd", APP_NAME)

logger = get_logger("cli")


class Decoded(TypedDict):
    token: str
    parsed: ParsedToken
    report: Report


def normalize_argv(argv: Sequence[str]) -> list[str]:
    """Insert ``decode`` when the first word is not a command, so ``jwtd <token>`` works."""
    args = list(argv)
    if not args or all(a in ROOT_OPTIONS for a in args):
        return args
    first = next((a for a in args if a == "-" or not a.startswith("-")), None)
    if first in COMMANDS:
        return args
    return ["decode", *args]


def _load(config_path: Path | None) -> Config:
    cfg = load_config(config_path)
    configure_logging(cfg["logging"]["level"])
    return cfg


def decode_input(
    token_arg: str | None, *, clipboard: bool, cfg: Config, tz_name: str | None, now: datetime
) -> Decoded:
    """Read, extract, parse and report on a token. Shared by ``decode`` and ``verify``."""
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
    return Decoded(token=token, parsed=parsed, report=report)


def emit_report(report: Report, cfg: Config, *, as_json: bool, no_colour: bool) -> None:
    """Write the report to standard output in the selected format."""
    if as_json or cfg["output"]["format"] == "json":
        click.echo(render_json(report))
        return
    setting = "never" if no_colour else cfg["output"]["colour"]
    colour = use_colour(setting, isatty=sys.stdout.isatty(), env=os.environ)
    width = shutil.get_terminal_size((100, 24)).columns
    text = render_text(report, load_claim_glossary(cfg), colour=colour, width=width)
    click.echo(text, color=colour)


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
            click.option(
                "--config",
                "config_path",
                type=click.Path(path_type=Path, dir_okay=False),
                help="Configuration file to use.",
            ),
        )
    ):
        func = decorator(func)
    return func


ROOT_HELP = """Decode, inspect and verify JSON Web Tokens.

\b
Common uses:
  jwtd                 paste a token at a hidden prompt, or pipe one in
  jwtd <token>         decode the token given as an argument
  jwtd -c              decode the token on the clipboard
  jwtd verify <token> --jwks keys.json
"""


@click.group(
    help=ROOT_HELP,
    invoke_without_command=True,
    context_settings={"help_option_names": ["-h", "--help"]},
)
@click.version_option(package_name=APP_NAME, prog_name=APP_NAME, message="%(prog)s %(version)s")
@click.pass_context
def cli(ctx: click.Context) -> None:
    """Root command group."""
    if ctx.invoked_subcommand is None:
        ctx.invoke(decode)


@cli.command()
@token_options
def decode(
    token: str | None,
    clipboard: bool,
    as_json: bool,
    tz_name: str | None,
    no_colour: bool,
    config_path: Path | None,
) -> None:
    """Decode a token without verifying it.

    TOKEN may be omitted: the token is then read from a pipe, or from a hidden
    prompt on a terminal. Use - to read standard input explicitly.
    """
    cfg = _load(config_path)
    now = datetime.now(UTC)
    decoded = decode_input(token, clipboard=clipboard, cfg=cfg, tz_name=tz_name, now=now)
    emit_report(decoded["report"], cfg, as_json=as_json, no_colour=no_colour)


@cli.group("config")
def config_group() -> None:
    """Show the effective configuration or its location."""


@config_group.command("show")
@click.option("--config", "config_path", type=click.Path(path_type=Path, dir_okay=False))
def config_show(config_path: Path | None) -> None:
    """Print the effective configuration as YAML."""
    cfg = _load(config_path)
    click.echo(yaml.safe_dump(dict(cfg), sort_keys=False, allow_unicode=True), nl=False)


@config_group.command("path")
def config_path_command() -> None:
    """Print the location of the user configuration file."""
    path = user_config_path(os.environ) or default_config_dir() / CONFIG_FILE_NAME
    state = "exists" if path.is_file() else "not present"
    click.echo(str(path))
    click.echo(f"({state})", err=True)


@cli.command()
@click.argument("shell", type=click.Choice(COMPLETION_SHELLS))
def completion(shell: str) -> None:
    """Print a shell completion script for SHELL."""
    from click.shell_completion import get_completion_class

    cls = get_completion_class(shell)
    if cls is None:  # pragma: no cover - the choice above prevents this
        raise click.UsageError(f"unsupported shell {shell}")
    for name in PROG_NAMES:
        var = f"_{name.upper()}_COMPLETE"
        click.echo(cls(cli, {}, name, var).source())


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code instead of exiting."""
    args = normalize_argv(sys.argv[1:] if argv is None else argv)
    try:
        result = cli.main(args=args, prog_name="jwtd", standalone_mode=False)
    except click.UsageError as exc:
        exc.show()
        return EXIT_USAGE
    except (click.Abort, KeyboardInterrupt):
        click.echo("Aborted.", err=True)
        return EXIT_INTERRUPTED
    except click.exceptions.Exit as exc:
        return exc.exit_code
    except JwtScopeError as exc:
        click.echo(f"Error: {exc}", err=True)
        return exc.exit_code
    return result if isinstance(result, int) else EXIT_OK
