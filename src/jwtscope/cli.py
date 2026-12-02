"""Command line interface: the command group, ``decode`` and the commands without keys.

``verify``, ``decrypt`` and ``encode`` live in :mod:`jwtscope.cli_crypto`.
"""

import contextlib
import difflib
import io
import json
import os
import re
import sys
import traceback
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import click
import yaml

from jwtscope import cli_common
from jwtscope.cli_common import (
    OutputChoices,
    config_option,
    load_cfg,
    present,
    token_options,
    write_out,
)
from jwtscope.cli_crypto import decrypt, encode, verify
from jwtscope.config import (
    CONFIG_FILE_NAME,
    default_config_dir,
    user_config_path,
    write_config_file,
)
from jwtscope.constants import (
    APP_NAME,
    COMMANDS,
    DEBUG_FLAG,
    ENV_DEBUG,
    EXIT_BROKEN_PIPE,
    EXIT_INTERNAL,
    EXIT_INTERRUPTED,
    EXIT_OK,
    ISSUES_URL,
    ROOT_OPTIONS,
)
from jwtscope.errors import JwtScopeError, KeyMaterialError, OutputClosedError
from jwtscope.redact import redact
from jwtscope.render import configure_streams

COMPLETION_SHELLS = ("bash", "zsh", "fish")
PROG_NAMES = ("jwtd", APP_NAME)
HELP_WORD: Final = "help"
_COMMAND_SHAPE: Final = re.compile(r"^[A-Za-z][A-Za-z-]{1,19}$")


def split_debug(argv: Sequence[str]) -> tuple[list[str], bool]:
    """Remove ``--debug`` from the arguments (up to any ``--``) and report whether it was there."""
    args: list[str] = []
    debug = False
    for index, arg in enumerate(argv):
        if arg == "--":
            args.extend(argv[index:])
            break
        if arg == DEBUG_FLAG:
            debug = True
        else:
            args.append(arg)
    return args, debug


def _options_with_values() -> frozenset[str]:
    """Names of the ``decode`` options that take a value, such as ``--tz``."""
    return frozenset(
        name
        for param in decode.params
        if isinstance(param, click.Option) and not param.is_flag
        for name in (*param.opts, *param.secondary_opts)
    )


def _first_word(args: Sequence[str]) -> str | None:
    """Return the first argument that is neither an option nor an option's value."""
    takes_value = _options_with_values()
    skip = False
    for arg in args:
        if skip:
            skip = False
        elif arg == "-" or not arg.startswith("-"):
            return arg
        elif arg in takes_value:
            skip = True
    return None


def unknown_command_message(word: str) -> str:
    """Explain an unknown command, suggesting the closest one."""
    close = difflib.get_close_matches(word.lower(), COMMANDS, n=1, cutoff=0.6)
    if close:
        return f"unknown command '{word}'; did you mean '{close[0]}'?"
    return f"unknown command '{word}'; run 'jwtd --help' to list the commands"


def normalize_argv(argv: Sequence[str]) -> list[str]:
    """Insert ``decode`` when the first word is a token, so ``jwtd <token>`` works.

    A short word of letters is a mistyped command, never a token: it is refused with a
    suggestion instead of being decoded. ``jwtd help [COMMAND]`` shows help.
    """
    args = list(argv)
    if not args or all(a in ROOT_OPTIONS for a in args):
        return args
    first = _first_word(args)
    if first in COMMANDS:
        return args
    if first == HELP_WORD and args[0] == HELP_WORD:
        rest = [a for a in args[1:] if a in COMMANDS][:1]
        return [*rest, "--help"]
    if first is not None and _COMMAND_SHAPE.match(first):
        raise click.UsageError(unknown_command_message(first))
    return ["decode", *args]


ROOT_HELP = """Decode, inspect, verify and decrypt JSON Web Tokens.

\b
Common uses:
  jwtd                 paste a token at a hidden prompt, or pipe one in
  jwtd <token>         decode the token given as an argument
  jwtd -c              decode the token on the clipboard
  jwtd verify <token> --oidc https://login.example.com --aud api://my-api
  jwtd verify <token> --jwks keys.json --aud api://my-api
  jwtd decrypt <token> --key private.pem
  jwtd encode --key private.pem --sub alice --exp 1h

Add --debug to any command to see the details of an unexpected error.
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
    tz_name: str | None,
    config_path: Path | None,
    choices: OutputChoices,
) -> None:
    """Decode a token without verifying it.

    TOKEN may be omitted: the token is then read from a pipe, or from a hidden
    prompt on a terminal. Use - to read standard input explicitly, and @FILE to
    read a file.
    """
    cfg = load_cfg(config_path)
    now = datetime.now(UTC)
    decoded = cli_common.decode_input(token, clipboard=clipboard, cfg=cfg, tz_name=tz_name, now=now)
    present(decoded["report"], cfg, choices)


cli.add_command(verify)
cli.add_command(decrypt)
cli.add_command(encode)


@cli.command("mcp")
@click.option(
    "--transport",
    type=click.Choice(("stdio", "streamable-http")),
    help="Transport (default from configuration).",
)
@click.option("--host", help="Loopback address for streamable-http.")
@click.option("--port", type=click.IntRange(1, 65535), help="Port for streamable-http.")
@click.option(
    "--print-config",
    "client",
    type=click.Choice(("claude", "kiro", "vscode")),
    help="Print the block that registers this server with an MCP client, then exit.",
)
@config_option
def mcp_command(
    transport: str | None,
    host: str | None,
    port: int | None,
    client: str | None,
    config_path: Path | None,
) -> None:
    """Run the MCP server exposing decode_jwt and verify_jwt."""
    if client is not None:
        from jwtscope.mcp_server import CLIENT_FILES, mcp_client_config

        write_out(json.dumps(mcp_client_config(client), indent=2))
        click.echo(f"(put this in {CLIENT_FILES[client]})", err=True)
        return
    cfg = load_cfg(config_path)
    try:
        from jwtscope.mcp_server import run_server
    except ImportError:  # pragma: no cover - the module itself only imports the base install
        raise KeyMaterialError('install the MCP extra: pip install "jwtscope[mcp]"') from None
    run_server(
        cfg,
        transport or cfg["mcp"]["transport"],
        host or cfg["mcp"]["host"],
        port or cfg["mcp"]["port"],
    )


@cli.group("config")
def config_group() -> None:
    """Create, show or locate the configuration file."""


def _config_location() -> Path:
    return user_config_path(os.environ) or default_config_dir() / CONFIG_FILE_NAME


@config_group.command("init")
@click.option(
    "--path",
    "target",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Write here instead of the user configuration file.",
)
@click.option("--force", is_flag=True, help="Replace a file that already exists.")
def config_init(target: Path | None, force: bool) -> None:
    """Write a commented configuration file that only you can read."""
    path = target or _config_location()
    write_config_file(path, force=force)
    write_out(str(path))
    click.echo("(written; remove the # in front of a setting to change it)", err=True)


@config_group.command("show")
@config_option
def config_show(config_path: Path | None) -> None:
    """Print the effective configuration as YAML."""
    cfg = load_cfg(config_path)
    write_out(yaml.safe_dump(dict(cfg), sort_keys=False, allow_unicode=True), newline=False)


@config_group.command("path")
def config_path_command() -> None:
    """Print the location of the user configuration file."""
    path = _config_location()
    state = "exists" if path.is_file() else "not present"
    write_out(str(path))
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
        write_out(cls(cli, {}, name, var).source())


def _show_click_error(exc: click.ClickException) -> None:
    """Print a click error the way click does, with any token in it redacted."""
    buffer = io.StringIO()
    exc.show(file=buffer)
    click.echo(redact(buffer.getvalue()), err=True, nl=False)


def _discard_stdout() -> None:
    """Point standard output at the null device so the flush at exit cannot fail again."""
    with contextlib.suppress(OSError, ValueError, AttributeError):
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, sys.stdout.fileno())
        os.close(null)


def _report_internal_error(exc: Exception, *, debug: bool) -> None:
    if debug:
        click.echo(redact("".join(traceback.format_exception(exc))), err=True, nl=False)
        hint = f"please report it at {ISSUES_URL}"
    else:
        hint = f"run again with {DEBUG_FLAG} (or {ENV_DEBUG}=1) to see the details"
    click.echo(f"Error: internal error ({type(exc).__name__}); {hint}", err=True)


def debug_requested(env: Mapping[str, str]) -> bool:
    """Return True when the environment asks for tracebacks."""
    return env.get(ENV_DEBUG, "").strip().lower() not in ("", "0", "false", "no")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code instead of exiting.

    Every failure ends here: messages are redacted, a closed output pipe exits quietly,
    and an unexpected exception becomes one line unless ``--debug`` asks for more.
    """
    args, debug = split_debug(sys.argv[1:] if argv is None else argv)
    debug = debug or debug_requested(os.environ)
    configure_streams((sys.stdout, sys.stderr))
    try:
        result = cli.main(args=normalize_argv(args), prog_name="jwtd", standalone_mode=False)
    except click.ClickException as exc:
        _show_click_error(exc)
        return exc.exit_code
    except (click.Abort, KeyboardInterrupt):
        click.echo("Aborted.", err=True)
        return EXIT_INTERRUPTED
    except click.exceptions.Exit as exc:
        return exc.exit_code
    except OutputClosedError:
        _discard_stdout()
        return EXIT_BROKEN_PIPE
    except JwtScopeError as exc:
        click.echo(redact(f"Error: {exc}"), err=True)
        return exc.exit_code
    except Exception as exc:
        _report_internal_error(exc, debug=debug)
        return EXIT_INTERNAL
    return result if isinstance(result, int) else EXIT_OK
