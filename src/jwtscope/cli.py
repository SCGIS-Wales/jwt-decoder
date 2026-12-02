"""Command line interface."""

import contextlib
import difflib
import io
import os
import re
import shutil
import sys
import traceback
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, TypedDict

import click
import yaml

from jwtscope.config import (
    CONFIG_FILE_NAME,
    SIGNING_ALGORITHMS,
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
    DEBUG_FLAG,
    ENV_DEBUG,
    EXIT_BROKEN_PIPE,
    EXIT_INTERNAL,
    EXIT_INTERRUPTED,
    EXIT_OK,
    EXIT_VERIFY_FAILED,
    ISSUES_URL,
    ROOT_OPTIONS,
)
from jwtscope.errors import (
    JwtScopeError,
    KeyMaterialError,
    OutputClosedError,
    VerificationError,
)
from jwtscope.inputs import read_stream_bounded, read_token
from jwtscope.log import configure_logging, get_logger
from jwtscope.redact import redact
from jwtscope.render import (
    configure_streams,
    render_json,
    render_text,
    stream_is_utf8,
    use_colour,
)
from jwtscope.report import Report, apply_verification, build_report, parse_timezone
from jwtscope.tokens import ParsedToken, extract_token, parse_token

SECRET_ENCODINGS = ("utf8", "base64", "base64url", "hex")

COMPLETION_SHELLS = ("bash", "zsh", "fish")
PROG_NAMES = ("jwtd", APP_NAME)
HELP_WORD: Final = "help"
_COMMAND_SHAPE: Final = re.compile(r"^[A-Za-z][A-Za-z-]{1,19}$")

logger = get_logger("cli")


class Decoded(TypedDict):
    token: str
    parsed: ParsedToken
    report: Report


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


def _load(config_path: Path | None) -> Config:
    cfg = load_config(config_path)
    configure_logging(cfg["logging"]["level"])
    return cfg


def decode_input(
    token_arg: str | None, *, clipboard: bool, cfg: Config, tz_name: str | None, now: datetime
) -> Decoded:
    """Read, extract, parse and report on a token. Shared by ``decode`` and ``verify``."""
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
    return Decoded(token=token, parsed=parsed, report=report)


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


SIGNING_ALGORITHM_CHOICE = click.Choice(SIGNING_ALGORITHMS, case_sensitive=False)


def _canonical_alg(name: str) -> str:
    return next(a for a in SIGNING_ALGORITHMS if a.lower() == name.lower())


@cli.command()
@token_options
@click.option(
    "--key",
    "key_file",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Public key, X.509 certificate or JWK (PEM, DER or JSON).",
)
@click.option(
    "--jwks", "jwks_file", type=click.Path(path_type=Path, dir_okay=False), help="JWKS file."
)
@click.option("--secret-env", metavar="NAME", help="Environment variable holding an HMAC secret.")
@click.option(
    "--secret-file",
    type=click.Path(path_type=Path, dir_okay=False),
    help="File holding an HMAC secret.",
)
@click.option(
    "--secret-encoding",
    type=click.Choice(SECRET_ENCODINGS),
    default="utf8",
    show_default=True,
    help="How the HMAC secret is encoded.",
)
@click.option(
    "--alg",
    "algs",
    multiple=True,
    type=SIGNING_ALGORITHM_CHOICE,
    metavar="ALG",
    help="Permit only this algorithm (repeatable): " + ", ".join(SIGNING_ALGORITHMS) + ".",
)
@click.option("--aud", "audience", help="Require this audience.")
@click.option("--iss", "issuer", help="Require this issuer.")
@click.option("--leeway", type=click.IntRange(min=0), help="Clock skew allowance in seconds.")
@click.option("--ignore-exp", is_flag=True, help="Do not require or check exp.")
def verify(
    token: str | None,
    clipboard: bool,
    as_json: bool,
    tz_name: str | None,
    no_colour: bool,
    config_path: Path | None,
    key_file: Path | None,
    jwks_file: Path | None,
    secret_env: str | None,
    secret_file: Path | None,
    secret_encoding: str,
    algs: tuple[str, ...],
    audience: str | None,
    issuer: str | None,
    leeway: int | None,
    ignore_exp: bool,
) -> int:
    """Decode a token and verify its signature and time claims.

    Supply exactly one of --key, --jwks, --secret-env or --secret-file. The
    algorithm is chosen from the key type, never from the token alone.
    """
    sources = [s for s in (key_file, jwks_file, secret_env, secret_file) if s is not None]
    if len(sources) != 1:
        raise click.UsageError("supply exactly one of --key, --jwks, --secret-env, --secret-file")
    cfg = _load(config_path)
    now = datetime.now(UTC)
    decoded = decode_input(token, clipboard=clipboard, cfg=cfg, tz_name=tz_name, now=now)
    report = decoded["report"]
    vcfg = cfg["verify"]
    allowed = list(vcfg["allowed_algorithms"])
    if algs:
        wanted = {_canonical_alg(a) for a in algs}
        allowed = [a for a in allowed if a in wanted]
        if not allowed:
            raise click.UsageError("none of the --alg values is in verify.allowed_algorithms")
    max_key = cfg["limits"]["max_key_file_bytes"]
    from jwtscope import verify as verifier

    verifier.require_jwt()
    secret = verifier.load_hmac_secret(
        secret_env, secret_file, os.environ, max_key, secret_encoding
    )
    if secret is not None:
        key = secret
    else:
        keys = verifier.load_public_keys(key_file, jwks_file, max_key)
        key = verifier.select_key(keys, decoded["parsed"]["header"])
    if decoded["parsed"]["kind"] == "jwe":
        raise VerificationError("token is encrypted (JWE); decrypt it before verifying")
    result = verifier.verify_token(
        decoded["token"],
        key,
        allowed_algorithms=allowed,
        audience=audience,
        issuer=issuer,
        leeway_seconds=vcfg["leeway_seconds"] if leeway is None else leeway,
        require_exp=vcfg["require_exp"],
        enforce_minimum_key_length=vcfg["enforce_minimum_key_length"],
        ignore_exp=ignore_exp,
    )
    emit_report(apply_verification(report, result), cfg, as_json=as_json, no_colour=no_colour)
    if not result["verified"]:
        click.echo(redact(f"Error: verification failed: {result['detail']}"), err=True)
        return EXIT_VERIFY_FAILED
    return EXIT_OK


@cli.command()
@click.option(
    "--alg",
    type=SIGNING_ALGORITHM_CHOICE,
    metavar="ALG",
    help="Signing algorithm: "
    + ", ".join(SIGNING_ALGORITHMS)
    + ". Default: from the key and configuration.",
)
@click.option(
    "--key",
    "key_file",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Private key (PEM, DER or private JWK).",
)
@click.option("--key-password-env", metavar="NAME", help="Variable holding the key password.")
@click.option("--secret-env", metavar="NAME", help="Environment variable holding an HMAC secret.")
@click.option(
    "--secret-file", type=click.Path(path_type=Path, dir_okay=False), help="HMAC secret file."
)
@click.option(
    "--secret-encoding",
    type=click.Choice(SECRET_ENCODINGS),
    default="utf8",
    show_default=True,
    help="How the HMAC secret is encoded.",
)
@click.option("--payload", metavar="JSON|@FILE|-", help="Base claims object.")
@click.option("--claim", "claims", multiple=True, metavar="NAME=VALUE", help="Set a claim.")
@click.option("--header", "headers", multiple=True, metavar="NAME=VALUE", help="Set a header.")
@click.option("--iss", help="Issuer claim.")
@click.option("--sub", help="Subject claim.")
@click.option("--aud", "audiences", multiple=True, help="Audience claim (repeatable).")
@click.option("--jti", help="Token identifier claim.")
@click.option("--kid", help="Key identifier header.")
@click.option("--typ", help="Type header (default JWT).")
@click.option("--exp", "lifetime", metavar="DURATION", help="Lifetime, for example 15m, 2h, 7d.")
@click.option("--no-exp", is_flag=True, help="Do not add an exp claim.")
@click.option("--nbf", "not_before", metavar="DURATION", help="Not valid until now + DURATION.")
@click.option("--no-iat", is_flag=True, help="Do not add an iat claim.")
@click.option(
    "--config",
    "config_path",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Configuration file to use.",
)
def encode(
    alg: str | None,
    key_file: Path | None,
    key_password_env: str | None,
    secret_env: str | None,
    secret_file: Path | None,
    secret_encoding: str,
    payload: str | None,
    claims: tuple[str, ...],
    headers: tuple[str, ...],
    iss: str | None,
    sub: str | None,
    audiences: tuple[str, ...],
    jti: str | None,
    kid: str | None,
    typ: str | None,
    lifetime: str | None,
    no_exp: bool,
    not_before: str | None,
    no_iat: bool,
    config_path: Path | None,
) -> None:
    """Sign a new token and print it.

    Supply exactly one of --key, --secret-env or --secret-file. Secrets are
    never accepted on the command line. Unsigned tokens cannot be produced.
    """
    sources = [s for s in (key_file, secret_env, secret_file) if s is not None]
    if len(sources) != 1:
        raise click.UsageError("supply exactly one of --key, --secret-env, --secret-file")
    if no_exp and lifetime is not None:
        raise click.UsageError("--exp and --no-exp cannot be combined")
    cfg = _load(config_path)
    from jwtscope import encode as encoder
    from jwtscope import verify as verifier

    verifier.require_jwt()
    max_key = cfg["limits"]["max_key_file_bytes"]
    if key_file is not None:
        password = None
        if key_password_env is not None:
            value = os.environ.get(key_password_env)
            if not value:
                raise KeyMaterialError(f"environment variable {key_password_env} is not set")
            password = value.encode("utf-8")
        key = encoder.load_signing_key(key_file, max_key, password)
    else:
        secret = verifier.load_hmac_secret(
            secret_env, secret_file, os.environ, max_key, secret_encoding
        )
        if secret is None:  # pragma: no cover - guarded by the source check above
            raise click.UsageError("no signing key")
        key = secret
    algorithm = _canonical_alg(alg) if alg else None
    if algorithm is None:
        permitted = verifier.algorithms_for_key(key, list(SIGNING_ALGORITHMS))
        default = cfg["encode"]["default_algorithm"]
        algorithm = default if default in permitted else (permitted[0] if permitted else default)
    max_payload = cfg["limits"]["max_token_bytes"]
    stdin_text = (
        read_stream_bounded(sys.stdin, max_payload, "payload on standard input")
        if payload == "-"
        else None
    )
    base = encoder.load_payload(payload, stdin_text, max_bytes=max_payload)
    assignments = [encoder.parse_assignment(c) for c in claims]
    for name, value in (("iss", iss), ("sub", sub), ("jti", jti)):
        if value is not None:
            assignments.append((name, value))
    if audiences:
        assignments.append(("aud", audiences[0] if len(audiences) == 1 else list(audiences)))
    life = None if no_exp else encoder.parse_duration(lifetime) if lifetime else None
    if life is None and not no_exp and lifetime is None:
        life = cfg["encode"]["default_lifetime_seconds"] or None
    header_values = dict(encoder.parse_assignment(h) for h in headers)
    if kid is not None:
        header_values["kid"] = kid
    if typ is not None:
        header_values["typ"] = typ
    built = encoder.build_claims(
        base,
        assignments,
        now=datetime.now(UTC),
        lifetime_seconds=life,
        not_before_seconds=encoder.parse_duration(not_before) if not_before else None,
        issued_at=not no_iat,
    )
    token = encoder.sign_token(
        built,
        key,
        algorithm,
        allowed_algorithms=list(SIGNING_ALGORITHMS),
        headers=header_values,
        enforce_minimum_key_length=cfg["verify"]["enforce_minimum_key_length"],
    )
    write_out(token)


@cli.command("mcp")
@click.option(
    "--transport",
    type=click.Choice(("stdio", "streamable-http")),
    help="Transport (default from configuration).",
)
@click.option("--host", help="Loopback address for streamable-http.")
@click.option("--port", type=click.IntRange(1, 65535), help="Port for streamable-http.")
@click.option(
    "--config",
    "config_path",
    type=click.Path(path_type=Path, dir_okay=False),
    help="Configuration file to use.",
)
def mcp_command(
    transport: str | None, host: str | None, port: int | None, config_path: Path | None
) -> None:
    """Run the MCP server exposing decode_jwt and verify_jwt."""
    cfg = _load(config_path)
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
    """Show the effective configuration or its location."""


@config_group.command("show")
@click.option("--config", "config_path", type=click.Path(path_type=Path, dir_okay=False))
def config_show(config_path: Path | None) -> None:
    """Print the effective configuration as YAML."""
    cfg = _load(config_path)
    write_out(yaml.safe_dump(dict(cfg), sort_keys=False, allow_unicode=True), newline=False)


@config_group.command("path")
def config_path_command() -> None:
    """Print the location of the user configuration file."""
    path = user_config_path(os.environ) or default_config_dir() / CONFIG_FILE_NAME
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
