"""Safety of the command line itself: redaction, typos, the error guard and output streams."""

import errno
import io
import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

from jwtscope.cli import main, normalize_argv, split_debug
from jwtscope.constants import (
    EXIT_BROKEN_PIPE,
    EXIT_INPUT_ERROR,
    EXIT_INTERNAL,
    EXIT_OK,
    EXIT_USAGE,
)
from jwtscope.errors import TokenFormatError
from jwtscope.log import redact_record
from jwtscope.redact import REDACTED
from jwtscope.render import configure_streams, render_json, stream_is_utf8

from .conftest import make_token

CHILD_ENV = {"JWTSCOPE_CONFIG": "", "PYTHONUTF8": "0"}


def run_cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    """Run ``python -m jwtscope`` in a child process with a clean configuration."""
    return subprocess.run(
        [sys.executable, "-m", "jwtscope", *args],
        capture_output=True,
        env={**os.environ, **CHILD_ENV, **(env or {})},
        timeout=60,
        check=False,
    )


def test_token_in_a_usage_error_is_redacted(token: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["decode", "first", token]) == EXIT_USAGE
    err = capsys.readouterr().err
    assert f"unexpected extra argument ({REDACTED})" in err
    assert token not in err


def test_mistyped_command_is_not_decoded_and_never_echoes_the_token(
    token: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["verfy", token, "--jwks", "keys.json"]) == EXIT_USAGE
    err = capsys.readouterr().err
    assert "unknown command 'verfy'; did you mean 'verify'?" in err
    assert token not in err
    assert "not a JWT" not in err


def test_unknown_word_points_at_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["frobnicate"]) == EXIT_USAGE
    assert "run 'jwtd --help' to list the commands" in capsys.readouterr().err
    assert main(["Verify"]) == EXIT_USAGE
    assert "did you mean 'verify'?" in capsys.readouterr().err


def test_help_word_shows_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["help"]) == EXIT_OK
    assert "Decode, inspect, verify and decrypt" in capsys.readouterr().out
    assert main(["help", "verify"]) == EXIT_OK
    assert "Verify a token's signature and claims" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["--tz", "utc", "eyJ.a.b"], ["decode", "--tz", "utc", "eyJ.a.b"]),
        (["--config", "c.yaml", "eyJ.a.b"], ["decode", "--config", "c.yaml", "eyJ.a.b"]),
        (["--tz=utc", "eyJ.a.b"], ["decode", "--tz=utc", "eyJ.a.b"]),
        (["--tz", "utc"], ["decode", "--tz", "utc"]),
        (["3f9a8b7c6d5e4f3a2b1c"], ["decode", "3f9a8b7c6d5e4f3a2b1c"]),
    ],
)
def test_option_values_are_not_taken_for_commands(argv: list[str], expected: list[str]) -> None:
    assert normalize_argv(argv) == expected


def test_split_debug() -> None:
    assert split_debug(["--debug", "x"]) == (["x"], True)
    assert split_debug(["x"]) == (["x"], False)
    assert split_debug(["x", "--", "--debug"]) == (["x", "--", "--debug"], False)


def _explode(token: str) -> None:
    def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError(f"unexpected failure while handling {token}")

    return boom  # type: ignore[return-value]


def test_unexpected_error_is_one_line_without_debug(
    token: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("jwtscope.cli_common.decode_input", _explode(token))
    assert main([token]) == EXIT_INTERNAL
    err = capsys.readouterr().err
    assert err.strip().splitlines() == [
        "Error: internal error (RuntimeError); run again with --debug "
        "(or JWTSCOPE_DEBUG=1) to see the details"
    ]


@pytest.mark.parametrize("switch", ["flag", "environment"])
def test_debug_shows_a_redacted_traceback(
    switch: str, token: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("jwtscope.cli_common.decode_input", _explode(token))
    if switch == "flag":
        argv = ["--debug", token]
    else:
        argv = [token]
        monkeypatch.setenv("JWTSCOPE_DEBUG", "1")
    assert main(argv) == EXIT_INTERNAL
    err = capsys.readouterr().err
    assert "Traceback" in err
    assert f"while handling {REDACTED}" in err
    assert token not in err
    assert "please report it at https://github.com/SCGIS-Wales/jwt-decoder/issues" in err


def test_tool_errors_are_redacted(
    token: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def refuse(*args: object, **kwargs: object) -> None:
        raise TokenFormatError(f"cannot use {token}")

    monkeypatch.setattr("jwtscope.cli_common.decode_input", refuse)
    assert main([token]) == 1
    err = capsys.readouterr().err
    assert err.strip() == f"Error: cannot use {REDACTED}"


class ClosedPipe(io.StringIO):
    def write(self, text: str) -> int:
        raise BrokenPipeError(errno.EPIPE, "Broken pipe")


@pytest.mark.parametrize("argv", [["--json"], [], ["config", "path"]])
def test_closed_output_pipe_exits_quietly(
    argv: list[str],
    token: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    if argv != ["config", "path"]:
        argv = [*argv, token]
    monkeypatch.setattr("sys.stdout", ClosedPipe())
    assert main(argv) == EXIT_BROKEN_PIPE
    assert capsys.readouterr().err in ("", "(not present)\n")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX pipes only")
def test_closed_pipe_in_a_real_process(tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text("limits:\n  max_token_bytes: 2000000\n", encoding="utf-8")
    big = make_token({"alg": "RS256"}, {"sub": "a", "blob": "x" * 300_000})
    process = subprocess.Popen(
        [sys.executable, "-m", "jwtscope", "--json", "-"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        # Unbuffered output (PYTHONUNBUFFERED) drops the rest of a partial write
        # silently, so the child runs with normal buffering as a user's shell would.
        env={
            **{k: v for k, v in os.environ.items() if k != "PYTHONUNBUFFERED"},
            "JWTSCOPE_CONFIG": str(config),
        },
    )
    assert process.stdin and process.stdout and process.stderr
    process.stdin.write(big.encode())
    process.stdin.close()
    process.stdout.read(10)
    process.stdout.close()
    assert process.wait(timeout=60) == EXIT_BROKEN_PIPE
    assert process.stderr.read() == b""


def test_token_argument_and_clipboard_conflict(
    token: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["-c", token]) == EXIT_USAGE
    err = capsys.readouterr().err
    assert "not both" in err
    assert token not in err


def test_legacy_code_page_output_is_escaped_not_fatal() -> None:
    token = make_token({"alg": "RS256"}, {"name": "Zoë → ✓ 😀", "sub": "a"})
    text = run_cli(token, env={"PYTHONIOENCODING": "cp1252"})
    assert text.returncode == EXIT_OK, text.stderr
    assert b"Zo\xeb \\u2192 \\u2713 \\U0001f600" in text.stdout
    as_json = run_cli("--json", token, env={"PYTHONIOENCODING": "cp1252"})
    assert as_json.returncode == EXIT_OK, as_json.stderr
    assert json.loads(as_json.stdout)["claims"]["name"] == "Zoë → ✓ 😀"
    assert max(as_json.stdout) < 128


def test_configure_streams_escapes_unencodable_text() -> None:
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252")
    configure_streams([stream, io.StringIO()])
    stream.write("a → b")
    stream.flush()
    assert raw.getvalue() == b"a \\u2192 b"


def test_stream_is_utf8() -> None:
    assert stream_is_utf8(io.TextIOWrapper(io.BytesIO(), encoding="UTF8")) is True
    assert stream_is_utf8(io.TextIOWrapper(io.BytesIO(), encoding="cp1252")) is False
    assert stream_is_utf8(io.StringIO()) is False

    class Odd(io.StringIO):
        encoding = "no-such-codec"  # type: ignore[assignment]

    assert stream_is_utf8(Odd()) is False


def test_ascii_json_keeps_every_character(report: dict[str, object]) -> None:
    report = {**report, "claims": {"name": "Zoë 😀"}}
    text = render_json(report, ascii_only=True)  # type: ignore[arg-type]
    assert text.isascii()
    assert json.loads(text)["claims"]["name"] == "Zoë 😀"


def test_log_records_are_redacted(token: str) -> None:
    record = logging.LogRecord("jwtscope.x", logging.DEBUG, __file__, 1, "got %s", (token,), None)
    assert redact_record(record).getMessage() == f"got {REDACTED}"


def test_payload_file_above_the_limit_is_refused(tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text("limits:\n  max_token_bytes: 100\n", encoding="utf-8")
    payload = tmp_path / "payload.json"
    payload.write_text(json.dumps({"blob": "x" * 200}), encoding="utf-8")
    secret = {"S": "s" * 64}
    argv = ["encode", "--config", str(config), "--secret-env", "S", "--payload", f"@{payload}"]
    with pytest.MonkeyPatch.context() as patch:
        for name, value in secret.items():
            patch.setenv(name, value)
        assert main(argv) == EXIT_INPUT_ERROR
        patch.setattr("sys.stdin", io.StringIO(json.dumps({"blob": "x" * 200})))
        argv[-1] = "-"
        assert main(argv) == EXIT_INPUT_ERROR
