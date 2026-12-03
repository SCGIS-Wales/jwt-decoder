import io
import json
import logging
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from jwtscope.cli import cli, main, normalize_argv
from jwtscope.constants import EXIT_BAD_TOKEN, EXIT_INPUT_ERROR, EXIT_INTERRUPTED, EXIT_OK

from .conftest import make_token


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        ([], []),
        (["--help"], ["--help"]),
        (["--version"], ["--version"]),
        (["eyJ.a.b"], ["decode", "eyJ.a.b"]),
        (["-"], ["decode", "-"]),
        (["--json", "eyJ.a.b"], ["decode", "--json", "eyJ.a.b"]),
        (["-c"], ["decode", "-c"]),
        (["--tz", "local", "eyJ.a.b"], ["decode", "--tz", "local", "eyJ.a.b"]),
        (["decode", "--help"], ["decode", "--help"]),
        (["verify", "eyJ.a.b"], ["verify", "eyJ.a.b"]),
        (["encode", "--alg", "HS256"], ["encode", "--alg", "HS256"]),
        (["mcp"], ["mcp"]),
    ],
)
def test_normalize_argv(argv: list[str], expected: list[str]) -> None:
    assert normalize_argv(argv) == expected


def test_bare_token_is_decoded(token: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([token]) == EXIT_OK
    out = capsys.readouterr().out
    assert "signature not checked (decode only)" in out
    assert "https://issuer.example" in out


def test_pasted_bearer_header_is_decoded(token: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([f"Authorization: Bearer {token}"]) == EXIT_OK


def test_json_flag_emits_the_report(token: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--json", token]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["schema_version"] == 2
    assert report["claims"]["sub"] == "abc"


def test_json_format_from_configuration(
    token: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "c.yaml"
    path.write_text("output:\n  format: json\n", encoding="utf-8")
    assert main(["--config", str(path), token]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["kind"] == "jws"


def test_piped_token_is_decoded(token: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(token + "\n"))
    assert main([]) == EXIT_OK


def test_explicit_decode_without_token_reads_the_pipe(
    token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(token))
    assert main(["decode", "--no-colour"]) == EXIT_OK


def test_clipboard_option_decodes(
    token: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        "jwtscope.inputs.read_clipboard", lambda platform, limit: f"Bearer {token}\n"
    )
    assert main(["-c"]) == EXIT_OK
    assert "https://issuer.example" in capsys.readouterr().out


def test_opaque_token_explains_itself(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["3f9a8b7c6d5e4f3a2b1c"]) == EXIT_BAD_TOKEN
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "not a JWT" in captured.err
    assert "3f9a8b7c6d5e4f3a2b1c" not in captured.err
    assert "Traceback" not in captured.err


def test_jwe_is_decoded_with_header_only(capsys: pytest.CaptureFixture[str]) -> None:
    head = make_token({"alg": "ECDH-ES", "enc": "A128GCM"}, {}).split(".")[0]
    assert main([f"{head}.a.b.c.d"]) == EXIT_OK
    assert "payload is encrypted" in capsys.readouterr().out


def test_bad_timezone_is_an_input_error(token: str) -> None:
    assert main(["--tz", "mars", token]) == EXIT_INPUT_ERROR


def test_interrupt_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupt(*args: object, **kwargs: object) -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr("jwtscope.cli_common.read_token", interrupt)
    assert main(["decode"]) == EXIT_INTERRUPTED


def test_config_show_prints_effective_yaml(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["config", "show"]) == EXIT_OK
    assert yaml.safe_load(capsys.readouterr().out)["verify"]["leeway_seconds"] == 60


def test_config_path_prints_a_location(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["config", "path"]) == EXIT_OK
    captured = capsys.readouterr()
    assert captured.out.strip().endswith("config.yaml")
    assert "not present" in captured.err


def test_completion_script_is_printed(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["completion", "zsh"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "complete" in out.lower()
    assert "jwtscope" in out.lower()
    assert "_JWTD_COMPLETE" in out


def test_root_help_leads_with_the_paste_examples() -> None:
    lines = CliRunner().invoke(cli, ["--help"]).output.splitlines()
    assert any("jwtd <token>" in line for line in lines[:12])


def test_debug_log_never_contains_the_token(
    token: str,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "c.yaml"
    path.write_text("logging:\n  level: DEBUG\n", encoding="utf-8")
    with caplog.at_level(logging.DEBUG, logger="jwtscope"):
        assert main(["--config", str(path), token]) == EXIT_OK
    assert caplog.records
    for record in caplog.records:
        message = record.getMessage()
        assert token not in message
        assert token.split(".")[1] not in message
