"""The options every token command shares: --get, --require-active, --no-summary, @FILE,
time zones, and the cleaning of pasted tokens; and jwtd config init."""

import json
import os
import stat
import sys
from pathlib import Path

import pytest
import yaml

from jwtscope.cli import main
from jwtscope.config import load_config, write_config_file
from jwtscope.constants import (
    EXIT_BAD_TOKEN,
    EXIT_INPUT_ERROR,
    EXIT_NOT_ACTIVE,
    EXIT_OK,
    EXIT_USAGE,
)
from jwtscope.errors import ConfigError

from . import idp
from .conftest import FUTURE, make_token

LIVE = make_token(
    {"alg": "RS256", "kid": "k1"},
    {"iss": "https://issuer.example", "sub": "alice", "exp": FUTURE, "n": 5, "extn.dept": "x"},
)
EXPIRED = make_token({"alg": "RS256"}, {"sub": "bob", "exp": 1_000_000_000})
NOT_YET = make_token({"alg": "RS256"}, {"sub": "carol", "nbf": FUTURE, "exp": FUTURE + 60})


def test_get_prints_raw_values_for_scripts(capsys: pytest.CaptureFixture[str]) -> None:
    names = ["--get", "sub", "--get", "n", "--get", "header.kid", "--get", "extn.dept"]
    assert main([*names, LIVE]) == EXIT_OK
    assert capsys.readouterr().out.splitlines() == ["alice", "5", "k1", "x"]


def test_get_reads_lists_and_objects_as_json(capsys: pytest.CaptureFixture[str]) -> None:
    token = make_token({"alg": "RS256"}, {"roles": ["a", "b"], "cnf": {"jkt": "x"}})
    assert main(["--get", "roles", "--get", "cnf", token]) == EXIT_OK
    assert capsys.readouterr().out.splitlines() == ['["a", "b"]', '{"jkt": "x"}']


def test_get_missing_value_exits_1_and_prints_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--get", "sub", "--get", "kid", LIVE]) == EXIT_BAD_TOKEN
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "the token has no kid; read header members as header.NAME" in captured.err
    assert main(["--get", "header.zzz", LIVE]) == EXIT_BAD_TOKEN
    assert "has no header.zzz\n" in capsys.readouterr().err


def test_get_escapes_controls_only_on_a_terminal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    token = make_token({"alg": "RS256"}, {"sub": "a\x1b[2Jb"})
    assert main(["--get", "sub", token]) == EXIT_OK
    assert capsys.readouterr().out == "a\x1b[2Jb\n"
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    assert main(["--get", "sub", token]) == EXIT_OK
    assert capsys.readouterr().out == "a\\u001b[2Jb\n"


def test_get_and_json_cannot_be_combined(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--get", "sub", "--json", LIVE]) == EXIT_USAGE
    assert "use --get or --json, not both" in capsys.readouterr().err


def test_require_active(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--require-active", "--get", "sub", LIVE]) == EXIT_OK
    assert main(["--require-active", EXPIRED]) == EXIT_NOT_ACTIVE
    captured = capsys.readouterr()
    assert "EXPIRED" in captured.out
    assert "Error: token is not active: EXPIRED" in captured.err
    assert main(["--require-active", "--get", "sub", NOT_YET]) == EXIT_NOT_ACTIVE
    assert "token is not active: NOT YET VALID, becomes valid in" in capsys.readouterr().err
    no_expiry = make_token({"alg": "RS256"}, {"sub": "d"})
    assert main(["--require-active", no_expiry]) == EXIT_OK


def test_no_summary_option_and_setting(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    token = make_token({"alg": "RS256"}, {"iss": "https://accounts.google.com", "exp": FUTURE})
    assert main([token]) == EXIT_OK
    assert "Summary" in capsys.readouterr().out
    assert main(["--no-summary", token]) == EXIT_OK
    assert "Summary" not in capsys.readouterr().out
    config = tmp_path / "c.yaml"
    config.write_text("output:\n  summary: false\n", encoding="utf-8")
    assert main(["--config", str(config), token]) == EXIT_OK
    assert "Summary" not in capsys.readouterr().out


def test_token_from_a_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "token.txt"
    head, body, signature = LIVE.split(".")
    path.write_bytes(b"\xef\xbb\xbf" + f"{head}.\r\n{body}.\r\n{signature}\r\n".encode())
    assert main(["--get", "sub", f"@{path}"]) == EXIT_OK
    assert capsys.readouterr().out == "alice\n"
    assert main([f"@{tmp_path / 'missing.txt'}"]) == EXIT_INPUT_ERROR
    assert "cannot read token file" in capsys.readouterr().err


def test_a_file_name_without_at_gets_a_hint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "token.jwt").write_text(LIVE, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert main(["token.jwt"]) == EXIT_INPUT_ERROR
    assert "token.jwt is a file; to read the token in it, use @token.jwt" in capsys.readouterr().err


def test_invisible_characters_removed_with_warning(capsys: pytest.CaptureFixture[str]) -> None:
    head, body, signature = LIVE.split(".")
    pasted = f"﻿{head}.{body[:10]}​{body[10:]}­.{signature}⁠"
    assert main(["--json", pasted]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["claims"]["sub"] == "alice"
    assert report["warnings"][0].startswith("removed 4 invisible characters")


def test_one_invisible_character_is_named_in_the_singular(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--json", f"{LIVE}​"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["warnings"][0].startswith(
        "removed 1 invisible character "
    )


def test_iana_time_zone(capsys: pytest.CaptureFixture[str]) -> None:
    token = make_token({"alg": "RS256"}, {"exp": 1_796_216_400})
    assert main(["--json", "--tz", "Europe/London", token]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["times"]["exp"]["iso"] == "2026-12-02T13:00:00+00:00"
    assert main(["--json", "--tz", "America/New_York", token]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["times"]["exp"]["iso"].endswith("-05:00")
    assert main(["--tz", "Mars/Olympus", token]) == EXIT_INPUT_ERROR
    assert "unknown time zone 'Mars/Olympus'" in capsys.readouterr().err


def test_get_is_known_to_take_a_value() -> None:
    from jwtscope.cli import normalize_argv

    assert normalize_argv(["--get", "sub", "eyJ.a.b"]) == ["decode", "--get", "sub", "eyJ.a.b"]


def test_entra_summary_through_the_command(capsys: pytest.CaptureFixture[str]) -> None:
    token = idp.compact(idp.entra_header(), idp.entra_v2_app(1_796_216_400))
    assert main([token]) == EXIT_OK
    out = capsys.readouterr().out
    assert f"Microsoft Entra ID v2.0, tenant {idp.TENANT}" in out
    assert "custom claim" in out


# ---- jwtd config init ----


def test_config_init_writes_a_private_commented_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "new" / "config.yaml"
    assert main(["config", "init", "--path", str(target)]) == EXIT_OK
    captured = capsys.readouterr()
    assert captured.out.strip() == str(target)
    assert "remove the #" in captured.err
    text = target.read_text(encoding="utf-8")
    assert yaml.safe_load(text) is None
    assert "#   timezone: utc" in text
    assert load_config(target, env={}) == load_config(env={})
    if os.name == "posix":
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
        assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700


def test_config_init_keeps_an_existing_file_unless_forced(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "config.yaml"
    target.write_text("output:\n  colour: never\n", encoding="utf-8")
    assert main(["config", "init", "--path", str(target)]) == EXIT_INPUT_ERROR
    assert "already exists; add --force to replace it" in capsys.readouterr().err
    assert "colour: never" in target.read_text(encoding="utf-8")
    assert main(["config", "init", "--path", str(target), "--force"]) == EXIT_OK
    assert "#   colour: auto" in target.read_text(encoding="utf-8")


def test_config_init_defaults_to_the_user_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "chosen.yaml"
    monkeypatch.setenv("JWTSCOPE_CONFIG", str(target))
    assert main(["config", "init"]) == EXIT_OK
    assert target.is_file()


def test_config_init_reports_an_unwritable_place(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    assert main(["config", "init", "--path", str(blocker / "config.yaml")]) == EXIT_INPUT_ERROR
    assert "cannot create the folder" in capsys.readouterr().err
    folder = tmp_path / "folder.yaml"
    folder.mkdir()
    assert main(["config", "init", "--path", str(folder), "--force"]) == EXIT_USAGE
    with pytest.raises(ConfigError, match="cannot write"):
        write_config_file(folder, force=True)


def test_zone_help_keeps_its_capitals(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["decode", "--help"]) == 0
    help_text = " ".join(capsys.readouterr().out.split())
    assert (
        "Use utc, local, an offset such as +02:00 or an IANA name such as Europe/London."
        in help_text
    )
