import io
import subprocess
import sys
from pathlib import Path

import pytest

from jwtscope.errors import KeyMaterialError, TokenInputError
from jwtscope.inputs import (
    read_clipboard,
    read_file_bounded,
    read_stream_bounded,
    read_token,
    run_bounded,
)

from .conftest import fake_subprocess, run_in_pty


class FakeTty(io.StringIO):
    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        return 0


def test_argument_wins_over_piped_input() -> None:
    assert read_token("abc", clipboard=False, stdin=io.StringIO("xyz"), max_bytes=100) == "abc"


def test_dash_reads_every_line_of_standard_input() -> None:
    stdin = io.StringIO("aaa\nbbb\n")
    assert read_token("-", clipboard=False, stdin=stdin, max_bytes=100) == "aaa\nbbb\n"


def test_piped_input_is_read_without_dash() -> None:
    assert read_token(None, clipboard=False, stdin=io.StringIO("tok"), max_bytes=100) == "tok"


def test_empty_input_is_reported() -> None:
    with pytest.raises(TokenInputError, match="no token"):
        read_token(None, clipboard=False, stdin=io.StringIO(""), max_bytes=100)


def test_clipboard_flag_reads_the_clipboard(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("jwtscope.inputs.read_clipboard", lambda platform, limit: "clip")
    assert read_token(None, clipboard=True, stdin=io.StringIO("x"), max_bytes=100) == "clip"


def test_terminal_uses_the_hidden_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("jwtscope.inputs.read_hidden_line", lambda fd, n: "typed")
    assert read_token(None, clipboard=False, stdin=FakeTty(), max_bytes=100) == "typed"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminals only")
def test_hidden_prompt_accepts_input_longer_than_the_terminal_line_limit() -> None:
    received, echoed = run_in_pty(
        "from jwtscope.inputs import read_hidden_line; import sys; "
        "sys.stderr.write('GOT=%d' % len(read_hidden_line(0, 65536)))",
        send=b"e" * 6000 + b"\n",
    )
    assert "GOT=6000" in received
    assert b"e" * 50 not in echoed
    assert "Read 6000 characters." in received


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminals only")
def test_hidden_prompt_handles_backspace_and_limit() -> None:
    received, _ = run_in_pty(
        "from jwtscope.inputs import read_hidden_line; import sys; "
        "sys.stderr.write('GOT=%s' % read_hidden_line(0, 65536))",
        send=b"abx\x7fc\r",
    )
    assert "GOT=abc" in received
    received, _ = run_in_pty(
        "from jwtscope.inputs import read_hidden_line\n"
        "try:\n    read_hidden_line(0, 10)\nexcept Exception as e:\n    print('ERR', e)",
        send=b"x" * 50 + b"\n",
    )
    assert "ERR input exceeds" in received


def test_clipboard_uses_pbpaste_on_macos(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_subprocess(monkeypatch, available={"pbpaste"}, stdout="tok\n")
    assert read_clipboard("darwin", 100) == "tok\n"
    assert calls == [("pbpaste",)]


def test_clipboard_uses_powershell_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_subprocess(monkeypatch, available={"powershell"}, stdout="tok")
    assert read_clipboard("win32", 100) == "tok"
    assert calls[0][-1] == "Get-Clipboard"


def test_clipboard_falls_back_to_xclip(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = fake_subprocess(monkeypatch, available={"xclip"}, stdout="tok")
    assert read_clipboard("linux", 100) == "tok"
    assert calls[0][0] == "xclip"


def test_clipboard_unavailable_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_subprocess(monkeypatch, available=set(), stdout="")
    with pytest.raises(TokenInputError, match="clipboard"):
        read_clipboard("linux", 100)


def test_clipboard_failure_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_subprocess(monkeypatch, available={"pbpaste"}, stdout="", returncode=1)
    with pytest.raises(TokenInputError, match="clipboard command pbpaste exited"):
        read_clipboard("darwin", 100)


def test_clipboard_timeout_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_subprocess(
        monkeypatch,
        available={"pbpaste"},
        stdout="",
        error=subprocess.TimeoutExpired("pbpaste", 5),
    )
    with pytest.raises(TokenInputError, match="failed to run"):
        read_clipboard("darwin", 100)


def test_clipboard_above_the_limit_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_subprocess(monkeypatch, available={"pbpaste"}, stdout="x" * 500, returncode=-9)
    with pytest.raises(TokenInputError, match="clipboard content is above the configured limit"):
        read_clipboard("darwin", 100)


def test_piped_input_above_the_limit_is_refused_not_truncated() -> None:
    with pytest.raises(TokenInputError, match="standard input is above the configured limit"):
        read_token(None, clipboard=False, stdin=io.StringIO("x" * 101), max_bytes=100)
    assert read_token("-", clipboard=False, stdin=io.StringIO("y" * 100), max_bytes=100)


def test_read_stream_bounded() -> None:
    assert read_stream_bounded(io.StringIO("abc"), 3, "input") == "abc"
    with pytest.raises(TokenInputError, match="input is above the configured limit of 2"):
        read_stream_bounded(io.StringIO("abc"), 2, "input")


def test_read_file_bounded(tmp_path: Path) -> None:
    path = tmp_path / "f"
    path.write_bytes(b"12345")
    assert read_file_bounded(path, 5, "key") == b"12345"
    with pytest.raises(TokenInputError, match=r"key file .* is above the configured limit of 4"):
        read_file_bounded(path, 4, "key")
    with pytest.raises(KeyMaterialError, match="cannot read key file"):
        read_file_bounded(tmp_path / "missing", 4, "key", KeyMaterialError)
    with pytest.raises(KeyMaterialError, match="cannot read key file"):
        read_file_bounded(tmp_path, 4, "key", KeyMaterialError)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX devices only")
def test_devices_cannot_bypass_the_limit() -> None:
    with pytest.raises(KeyMaterialError, match="above the configured limit of 1024"):
        read_file_bounded(Path("/dev/zero"), 1024, "secret", KeyMaterialError)


def _python(code: str) -> tuple[str, ...]:
    return (sys.executable, "-I", "-c", code)


def test_run_bounded_returns_status_and_output() -> None:
    assert run_bounded(_python("print('tok', end='')"), 100, 30) == (0, b"tok")
    status, data = run_bounded(_python("import sys; sys.exit(3)"), 100, 30)
    assert (status, data) == (3, b"")


def test_run_bounded_stops_a_command_that_prints_too_much() -> None:
    status, data = run_bounded(
        _python("import sys\nwhile True: sys.stdout.write('x' * 4096)"), 10, 30
    )
    assert len(data) == 11
    assert status != 0


def test_run_bounded_stops_a_command_that_hangs() -> None:
    with pytest.raises(subprocess.TimeoutExpired):
        run_bounded(_python("import time; time.sleep(30)"), 10, 0.5)


def _type_into_pty(send: bytes, max_bytes: int = 65536) -> str:
    import os
    import pty
    import threading
    import time

    from jwtscope.inputs import read_hidden_line

    master, slave = pty.openpty()

    def typist() -> None:
        time.sleep(0.3)
        os.write(master, send)

    thread = threading.Thread(target=typist)
    thread.start()
    try:
        return read_hidden_line(slave, max_bytes)
    finally:
        thread.join()
        os.close(master)
        os.close(slave)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminals only")
def test_raw_reader_in_process(capsys: pytest.CaptureFixture[str]) -> None:
    assert _type_into_pty(b"ab\x08x\x7fcd\n") == "acd"
    assert "Read 3 characters." in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminals only")
def test_raw_reader_interrupt_and_limit() -> None:
    with pytest.raises(KeyboardInterrupt):
        _type_into_pty(b"ab\x03")
    with pytest.raises(TokenInputError, match="limit"):
        _type_into_pty(b"x" * 40, max_bytes=10)


@pytest.mark.parametrize("stream", [object(), io.StringIO()])
def test_isatty_tolerates_odd_streams(stream: object) -> None:
    from jwtscope.inputs import _isatty

    assert _isatty(stream) is False  # type: ignore[arg-type]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminals only")
def test_raw_reader_rejoins_a_pasted_token_that_wraps_across_lines() -> None:
    assert _type_into_pty(b"eyJh\nbGci\r\nOi\n") == "eyJhbGciOi"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX terminals only")
def test_raw_reader_ignores_backspace_on_an_empty_line() -> None:
    assert _type_into_pty(b"\x7f\x08ab\n") == "ab"


def test_names_a_file_tolerates_names_the_system_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    from jwtscope.inputs import _names_a_file

    def refuse(self: Path) -> bool:
        raise OSError(36, "File name too long")

    monkeypatch.setattr(Path, "is_file", refuse)
    assert _names_a_file("x" * 300) is False
    assert _names_a_file("x" * 5000) is False
