"""Token sources: argument, standard input, hidden prompt and clipboard."""

import getpass
import os
import shutil
import subprocess
import sys
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import IO, Final, TextIO, cast

from jwtscope.errors import JwtScopeError, TokenInputError

CLIPBOARD_COMMANDS: Final[Mapping[str, tuple[tuple[str, ...], ...]]] = {
    "darwin": (("pbpaste",),),
    "win32": (("powershell", "-NoProfile", "-Command", "Get-Clipboard"),),
    "other": (("wl-paste", "--no-newline"), ("xclip", "-selection", "clipboard", "-o")),
}
CLIPBOARD_TIMEOUT_SECONDS: Final = 5
PROMPT: Final = "Paste token, then press Enter (input hidden): "
_END_KEYS: Final = (b"\n", b"\r", b"\x04")
_LINE_ENDS: Final = (b"\n", b"\r")
PASTE_WINDOW_SECONDS: Final = 0.05
FILE_PREFIX: Final = "@"
_INTERRUPT: Final = b"\x03"
_BACKSPACE: Final = (b"\x7f", b"\x08")


def read_file_bounded(
    path: Path, max_bytes: int, what: str, error: type[JwtScopeError] = TokenInputError
) -> bytes:
    """Read ``path`` but refuse more than ``max_bytes``, whatever kind of file it is.

    Pipes and devices report a size of zero, so the limit is enforced on what is read,
    never on what the file system says.
    """
    try:
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise error(f"cannot read {what} file {path}: {reason}") from None
    if len(data) > max_bytes:
        raise error(f"{what} file {path} is above the configured limit of {max_bytes} bytes")
    return data


def read_stream_bounded(stream: TextIO, max_chars: int, what: str) -> str:
    """Read a text stream to its end, refusing more than ``max_chars`` characters."""
    text = stream.read(max_chars + 1)
    if len(text) > max_chars:
        raise TokenInputError(f"{what} is above the configured limit of {max_chars} characters")
    return text


def run_bounded(argv: Sequence[str], max_bytes: int, timeout: float) -> tuple[int | None, bytes]:
    """Run ``argv`` without a shell; return its exit status and at most ``max_bytes + 1`` bytes.

    A command that prints more than that is stopped, and one that outlives ``timeout``
    seconds is stopped with :class:`subprocess.TimeoutExpired`.
    """
    process = subprocess.Popen(  # noqa: S603 - fixed argument vector, no shell
        list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
    )
    stdout = cast(IO[bytes], process.stdout)
    received: list[bytes] = []
    reader = threading.Thread(
        target=lambda: received.append(stdout.read(max_bytes + 1)), daemon=True
    )
    reader.start()
    reader.join(timeout)
    timed_out = reader.is_alive()
    if timed_out or (received and len(received[0]) > max_bytes):
        process.kill()
    reader.join(timeout)
    try:
        status: int | None = process.wait(timeout)
    except subprocess.TimeoutExpired:
        status = None
    stdout.close()
    if timed_out:
        raise subprocess.TimeoutExpired(list(argv), timeout)
    return status, received[0] if received else b""


def read_clipboard(platform: str, max_bytes: int) -> str:
    """Return the clipboard text using the platform's clipboard command."""
    commands = CLIPBOARD_COMMANDS.get(platform, CLIPBOARD_COMMANDS["other"])
    for command in commands:
        executable = shutil.which(command[0])
        if executable is None:
            continue
        try:
            status, data = run_bounded(
                (executable, *command[1:]), max_bytes, CLIPBOARD_TIMEOUT_SECONDS
            )
        except (OSError, subprocess.SubprocessError):
            raise TokenInputError(f"clipboard command {command[0]} failed to run") from None
        if len(data) > max_bytes:
            raise TokenInputError(
                f"clipboard content is above the configured limit of {max_bytes} bytes"
            )
        if status != 0:
            raise TokenInputError(f"clipboard command {command[0]} exited with status {status}")
        return data.decode("utf-8", errors="replace")
    names = ", ".join(c[0] for c in commands)
    raise TokenInputError(f"no clipboard command is available (tried {names})")


def _pending(fd: int, timeout: float) -> bool:
    """True when more input arrives on ``fd`` within ``timeout`` seconds."""
    import select

    readable, _, _ = select.select([fd], [], [], timeout)
    return bool(readable)


def _read_raw_posix(fd: int, max_bytes: int) -> str:
    """Read a line without echo. A line break followed at once by more input is part of a
    paste (a token wrapped across lines), so reading goes on until the input pauses."""
    import termios

    old = termios.tcgetattr(fd)
    new = termios.tcgetattr(fd)
    new[3] &= ~(termios.ICANON | termios.ECHO | termios.ISIG)
    new[6][termios.VMIN] = 1
    new[6][termios.VTIME] = 0
    buffer = bytearray()
    try:
        termios.tcsetattr(fd, termios.TCSAFLUSH, new)
        done = False
        while not done:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            for index, value in enumerate(chunk):
                byte = bytes([value])
                if byte in _LINE_ENDS and (
                    index + 1 < len(chunk) or _pending(fd, PASTE_WINDOW_SECONDS)
                ):
                    continue
                if byte in _END_KEYS:
                    done = True
                    break
                if byte == _INTERRUPT:
                    raise KeyboardInterrupt
                if byte in _BACKSPACE:
                    if buffer:
                        buffer.pop()
                    continue
                buffer.append(value)
            if len(buffer) > max_bytes:
                raise TokenInputError(f"input exceeds the configured limit of {max_bytes} bytes")
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, old)
    return buffer.decode("utf-8", errors="replace")


def read_hidden_line(fd: int, max_bytes: int) -> str:
    """Read one line from the terminal without echo and without the canonical line limit."""
    sys.stderr.write(PROMPT)
    sys.stderr.flush()
    if sys.platform == "win32":  # pragma: no cover - exercised on Windows only
        text = getpass.getpass(prompt="")
    else:
        text = _read_raw_posix(fd, max_bytes)
        sys.stderr.write("\n")
    sys.stderr.write(f"Read {len(text)} characters.\n")
    sys.stderr.flush()
    return text


def _isatty(stream: TextIO) -> bool:
    try:
        return stream.isatty()
    except (AttributeError, ValueError):
        return False


def _names_a_file(arg: str) -> bool:
    """True when ``arg`` is the name of an existing file rather than a token."""
    if len(arg) > 4096:
        return False
    try:
        return Path(arg).is_file()
    except (OSError, ValueError):
        return False


def read_token_file(arg: str, max_bytes: int) -> str:
    """Read the token in the file named by ``@FILE``."""
    data = read_file_bounded(Path(arg[len(FILE_PREFIX) :]), max_bytes, "token")
    return data.decode("utf-8-sig", errors="replace")


def read_token(arg: str | None, *, clipboard: bool, stdin: TextIO, max_bytes: int) -> str:
    """Return raw token text from the first available source.

    Precedence: argument (other than ``-``; ``@FILE`` reads a file), clipboard, standard
    input when ``-`` is given or input is piped, then the hidden terminal prompt.
    """
    if arg is not None and arg.startswith(FILE_PREFIX) and len(arg) > len(FILE_PREFIX):
        text = read_token_file(arg, max_bytes)
    elif arg is not None and arg != "-":
        if _names_a_file(arg):
            raise TokenInputError(f"{arg} is a file; to read the token in it, use @{arg}")
        text = arg
    elif clipboard:
        text = read_clipboard(sys.platform, max_bytes)
    elif arg == "-" or not _isatty(stdin):
        text = read_stream_bounded(stdin, max_bytes, "standard input")
    else:
        text = read_hidden_line(stdin.fileno(), max_bytes)
    if not text.strip():
        raise TokenInputError("no token was provided")
    return text
