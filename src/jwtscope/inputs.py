"""Token sources: argument, standard input, hidden prompt and clipboard."""

import getpass
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping
from typing import Final, TextIO

from jwtscope.errors import TokenInputError

CLIPBOARD_COMMANDS: Final[Mapping[str, tuple[tuple[str, ...], ...]]] = {
    "darwin": (("pbpaste",),),
    "win32": (("powershell", "-NoProfile", "-Command", "Get-Clipboard"),),
    "other": (("wl-paste", "--no-newline"), ("xclip", "-selection", "clipboard", "-o")),
}
CLIPBOARD_TIMEOUT_SECONDS: Final = 5
PROMPT: Final = "Paste token, then press Enter (input hidden): "
_END_KEYS: Final = (b"\n", b"\r", b"\x04")
_INTERRUPT: Final = b"\x03"
_BACKSPACE: Final = (b"\x7f", b"\x08")


def read_clipboard(platform: str) -> str:
    """Return the clipboard text using the platform's clipboard command."""
    commands = CLIPBOARD_COMMANDS.get(platform, CLIPBOARD_COMMANDS["other"])
    for command in commands:
        executable = shutil.which(command[0])
        if executable is None:
            continue
        try:
            result = subprocess.run(  # noqa: S603 - fixed argument vector, no shell
                (executable, *command[1:]),
                shell=False,
                timeout=CLIPBOARD_TIMEOUT_SECONDS,
                capture_output=True,
                text=True,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            raise TokenInputError(f"clipboard command {command[0]} failed to run") from None
        if result.returncode != 0:
            raise TokenInputError(
                f"clipboard command {command[0]} exited with status {result.returncode}"
            )
        return result.stdout
    names = ", ".join(c[0] for c in commands)
    raise TokenInputError(f"no clipboard command is available (tried {names})")


def _read_raw_posix(fd: int, max_bytes: int) -> str:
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
            for value in chunk:
                byte = bytes([value])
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


def read_token(arg: str | None, *, clipboard: bool, stdin: TextIO, max_bytes: int) -> str:
    """Return raw token text from the first available source.

    Precedence: argument (other than ``-``), clipboard, standard input when ``-`` is
    given or input is piped, then the hidden terminal prompt.
    """
    if arg is not None and arg != "-":
        text = arg
    elif clipboard:
        text = read_clipboard(sys.platform)
    elif arg == "-" or not _isatty(stdin):
        text = stdin.read(max_bytes + 1)
    else:
        text = read_hidden_line(stdin.fileno(), max_bytes)
    if not text.strip():
        raise TokenInputError("no token was provided")
    return text
