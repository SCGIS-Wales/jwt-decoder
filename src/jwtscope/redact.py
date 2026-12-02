"""Remove tokens and long encoded values from text before it is shown or logged.

Error messages can quote what a user typed, and what a user types is often a token.
Every message that leaves the program passes through :func:`redact`.
"""

import base64
import binascii
import re
from typing import Final

REDACTED: Final = "<token redacted>"
MIN_RUN: Final = 100

_SEGMENT: Final = r"[A-Za-z0-9_-]"
_COMPACT: Final = re.compile(rf"{_SEGMENT}+(?:\.{_SEGMENT}*){{2,4}}")
_LONG_RUN: Final = re.compile(rf"[A-Za-z0-9_\-+/]{{{MIN_RUN},}}={{0,2}}")


def _is_jose_header(segment: str) -> bool:
    """Return True when ``segment`` is base64url for text that starts with ``{``."""
    try:
        decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (binascii.Error, ValueError):
        return False
    return decoded.lstrip().startswith(b"{")


def _compact(match: re.Match[str]) -> str:
    text = match.group(0)
    return REDACTED if _is_jose_header(text.split(".", 1)[0]) else text


def redact(text: str) -> str:
    """Replace compact JWS and JWE tokens and long base64 runs with a placeholder."""
    return _LONG_RUN.sub(REDACTED, _COMPACT.sub(_compact, text))
