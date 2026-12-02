"""Time zone names: ``utc``, ``local``, a fixed offset such as ``+02:00``, or an IANA name.

Kept apart from :mod:`jwtscope.report` so configuration can validate a zone without
importing the report code.
"""

import re
import zoneinfo
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from typing import Final

from jwtscope.errors import ConfigError

_OFFSET: Final = re.compile(r"^([+-])(\d{2}):(\d{2})$")
_IANA: Final = re.compile(r"^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)*$")
ZONE_HELP: Final = "use utc, local, an offset such as +02:00 or an IANA name such as Europe/London"


def _offset(value: str) -> tzinfo | None:
    match = _OFFSET.match(value)
    if match is None:
        return None
    sign, hours, minutes = match.groups()
    if int(hours) > 23 or int(minutes) > 59:
        return None
    delta = timedelta(hours=int(hours), minutes=int(minutes))
    return timezone(-delta if sign == "-" else delta)


def _iana(name: str) -> tzinfo | None:
    if not _IANA.match(name):
        return None
    try:
        return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        return None


def parse_timezone(name: str) -> tzinfo:
    """Return the tzinfo that ``name`` names, or raise :class:`ConfigError` explaining the forms."""
    text = name.strip()
    value = text.lower()
    if value in ("utc", "z", "+00:00"):
        return UTC
    if value == "local":
        local = datetime.now().astimezone().tzinfo
        return local if local is not None else UTC
    zone = _offset(value) or _iana(text)
    if zone is None:
        raise ConfigError(f"unknown time zone {name!r}; {ZONE_HELP}")
    return zone


def is_timezone(name: object) -> bool:
    """Return True when ``name`` is a time zone that :func:`parse_timezone` accepts."""
    if not isinstance(name, str):
        return False
    try:
        parse_timezone(name)
    except ConfigError:
        return False
    return True
