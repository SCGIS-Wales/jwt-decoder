"""Time analysis, token state and report building. Pure: never reads the clock."""

import re
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from typing import Any, Final, Literal, TypedDict, TypeGuard

from jwtscope.config import Config
from jwtscope.errors import ConfigError
from jwtscope.tokens import ParsedToken

SCHEMA_VERSION: Final = 1

_OFFSET: Final = re.compile(r"^([+-])(\d{2}):(\d{2})$")
_UNITS: Final = (("d", 86400), ("h", 3600), ("min", 60), ("s", 1))

State = Literal["active", "expired", "not_yet_valid", "no_expiry", "unknown"]
SignatureState = Literal["not_checked", "verified", "failed"]


class TimeInfo(TypedDict):
    epoch: int | float
    iso: str | None
    relative: str | None


class TokenStatus(TypedDict):
    state: State
    seconds_to_expiry: int | None


class SignatureInfo(TypedDict):
    present: bool
    state: SignatureState
    verified: bool
    detail: str
    checks: dict[str, str]


class VerifyResult(TypedDict):
    """The outcome of a verification: ``detail`` names the key or the reason it failed."""

    verified: bool
    detail: str
    checks: dict[str, str]


class AlgorithmInfo(TypedDict):
    alg: str | None
    enc: str | None
    description: str | None


class Report(TypedDict):
    schema_version: int
    kind: str
    header: dict[str, Any]
    algorithm: AlgorithmInfo
    claims: dict[str, Any] | None
    payload_text: str | None
    times: dict[str, TimeInfo]
    status: TokenStatus
    signature: SignatureInfo
    warnings: list[str]


def parse_timezone(name: str) -> tzinfo:
    """Return a tzinfo for ``utc``, ``local``, ``+HH:MM`` or ``-HH:MM``."""
    value = name.strip().lower()
    if value in ("utc", "z", "+00:00"):
        return UTC
    if value == "local":
        local = datetime.now().astimezone().tzinfo
        return local if local is not None else UTC
    match = _OFFSET.match(value)
    if match:
        sign, hours, minutes = match.groups()
        if int(hours) <= 23 and int(minutes) <= 59:
            delta = timedelta(hours=int(hours), minutes=int(minutes))
            return timezone(-delta if sign == "-" else delta)
    raise ConfigError(f"unknown time zone {name!r}; use utc, local or an offset such as +02:00")


def humanize_delta(seconds: int) -> str:
    """Describe a duration with its two largest units, for example ``3 h 12 min``."""
    remaining = abs(int(seconds))
    if remaining == 0:
        return "0 s"
    parts: list[str] = []
    for unit, size in _UNITS:
        count, remaining = divmod(remaining, size)
        if count:
            parts.append(f"{count} {unit}")
        if len(parts) == 2 or (parts and remaining == 0):
            break
    return " ".join(parts[:2])


def _relative(delta: int) -> str:
    if delta == 0:
        return "now"
    return f"in {humanize_delta(delta)}" if delta > 0 else f"{humanize_delta(delta)} ago"


def describe_time(value: int | float, now: datetime, tz: tzinfo) -> TimeInfo | None:
    """Return the absolute and relative form of an epoch value, or None when out of range."""
    try:
        moment = datetime.fromtimestamp(value, tz=tz)
    except (OverflowError, OSError, ValueError):
        return None
    delta = int(value - now.timestamp())
    return TimeInfo(epoch=value, iso=moment.isoformat(), relative=_relative(delta))


def _is_number(value: object) -> TypeGuard[int | float]:
    return isinstance(value, int | float) and not isinstance(value, bool)


def analyse_times(
    claims: Mapping[str, Any], names: list[str], now: datetime, tz: tzinfo
) -> tuple[dict[str, TimeInfo], list[str]]:
    """Describe each configured time claim present in ``claims``."""
    times: dict[str, TimeInfo] = {}
    warnings: list[str] = []
    for name in names:
        if name not in claims:
            continue
        value = claims[name]
        if not _is_number(value):
            warnings.append(f"{name} is not a number ({type(value).__name__}); it cannot be dated")
            continue
        info = describe_time(value, now, tz)
        if info is None:
            warnings.append(
                f"{name} is out of range for a date; it may be in milliseconds instead of seconds"
            )
            times[name] = TimeInfo(epoch=value, iso=None, relative=None)
            continue
        times[name] = info
    return times, warnings


def token_status(claims: Mapping[str, Any] | None, now: datetime) -> tuple[TokenStatus, list[str]]:
    """Work out whether a token is active, expired, not yet valid or without expiry."""
    if claims is None:
        return TokenStatus(state="unknown", seconds_to_expiry=None), []
    stamp = now.timestamp()
    nbf, exp = claims.get("nbf"), claims.get("exp")
    seconds = int(exp - stamp) if _is_number(exp) else None
    if _is_number(nbf) and nbf > stamp:
        return TokenStatus(state="not_yet_valid", seconds_to_expiry=seconds), []
    if seconds is not None:
        state: State = "expired" if seconds <= 0 else "active"
        return TokenStatus(state=state, seconds_to_expiry=seconds), []
    if "exp" in claims:
        return TokenStatus(state="unknown", seconds_to_expiry=None), []
    warning = "token has no exp claim; it never expires on its own"
    return TokenStatus(state="no_expiry", seconds_to_expiry=None), [warning]


def describe_algorithm(
    header: Mapping[str, Any], kind: str, glossary: Mapping[str, Mapping[str, str]]
) -> tuple[AlgorithmInfo, list[str]]:
    """Name the algorithm in ``header`` and warn when it is not a registered JOSE algorithm."""
    alg = header.get("alg")
    enc = header.get("enc")
    alg_text = alg if isinstance(alg, str) else None
    enc_text = enc if isinstance(enc, str) else None
    warnings: list[str] = []
    if kind == "jwe":
        alg_desc = glossary.get("jwe_alg", {}).get(alg_text or "")
        enc_desc = glossary.get("jwe_enc", {}).get(enc_text or "")
        parts = [d for d in (alg_desc, enc_desc) if d]
        description = "; ".join(parts) if parts else None
        if alg_text and not alg_desc:
            warnings.append(f"key management algorithm {alg_text!r} is not a registered JWE alg")
        if enc_text and not enc_desc:
            warnings.append(f"content encryption {enc_text!r} is not a registered JWE enc")
    else:
        description = glossary.get("jws", {}).get(alg_text or "")
        if alg_text and not description:
            warnings.append(f"algorithm {alg_text!r} is not a registered JWS algorithm")
    return AlgorithmInfo(alg=alg_text, enc=enc_text, description=description), warnings


def build_report(
    parsed: ParsedToken,
    cfg: Config,
    now: datetime,
    tz: tzinfo,
    algorithms: Mapping[str, Mapping[str, str]] | None = None,
) -> Report:
    """Build the report for a parsed token at the instant ``now``."""
    claims = parsed["payload"]
    warnings = list(parsed["warnings"])
    algorithm, alg_warnings = describe_algorithm(parsed["header"], parsed["kind"], algorithms or {})
    warnings.extend(alg_warnings)
    times: dict[str, TimeInfo] = {}
    if claims is not None:
        times, time_warnings = analyse_times(claims, cfg["time_claims"], now, tz)
        warnings.extend(time_warnings)
    status, status_warnings = token_status(claims, now)
    warnings.extend(status_warnings)
    return Report(
        schema_version=SCHEMA_VERSION,
        kind=parsed["kind"],
        header=parsed["header"],
        algorithm=algorithm,
        claims=claims,
        payload_text=parsed["payload_text"],
        times=times,
        status=status,
        signature=SignatureInfo(
            present=parsed["signature_present"],
            state="not_checked",
            verified=False,
            detail="not checked",
            checks={},
        ),
        warnings=warnings,
    )


def apply_verification(report: Report, result: VerifyResult) -> Report:
    """Return a copy of ``report`` that carries the outcome of a verification."""
    signature = SignatureInfo(
        present=report["signature"]["present"],
        state="verified" if result["verified"] else "failed",
        verified=result["verified"],
        detail=result["detail"],
        checks=dict(result["checks"]),
    )
    return {**report, "signature": signature}
