"""Verification: the signature through :mod:`jwtscope.jws`, then the registered claims.

A failed check is data, not an exception. :func:`verify_token` returns a result with
``verified`` false, the reason, and the state of every check (``ok``,
``failed: <reason>`` or ``not checked``), so callers can still show the token.
Unusable or too weak keys still raise :class:`KeyMaterialError`.
"""

import json
import math
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Final, TypedDict

from jwtscope.claimspec import ClaimRequirement, parse_requirement
from jwtscope.config import Config
from jwtscope.errors import KeyMaterialError, VerificationError
from jwtscope.jws import SignatureMatch, verify_signature
from jwtscope.keys import KeyEntry, select_keys
from jwtscope.profiles import Profile, issuers_for_tenant, tenant_id
from jwtscope.report import NOT_CHECKED, OK, VerifyResult
from jwtscope.tokens import loads_json

__all__ = ["NOT_CHECKED", "OK", "ClaimRequirement", "parse_requirement"]

CHECK_NAMES: Final = ("signature", "exp", "nbf", "iat", "aud", "iss")
FAILED: Final = "failed: "
MILLISECONDS_FROM: Final = 100_000_000_000
OUT_OF_RANGE_FROM: Final = MILLISECONDS_FROM * 1000


class VerifyOptions(TypedDict):
    allowed_algorithms: list[str]
    audiences: list[str]
    issuers: list[str]
    leeway_seconds: int
    require_exp: bool
    ignore_exp: bool
    enforce_minimum_key_length: bool
    required_claims: list[ClaimRequirement]


def checked_leeway(seconds: int) -> int:
    """``seconds`` when it is a usable clock skew allowance; KeyMaterialError otherwise."""
    if seconds < 0:
        raise KeyMaterialError("leeway must be zero or more seconds")
    return seconds


def options_from_config(
    cfg: Config,
    *,
    algorithms: Iterable[str] = (),
    audiences: Iterable[str] = (),
    issuers: Iterable[str] = (),
    leeway_seconds: int | None = None,
    ignore_exp: bool = False,
    required_claims: Iterable[ClaimRequirement] = (),
) -> VerifyOptions:
    """Combine the configuration with per call choices. ``algorithms`` narrows the allow list."""
    vcfg = cfg["verify"]
    wanted = set(algorithms)
    allowed = [a for a in vcfg["allowed_algorithms"] if not wanted or a in wanted]
    if not allowed:
        raise KeyMaterialError("none of the requested algorithms is in verify.allowed_algorithms")
    leeway = checked_leeway(vcfg["leeway_seconds"] if leeway_seconds is None else leeway_seconds)
    return VerifyOptions(
        allowed_algorithms=allowed,
        audiences=list(dict.fromkeys(audiences)),
        issuers=list(dict.fromkeys(issuers)),
        leeway_seconds=leeway,
        require_exp=vcfg["require_exp"],
        ignore_exp=ignore_exp,
        enforce_minimum_key_length=vcfg["enforce_minimum_key_length"],
        required_claims=list(required_claims),
    )


def tenant_issuers(tenants: Iterable[str], profiles: Sequence[Profile]) -> list[str]:
    """Every issuer the profiles name for each tenant ID (``--tenant``): v1.0, v2.0 and
    the national clouds. Raises ValueError for anything that is not a tenant ID."""
    found = [issuer for t in tenants for issuer in issuers_for_tenant(profiles, tenant_id(t))]
    return list(dict.fromkeys(found))


def claim_requirements(
    cfg: Config, specs: Iterable[str] = (), expected: Mapping[str, Any] | None = None
) -> list[ClaimRequirement]:
    """The configured requirements (``verify.required_claims``), then ``specs`` in the
    ``NAME``, ``NAME=TEXT`` or ``NAME:=JSON`` form, then ``expected`` values compared as JSON.
    Raises :class:`jwtscope.errors.ConfigError` for a requirement that does not parse."""
    found = [parse_requirement(spec) for spec in (*cfg["verify"]["required_claims"], *specs)]
    found.extend(
        ClaimRequirement(name=name, mode="json", value=value)
        for name, value in (expected or {}).items()
    )
    return found


def _is_number(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    return isinstance(value, int) or math.isfinite(value)


def _iso(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, UTC).isoformat()


def _time(claims: Mapping[str, Any], name: str) -> tuple[float | None, str | None]:
    """Return a time claim in seconds, or the reason it cannot be used."""
    value = claims[name]
    if not _is_number(value):
        return None, f"{name} is not a number"
    if abs(value) >= OUT_OF_RANGE_FROM:
        return None, f"{name} is out of range for a date"
    if abs(value) >= MILLISECONDS_FROM:
        return None, f"{name} is {value}, which looks like milliseconds; JWT times are seconds"
    return float(value), None


def _check_exp(claims: Mapping[str, Any], options: VerifyOptions, now: float) -> str:
    if options["ignore_exp"]:
        return NOT_CHECKED
    if "exp" not in claims:
        return FAILED + "required claim exp is missing" if options["require_exp"] else NOT_CHECKED
    value, problem = _time(claims, "exp")
    if value is None:
        return FAILED + str(problem)
    if now >= value + options["leeway_seconds"]:
        return FAILED + f"token expired at {_iso(value)}"
    return OK


def _check_nbf(claims: Mapping[str, Any], options: VerifyOptions, now: float) -> str:
    if "nbf" not in claims:
        return NOT_CHECKED
    value, problem = _time(claims, "nbf")
    if value is None:
        return FAILED + str(problem)
    if value > now + options["leeway_seconds"]:
        return FAILED + f"token not yet valid; valid from {_iso(value)}"
    return OK


def _check_iat(claims: Mapping[str, Any], options: VerifyOptions, now: float) -> str:
    if "iat" not in claims:
        return NOT_CHECKED
    value, problem = _time(claims, "iat")
    if value is None:
        return FAILED + str(problem)
    if value > now + options["leeway_seconds"]:
        return FAILED + f"token was issued in the future, at {_iso(value)}"
    return OK


def _quoted(values: Sequence[str]) -> str:
    return " or ".join(repr(v) for v in values)


def _check_aud(claims: Mapping[str, Any], options: VerifyOptions) -> str:
    expected = options["audiences"]
    if not expected:
        return NOT_CHECKED
    if "aud" not in claims:
        return FAILED + "required claim aud is missing"
    raw = claims["aud"]
    values = [raw] if isinstance(raw, str) else raw if isinstance(raw, list) else None
    if not values or not all(isinstance(v, str) for v in values):
        return FAILED + "aud is not text or a list of text"
    if set(values) & set(expected):
        return OK
    return FAILED + (
        f"audience mismatch: token is for {_quoted(values)}, expected {_quoted(expected)}"
    )


def _check_iss(claims: Mapping[str, Any], options: VerifyOptions) -> str:
    expected = options["issuers"]
    if not expected:
        return NOT_CHECKED
    if "iss" not in claims:
        return FAILED + "required claim iss is missing"
    issuer = claims["iss"]
    if not isinstance(issuer, str):
        return FAILED + "iss is not text"
    if issuer in expected:
        return OK
    near = [e for e in expected if e.rstrip("/") == issuer.rstrip("/")]
    if near:
        return FAILED + (
            f"issuer differs only by a trailing slash: token has {issuer!r}, expected {near[0]!r}"
        )
    return FAILED + f"issuer mismatch: token has {issuer!r}, expected {_quoted(expected)}"


def _contains(value: Any, text: str) -> bool:
    if isinstance(value, list):
        return text in value or any(isinstance(v, str) and v == text for v in value)
    if isinstance(value, str):
        return value == text or text in value.split()
    return False


def same_json(left: Any, right: Any) -> bool:
    """Equal as JSON values, at every depth: ``true`` is not ``1``, but ``1`` and ``1.0`` are
    the same number."""
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if isinstance(left, int | float) and isinstance(right, int | float):
        return left == right
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(map(same_json, left, right))
    if isinstance(left, dict) and isinstance(right, dict):
        return left.keys() == right.keys() and all(same_json(left[k], right[k]) for k in left)
    return type(left) is type(right) and bool(left == right)


def _check_requirement(claims: Mapping[str, Any], requirement: ClaimRequirement) -> str:
    name = requirement["name"]
    if name not in claims:
        return FAILED + f"claim {name} is missing"
    value = claims[name]
    mode = requirement["mode"]
    if mode == "present":
        return OK
    if mode == "equals":
        text = str(requirement["value"])
        return OK if _contains(value, text) else FAILED + f"claim {name} does not contain {text!r}"
    expected = requirement["value"]
    if same_json(value, expected):
        return OK
    shown = json.dumps(expected, ensure_ascii=False)
    return FAILED + f"claim {name} is not {shown}"


def validate_claims(
    claims: Mapping[str, Any] | None, options: VerifyOptions, now: datetime
) -> dict[str, str]:
    """Check the registered claims and required claims of a verified token."""
    body: Mapping[str, Any] = claims or {}
    stamp = now.timestamp()
    checks = {
        "exp": _check_exp(body, options, stamp),
        "nbf": _check_nbf(body, options, stamp),
        "iat": _check_iat(body, options, stamp),
        "aud": _check_aud(body, options),
        "iss": _check_iss(body, options),
    }
    for requirement in options["required_claims"]:
        key = f"claim {requirement['name']}"
        if checks.get(key, OK) == OK:  # a claim with several requirements keeps its first failure
            checks[key] = _check_requirement(body, requirement)
    return checks


def _claims_of(payload: bytes) -> dict[str, Any] | None:
    try:
        value = loads_json(payload)
    except ValueError:  # includes UnicodeDecodeError and nesting too deep
        return None
    return value if isinstance(value, dict) else None


def failed_result(reason: str) -> VerifyResult:
    """A result for a token whose signature could not be verified, with nothing else checked."""
    checks = dict.fromkeys(CHECK_NAMES, NOT_CHECKED)
    checks["signature"] = FAILED + reason
    return VerifyResult(verified=False, detail=reason, checks=checks, alg=None, kid=None)


def _key_detail(match: SignatureMatch) -> str:
    key = match["key"]
    if key["kid"] is not None:
        return f"{match['alg']}, kid {key['kid']}"
    if key["x5t"] is not None:
        return f"{match['alg']}, x5t {key['x5t']}"
    return match["alg"]


def verify_token(
    token: str,
    keys: Sequence[KeyEntry],
    options: VerifyOptions,
    now: datetime,
    *,
    header: Mapping[str, Any],
    max_bytes: int,
) -> VerifyResult:
    """Verify the signature with the matching key, then the claims it protects."""
    try:
        candidates = select_keys(keys, header)
        match = verify_signature(
            token,
            candidates,
            alg=header.get("alg"),
            allowed=options["allowed_algorithms"],
            max_bytes=max_bytes,
            enforce_minimum=options["enforce_minimum_key_length"],
        )
    except VerificationError as exc:
        return failed_result(str(exc))
    checks = dict.fromkeys(CHECK_NAMES, NOT_CHECKED)
    checks["signature"] = OK
    checks.update(validate_claims(_claims_of(match["payload"]), options, now))
    failures = [value.removeprefix(FAILED) for value in checks.values() if value.startswith(FAILED)]
    return VerifyResult(
        verified=not failures,
        detail=failures[0] if failures else _key_detail(match),
        checks=checks,
        alg=match["alg"],
        kid=match["key"]["kid"],
    )
