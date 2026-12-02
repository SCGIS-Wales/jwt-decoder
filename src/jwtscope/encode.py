"""Mint signed tokens. Needs the ``verify`` extra. Not exposed through MCP.

Supports every JWS algorithm PyJWT implements: HS256/384/512, RS256/384/512,
PS256/384/512, ES256, ES256K, ES384, ES512 and EdDSA (Ed25519 and Ed448).
Unsigned (``alg: none``) tokens can never be produced.
"""

import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from jwtscope.errors import KeyMaterialError, TokenInputError
from jwtscope.inputs import read_file_bounded
from jwtscope.verify import (
    KeyEntry,
    algorithms_for_key,
    check_hmac_length,
    entry_for_key,
    is_private_key,
    load_key_bytes,
    parse_jwks,
    read_limited,
    require_jwt,
)

_DURATION: Final = re.compile(r"^\s*(-?\d+)\s*(s|sec|m|min|h|d|w)?\s*$", re.IGNORECASE)
_UNIT_SECONDS: Final = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "d": 86400, "w": 604800}
RESERVED_HEADER: Final = ("alg",)


def parse_duration(text: str) -> int:
    """Parse ``90``, ``90s``, ``15m``, ``2h``, ``7d`` or ``1w`` into seconds."""
    match = _DURATION.match(text)
    if not match:
        raise TokenInputError(f"cannot read duration {text!r}; use for example 3600, 15m, 2h or 7d")
    value, unit = match.groups()
    return int(value) * _UNIT_SECONDS[(unit or "s").lower()]


def parse_assignment(text: str) -> tuple[str, Any]:
    """Split ``name=value``. The value is read as JSON when it parses, otherwise as text."""
    name, sep, value = text.partition("=")
    if not sep or not name:
        raise TokenInputError(f"expected NAME=VALUE, got {text!r}")
    try:
        return name, json.loads(value)
    except ValueError:
        return name, value


def load_payload(
    source: str | None, stdin_text: str | None = None, *, max_bytes: int = 65536
) -> dict[str, Any]:
    """Read a base claims object from JSON text, ``@file`` or ``-`` (standard input)."""
    if source is None:
        return {}
    if source == "-":
        text = stdin_text or ""
    elif source.startswith("@"):
        data = read_file_bounded(Path(source[1:]), max_bytes, "payload")
        text = data.decode("utf-8-sig", errors="replace")
    else:
        text = source
    try:
        value = json.loads(text)
    except ValueError:
        raise TokenInputError("payload is not valid JSON") from None
    if not isinstance(value, dict):
        raise TokenInputError("payload must be a JSON object")
    return value


def load_signing_key(path: Path, max_bytes: int, password: bytes | None = None) -> KeyEntry:
    """Load a private key from PEM, DER or a private JWK."""
    require_jwt()
    data = read_limited(path, max_bytes, "key")
    if data.lstrip().startswith(b"{"):
        entries = parse_jwks(data.decode("utf-8", errors="replace"), allow_private=True)
        if len(entries) != 1:
            raise KeyMaterialError("a signing key file must hold exactly one JWK")
        entry = entries[0]
        if entry["kty"] != "oct" and not is_private_key(entry["key"]):
            raise KeyMaterialError("signing needs a private key, but the JWK is public")
        return entry
    key = load_key_bytes(data, private=True, password=password)
    return entry_for_key(key)


def build_claims(
    base: Mapping[str, Any],
    assignments: Sequence[tuple[str, Any]],
    *,
    now: datetime,
    lifetime_seconds: int | None,
    not_before_seconds: int | None,
    issued_at: bool,
) -> dict[str, Any]:
    """Combine a base object, ``NAME=VALUE`` claims and generated time claims."""
    claims = dict(base)
    for name, value in assignments:
        claims[name] = value
    stamp = int(now.timestamp())
    if issued_at and "iat" not in claims:
        claims["iat"] = stamp
    if lifetime_seconds is not None and "exp" not in claims:
        claims["exp"] = stamp + lifetime_seconds
    if not_before_seconds is not None and "nbf" not in claims:
        claims["nbf"] = stamp + not_before_seconds
    return claims


def sign_token(
    claims: Mapping[str, Any],
    key: KeyEntry,
    alg: str,
    *,
    allowed_algorithms: Sequence[str],
    headers: Mapping[str, Any],
    enforce_minimum_key_length: bool,
) -> str:
    """Sign ``claims`` with ``key`` using ``alg``, after checking the pair is compatible."""
    jwt = require_jwt()
    if alg.lower() == "none":
        raise KeyMaterialError("unsigned tokens (alg none) cannot be produced")
    permitted = algorithms_for_key(key, allowed_algorithms)
    if alg not in permitted:
        raise KeyMaterialError(
            f"algorithm {alg} is not compatible with this key "
            f"(compatible and allowed: {', '.join(permitted) or 'none'})"
        )
    if enforce_minimum_key_length:
        check_hmac_length(key, alg)
    extra = {k: v for k, v in headers.items() if k not in RESERVED_HEADER}
    if key["kid"] is not None and "kid" not in extra:
        extra["kid"] = key["kid"]
    try:
        token: str = jwt.encode(dict(claims), key["key"], algorithm=alg, headers=extra or None)
    except (jwt.exceptions.PyJWTError, TypeError, ValueError) as exc:
        raise KeyMaterialError(f"signing failed: {type(exc).__name__}") from None
    return token
