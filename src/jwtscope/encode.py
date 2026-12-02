"""Mint signed, and optionally encrypted, tokens. Needs the ``crypto`` extra. Not exposed
through MCP.

Every signing algorithm of :data:`jwtscope.config.SIGNING_ALGORITHMS` is supported,
ML-DSA included. Unsigned (``alg: none``) tokens can never be produced, and an
encrypted token is always signed first (a nested JWT with ``cty: JWT``), because
anyone holding the recipient's public key could produce an unsigned one.
"""

import json
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from jwtscope.claimspec import split_assignment
from jwtscope.config import SIGNING_ALGORITHMS, Config
from jwtscope.errors import KeyMaterialError, TokenInputError
from jwtscope.inputs import read_file_bounded
from jwtscope.keys import (
    KeyEntry,
    key_management_algorithms,
    load_key_file,
    signing_algorithms,
)
from jwtscope.tokens import loads_json

_DURATION: Final = re.compile(r"^\s*(-?\d+)\s*(s|sec|m|min|h|d|w)?\s*$", re.IGNORECASE)
_UNIT_SECONDS: Final = {"s": 1, "sec": 1, "m": 60, "min": 60, "h": 3600, "d": 86400, "w": 604800}
RESERVED_HEADER: Final = ("alg",)
NESTED_CONTENT_TYPE: Final = "JWT"


def parse_duration(text: str) -> int:
    """Parse ``90``, ``90s``, ``15m``, ``2h``, ``7d`` or ``1w`` into seconds."""
    match = _DURATION.match(text)
    if not match:
        raise TokenInputError(f"cannot read duration {text!r}; use for example 3600, 15m, 2h or 7d")
    value, unit = match.groups()
    return int(value) * _UNIT_SECONDS[(unit or "s").lower()]


def parse_assignment(text: str) -> tuple[str, Any]:
    """Split ``NAME=TEXT`` (always text) or ``NAME:=JSON`` (a number, boolean, list, object
    or null). Names are never split on dots, so ``extn.dept`` stays one claim."""
    parts = split_assignment(text)
    if parts is None or not parts[0]:
        raise TokenInputError(f"expected NAME=TEXT or NAME:=JSON, got {text!r}")
    name, value, is_json = parts
    if not is_json:
        return name, value
    try:
        return name, loads_json(value)
    except ValueError:
        raise TokenInputError(
            f"{name}:= needs a JSON value, for example {name}:=1, {name}:=true or "
            f'{name}:=\'["a", "b"]\'; use {name}=TEXT for text'
        ) from None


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
        value = loads_json(text)
    except ValueError:
        raise TokenInputError("payload is not valid JSON") from None
    if not isinstance(value, dict):
        raise TokenInputError("payload must be a JSON object")
    return value


def _only_key(keys: Sequence[KeyEntry], path: Path, role: str) -> KeyEntry:
    if len(keys) != 1:
        raise KeyMaterialError(
            f"{path.name} holds {len(keys)} keys that can serve as the {role}; "
            "supply a file with exactly one"
        )
    return keys[0]


def load_signing_key(path: Path, max_bytes: int, password: bytes | None = None) -> KeyEntry:
    """Load the one private key (PEM, DER, private JWK or an ``oct`` JWK) to sign with."""
    loaded = load_key_file(path, max_bytes, "sign", password=password)
    return _only_key(loaded["keys"], path, "signing key")


def load_recipient_key(path: Path, max_bytes: int) -> KeyEntry:
    """Load the one key to encrypt to: a public key, certificate, public JWK or ``oct`` JWK."""
    loaded = load_key_file(path, max_bytes, "encrypt")
    return _only_key(loaded["keys"], path, "recipient key")


def pick_algorithm(permitted: Sequence[str], preferred: str) -> str:
    """Return ``preferred`` when the key permits it, else the first permitted algorithm."""
    if preferred in permitted or not permitted:
        return preferred
    return permitted[0]


def default_signing_algorithm(key: KeyEntry, cfg: Config) -> str:
    """The configured default signing algorithm, or the first one the key supports."""
    return pick_algorithm(
        signing_algorithms(key, SIGNING_ALGORITHMS), cfg["encode"]["default_algorithm"]
    )


def default_key_algorithm(recipient: KeyEntry, cfg: Config) -> str:
    """The configured default key management algorithm, or the first the key supports."""
    permitted = key_management_algorithms(recipient, cfg["jwe"]["allowed_key_algorithms"])
    return pick_algorithm(permitted, cfg["encode"]["default_key_algorithm"])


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


def claims_bytes(claims: Mapping[str, Any]) -> bytes:
    """Serialise claims as compact UTF-8 JSON. NaN and Infinity are refused."""
    try:
        text = json.dumps(dict(claims), separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except ValueError:
        raise TokenInputError("claims contain NaN or Infinity, which JSON does not allow") from None
    return text.encode("utf-8")


def produce_token(
    claims: Mapping[str, Any],
    key: KeyEntry,
    alg: str,
    *,
    headers: Mapping[str, Any],
    cfg: Config,
    recipient: KeyEntry | None = None,
    key_alg: str | None = None,
    enc: str | None = None,
) -> str:
    """Sign ``claims`` with ``key``; when ``recipient`` is given, encrypt the signed token to it."""
    from jwtscope import jws

    header = {k: v for k, v in headers.items() if k not in RESERVED_HEADER}
    header.setdefault("typ", "JWT")
    if key["kid"] is not None:
        header.setdefault("kid", key["kid"])
    max_bytes = cfg["limits"]["max_token_bytes"]
    signed = jws.sign(
        claims_bytes(claims),
        key,
        alg,
        header=header,
        allowed=SIGNING_ALGORITHMS,
        max_bytes=max_bytes,
        enforce_minimum=cfg["verify"]["enforce_minimum_key_length"],
    )
    if recipient is None:
        return signed
    from jwtscope import jwe

    return jwe.encrypt(
        signed.encode("ascii"),
        recipient,
        alg=key_alg or default_key_algorithm(recipient, cfg),
        enc=enc or cfg["encode"]["default_content_algorithm"],
        header={"cty": NESTED_CONTENT_TYPE},
        allowed_algs=cfg["jwe"]["allowed_key_algorithms"],
        allowed_encs=cfg["jwe"]["allowed_content_algorithms"],
        max_bytes=max_bytes,
    )
