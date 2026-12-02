"""Extract a token from pasted text and parse it. Standard library only."""

import base64
import binascii
import json
import math
import re
from typing import Any, Final, Literal, TypedDict

from jwtscope.errors import TokenFormatError

TOKEN_RESPONSE_KEYS: Final = ("access_token", "id_token", "token")
MAX_JSON_DEPTH: Final = 100  # lists and objects nested deeper than this are refused

_BOM: Final = "﻿"
INVISIBLE: Final = frozenset("\u00ad\u180e\u200b\u200c\u200d\u2060\ufeff")
_AUTH_PREFIX: Final = re.compile(r"^authorization\s*:\s*", re.IGNORECASE)
_BEARER_PREFIX: Final = re.compile(r"^(bearer|dpop|jwt)\s+", re.IGNORECASE)
_QUOTES: Final = (('"', '"'), ("'", "'"), ("`", "`"))
_WHITESPACE: Final = re.compile(r"\s+")
_B64URL: Final = re.compile(r"^[A-Za-z0-9_\-+/]*={0,2}$")


class NumberRangeError(ValueError):
    """A JSON number that RFC 8259 does not allow or that no double can hold."""


def _no_constant(name: str) -> Any:
    raise NumberRangeError(f"{name} is not a JSON number")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise NumberRangeError(f"the number {text[:24]} is out of range")
    return value


def _too_deep() -> ValueError:
    return ValueError(f"JSON is nested too deeply (more than {MAX_JSON_DEPTH} levels)")


def _check_depth(value: Any) -> None:
    """Refuse lists and objects nested more than ``MAX_JSON_DEPTH`` levels deep.

    Checked after parsing and without recursion, so the limit is the same whatever stack the
    interpreter has, and code that walks the value later cannot run out of stack."""
    pending: list[tuple[Any, int]] = [(value, 1)]
    while pending:
        item, depth = pending.pop()
        if depth > MAX_JSON_DEPTH:
            raise _too_deep()
        children = item.values() if isinstance(item, dict) else item
        pending.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))


def loads_json(text: str | bytes, **options: Any) -> Any:
    """Parse JSON as RFC 8259 defines it: ``NaN``, ``Infinity`` and numbers beyond the range
    of a double are refused, because they cannot be written back as JSON. Nesting deeper
    than ``MAX_JSON_DEPTH`` is a ``ValueError`` too, so every caller handles all bad input
    in one place."""
    try:
        value = json.loads(text, parse_constant=_no_constant, parse_float=_finite_float, **options)
    except RecursionError:
        raise _too_deep() from None
    if isinstance(value, (dict, list)):
        _check_depth(value)
    return value


class ParsedToken(TypedDict):
    kind: Literal["jws", "jwe"]
    header: dict[str, Any]
    payload: dict[str, Any] | None
    payload_text: str | None
    signature_present: bool
    warnings: list[str]


def _from_token_response(text: str) -> str | None:
    if not text.startswith("{"):
        return None
    try:
        document = loads_json(text)  # an object, since the text starts with {
    except ValueError:
        return None
    for key in TOKEN_RESPONSE_KEYS:
        value = document.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _strip_quotes(text: str) -> str:
    for opening, closing in _QUOTES:
        if len(text) >= 2 and text.startswith(opening) and text.endswith(closing):
            return text[1:-1]
    return text


def strip_invisible(text: str) -> tuple[str, int]:
    """Remove the invisible characters that chat and mail clients put into long words (zero
    width spaces and joiners, soft hyphens, byte order marks); also return how many."""
    kept = "".join(ch for ch in text if ch not in INVISIBLE)
    return kept, len(text) - len(kept)


def prepare_token(raw: str) -> tuple[str, list[str]]:
    """The bare token from pasted text, with a warning when invisible characters were
    removed: copying added them, and no token contains them."""
    text, removed = strip_invisible(raw)
    warnings: list[str] = []
    if removed:
        noun = "character" if removed == 1 else "characters"
        warnings.append(
            f"removed {removed} invisible {noun} (zero width spaces, soft hyphens or byte "
            "order marks) that copying added to the token"
        )
    return extract_token(text), warnings


def extract_token(raw: str) -> str:
    """Return the bare token from text copied together with its surroundings.

    Handles a byte order mark, a JSON token response, an ``Authorization:`` header,
    a ``Bearer`` prefix, surrounding quotes or backticks, and line wraps.
    """
    text = raw.replace(_BOM, "").strip()
    text = _from_token_response(text) or text
    text = _AUTH_PREFIX.sub("", text.strip())
    text = _BEARER_PREFIX.sub("", text.strip())
    text = _strip_quotes(text.strip())
    return _WHITESPACE.sub("", text)


def b64url_decode(segment: str) -> bytes:
    """Decode base64url, tolerating missing or present padding and the standard alphabet."""
    if not _B64URL.match(segment):
        raise TokenFormatError("segment contains characters outside the base64url alphabet")
    cleaned = segment.rstrip("=").replace("+", "-").replace("/", "_")
    if len(cleaned) % 4 == 1:
        raise TokenFormatError("segment has an impossible base64url length")
    try:
        return base64.urlsafe_b64decode(cleaned + "=" * (-len(cleaned) % 4))
    except (binascii.Error, ValueError):  # pragma: no cover - guarded by the checks above
        raise TokenFormatError("segment is not valid base64url") from None


def _duplicate_detector(found: list[str]) -> Any:
    def hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: dict[str, Any] = {}
        for key, value in pairs:
            if key in seen:
                found.append(key)
            seen[key] = value
        return seen

    return hook


def _decode_json(raw: bytes, part: str, warnings: list[str]) -> Any:
    duplicates: list[str] = []
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise TokenFormatError(f"{part} is not UTF-8 text") from None
    try:
        value = loads_json(text, object_pairs_hook=_duplicate_detector(duplicates))
    except NumberRangeError as exc:
        raise TokenFormatError(f"{part} is not valid JSON: {exc}") from None
    except ValueError:
        raise TokenFormatError(f"{part} is not valid JSON") from None
    if duplicates:
        names = ", ".join(sorted(set(duplicates)))
        warnings.append(f"{part} has duplicate member names ({names}); the last value is shown")
    return value


def _parse_header(segment: str, warnings: list[str]) -> dict[str, Any]:
    if not segment:
        raise TokenFormatError("header segment is empty")
    header = _decode_json(b64url_decode(segment), "header", warnings)
    if not isinstance(header, dict):
        raise TokenFormatError("header is not a JSON object")
    return header


def _parse_payload(
    segment: str, header: dict[str, Any], warnings: list[str]
) -> tuple[dict[str, Any] | None, str | None]:
    raw = b64url_decode(segment)
    if header.get("b64") is False:
        warnings.append("payload is not base64url encoded (RFC 7797 b64=false)")
    if header.get("zip") is not None:
        warnings.append("payload is compressed (zip header); shown as raw bytes")
    return _parse_content(raw, warnings)


def _parse_content(raw: bytes, warnings: list[str]) -> tuple[dict[str, Any] | None, str | None]:
    """Read claims from payload bytes, or keep them as text or hex when they are not claims."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        warnings.append("payload is binary, not UTF-8 text")
        return None, raw.hex()
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            value = _decode_json(raw, "payload", warnings)
        except TokenFormatError:
            warnings.append("payload looks like JSON but does not parse")
            return None, text
        return value, None  # JSON text that starts with { is an object
    warnings.append("payload is not a JSON object; shown as text")
    return None, text


def parse_token(token: str, max_bytes: int) -> ParsedToken:
    """Parse a compact JWS or JWE. Raises only :class:`TokenFormatError`."""
    size = len(token.encode("utf-8", errors="replace"))
    if size > max_bytes:
        raise TokenFormatError(f"token is {size} bytes, above the configured limit of {max_bytes}")
    if not token:
        raise TokenFormatError("no token was supplied")
    parts = token.split(".")
    warnings: list[str] = []
    if len(parts) == 5:
        header = _parse_header(parts[0], warnings)
        enc = header.get("enc", "unknown")
        warnings.append(
            f"payload is encrypted (JWE, alg {header.get('alg', 'unknown')}, enc {enc}); "
            "only the protected header can be shown"
        )
        return ParsedToken(
            kind="jwe",
            header=header,
            payload=None,
            payload_text=None,
            signature_present=bool(parts[4]),
            warnings=warnings,
        )
    if len(parts) != 3:
        raise TokenFormatError(
            f"not a JWT: found {len(parts)} dot separated part(s), expected 3 (JWS) or 5 (JWE); "
            "this may be an opaque access token, which only its issuer can inspect"
        )
    header = _parse_header(parts[0], warnings)
    payload, payload_text = _parse_payload(parts[1], header, warnings)
    alg = header.get("alg")
    if not isinstance(alg, str):
        warnings.append("header has no alg member")
    elif alg.lower() == "none":
        warnings.append("token is unsigned (alg none); anyone can forge it")
    if parts[2]:
        b64url_decode(parts[2])
    elif not (isinstance(alg, str) and alg.lower() == "none"):
        warnings.append("signature segment is empty")
    crit = header.get("crit")
    if crit is not None:
        warnings.append(f"header declares critical extensions: {json.dumps(crit)}")
    return ParsedToken(
        kind="jws",
        header=header,
        payload=payload,
        payload_text=payload_text,
        signature_present=bool(parts[2]),
        warnings=warnings,
    )


def parse_plaintext(plaintext: bytes, max_bytes: int) -> ParsedToken:
    """Parse the decrypted content of a JWE that carries claims instead of a signed token."""
    if len(plaintext) > max_bytes:
        raise TokenFormatError(
            f"decrypted content is {len(plaintext)} bytes, above the configured limit of "
            f"{max_bytes}"
        )
    warnings: list[str] = []
    payload, payload_text = _parse_content(plaintext, warnings)
    return ParsedToken(
        kind="jwe",
        header={},
        payload=payload,
        payload_text=payload_text,
        signature_present=False,
        warnings=warnings,
    )
