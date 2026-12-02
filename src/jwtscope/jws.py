"""Sign and verify compact JWS on joserfc, with an algorithm registry built per call.

Each registry holds only the algorithm in use, chosen from what the key type permits
and the configuration allows; the token's header never widens it, and ``none`` is
never registered. Keys are chosen by :func:`jwtscope.keys.select_keys`, not by
joserfc, so several candidate keys can be tried in order.
"""

import warnings
from collections.abc import Mapping, Sequence
from typing import Any, Final, TypedDict

from jwtscope.errors import KeyMaterialError, VerificationError
from jwtscope.keys import (
    KeyEntry,
    check_strength,
    describe_ids,
    error_reason,
    signing_algorithms,
)

SIGNATURE_FLOOR_BYTES: Final = 8192


class SignatureMatch(TypedDict):
    """The key and algorithm that verified a token, and what they protected."""

    key: KeyEntry
    alg: str
    header: dict[str, Any]
    payload: bytes


def build_registry(algorithms: Sequence[str], max_bytes: int) -> Any:
    """A joserfc JWS registry allowing exactly ``algorithms``, sized for ``max_bytes`` tokens.

    Header members outside the JOSE registry are accepted (identity providers add
    their own, such as ``nonce``), but ``crit`` is still enforced.
    """
    from joserfc.jws import JWSRegistry

    from jwtscope.mldsa import register_mldsa

    names = [a for a in algorithms if a.lower() != "none"]
    if not names:
        raise KeyMaterialError("no signature algorithm is permitted")
    register_mldsa()
    registry = JWSRegistry(algorithms=names, strict_check_header=False)
    registry.max_header_length = max_bytes
    registry.max_payload_length = max_bytes
    registry.max_signature_length = max(max_bytes, SIGNATURE_FLOOR_BYTES)
    return registry


def sign(
    payload: bytes,
    key: KeyEntry,
    alg: str,
    *,
    header: Mapping[str, Any],
    allowed: Sequence[str],
    max_bytes: int,
    enforce_minimum: bool = True,
) -> str:
    """Sign ``payload`` with ``key`` as a compact JWS. ``alg none`` is refused."""
    from joserfc.errors import JoseError
    from joserfc.util import json_b64encode, urlsafe_b64encode

    if alg.lower() == "none":
        raise KeyMaterialError("unsigned tokens (alg none) cannot be produced")
    permitted = signing_algorithms(key, allowed)
    if alg not in permitted:
        raise KeyMaterialError(
            f"algorithm {alg} is not compatible with this key "
            f"(compatible and allowed: {', '.join(permitted) or 'none'})"
        )
    if not key["private"]:
        raise KeyMaterialError("signing needs a private key, but this key is public")
    check_strength(key, alg, enforce_minimum=enforce_minimum)
    registry = build_registry([alg], max_bytes)
    protected = {"alg": alg, **{k: v for k, v in header.items() if k != "alg"}}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            registry.check_header(protected)
            model = registry.get_alg(alg)
            model.check_key(key["key"])
            signing_input = json_b64encode(protected) + b"." + urlsafe_b64encode(payload)
            signature = model.sign(signing_input, key["key"])
        except (JoseError, ValueError, TypeError) as exc:
            raise KeyMaterialError(f"signing failed: {error_reason(exc)}") from None
    return (signing_input + b"." + urlsafe_b64encode(signature)).decode("ascii")


def _permitted_text(candidates: Sequence[KeyEntry], allowed: Sequence[str]) -> str:
    found: list[str] = []
    for entry in candidates:
        found.extend(a for a in signing_algorithms(entry, allowed) if a not in found)
    return ", ".join(found) or "none"


def verify_signature(
    token: str,
    candidates: Sequence[KeyEntry],
    *,
    alg: object,
    allowed: Sequence[str],
    max_bytes: int,
    enforce_minimum: bool = True,
) -> SignatureMatch:
    """Verify a compact JWS against ``candidates``, trying each permitted key in order.

    Raises :class:`VerificationError` when no key verifies the signature, and
    :class:`KeyMaterialError` when every key that could have been used is too weak.
    """
    from joserfc import jws as joserfc_jws
    from joserfc.errors import JoseError
    from joserfc.util import urlsafe_b64decode

    if not isinstance(alg, str):
        raise VerificationError("token header has no alg, so it cannot be verified")
    if alg.lower() == "none":
        raise VerificationError("token is unsigned (alg none) and can never be verified")
    usable = [entry for entry in candidates if alg in signing_algorithms(entry, allowed)]
    if not usable:
        raise VerificationError(
            f"algorithm {alg} is not permitted for this key "
            f"(permitted: {_permitted_text(candidates, allowed)})"
        )
    registry = build_registry([alg], max_bytes)
    reasons: list[str] = []
    weak: list[str] = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            parsed = joserfc_jws.extract_compact(token.encode("ascii"), registry=registry)
            registry.check_header(parsed.headers())
            model = registry.get_alg(alg)
            signing_input = parsed.segments["header"] + b"." + parsed.segments["payload"]
            signature = urlsafe_b64decode(parsed.segments["signature"])
        except (JoseError, ValueError, TypeError, UnicodeError) as exc:
            raise VerificationError(f"token cannot be verified: {error_reason(exc)}") from None
        for entry in usable:
            try:
                check_strength(entry, alg, enforce_minimum=enforce_minimum)
            except KeyMaterialError as exc:
                weak.append(str(exc))
                continue
            try:
                model.check_key(entry["key"])
                matched = model.verify(signing_input, signature, entry["key"])
            except (JoseError, ValueError, TypeError) as exc:
                reasons.append(f"{describe_ids(entry)}: {error_reason(exc)}")
                continue
            if matched:
                return SignatureMatch(
                    key=entry, alg=alg, header=dict(parsed.headers()), payload=parsed.payload
                )
    if weak and len(weak) == len(usable):
        raise KeyMaterialError(weak[0])
    if reasons and len(reasons) == len(usable):
        raise VerificationError(f"key cannot be used with {alg}: {reasons[0]}")
    tried = len(usable) - len(weak)
    suffix = f" (tried {tried} keys)" if tried > 1 else ""
    raise VerificationError(f"signature does not match{suffix}")
