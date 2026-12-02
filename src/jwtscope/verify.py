"""Key loading, algorithm selection and verification. Needs the ``verify`` extra.

The permitted algorithms are derived from the key type and intersected with the
configured allow list; the token header only selects among them. ``none`` is
never permitted.
"""

import base64
import binascii
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from types import ModuleType
from typing import Any, Final, Literal, TypedDict, cast

from jwtscope.errors import KeyMaterialError, VerificationError
from jwtscope.inputs import read_file_bounded
from jwtscope.report import VerifyResult

INSTALL_HINT: Final = 'install the verify extra: pip install "jwtscope[verify]"'

RSA_ALGORITHMS: Final = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")
HMAC_ALGORITHMS: Final = ("HS256", "HS384", "HS512")
EC_CURVE_ALGORITHMS: Final = {
    "secp256r1": "ES256",
    "P-256": "ES256",
    "secp384r1": "ES384",
    "P-384": "ES384",
    "secp521r1": "ES512",
    "P-521": "ES512",
    "secp256k1": "ES256K",
}
HMAC_MIN_BYTES: Final = {"HS256": 32, "HS384": 48, "HS512": 64}
SECRET_ENCODINGS: Final = ("utf8", "base64", "base64url", "hex")
CHECK_NAMES: Final = ("signature", "exp", "nbf", "iat", "aud", "iss")
NOT_CHECKED: Final = "not checked"

Kty = Literal["RSA", "EC", "OKP", "oct"]


class KeyEntry(TypedDict):
    kid: str | None
    kty: Kty
    curve: str | None
    alg: str | None
    key: Any


def require_jwt() -> ModuleType:
    """Import PyJWT or raise a :class:`KeyMaterialError` with the install hint."""
    try:
        import jwt
    except ImportError:
        raise KeyMaterialError(f"signature support is not installed; {INSTALL_HINT}") from None
    return jwt


def read_limited(path: Path, max_bytes: int, what: str) -> bytes:
    """Read a key or secret file, refusing more than ``max_bytes`` even from pipes."""
    return read_file_bounded(path, max_bytes, what, KeyMaterialError)


def entry_for_key(key: Any, kid: str | None = None, alg: str | None = None) -> KeyEntry:
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

    if isinstance(key, rsa.RSAPublicKey | rsa.RSAPrivateKey):
        return KeyEntry(kid=kid, kty="RSA", curve=None, alg=alg, key=key)
    if isinstance(key, ec.EllipticCurvePublicKey | ec.EllipticCurvePrivateKey):
        return KeyEntry(kid=kid, kty="EC", curve=key.curve.name, alg=alg, key=key)
    if isinstance(key, ed25519.Ed25519PublicKey | ed25519.Ed25519PrivateKey):
        return KeyEntry(kid=kid, kty="OKP", curve="Ed25519", alg=alg, key=key)
    if isinstance(key, ed448.Ed448PublicKey | ed448.Ed448PrivateKey):
        return KeyEntry(kid=kid, kty="OKP", curve="Ed448", alg=alg, key=key)
    raise KeyMaterialError(f"unsupported key type {type(key).__name__}")


def is_private_key(key: Any) -> bool:
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

    private_types = (
        rsa.RSAPrivateKey,
        ec.EllipticCurvePrivateKey,
        ed25519.Ed25519PrivateKey,
        ed448.Ed448PrivateKey,
    )
    return isinstance(key, private_types)


def _jwk_to_entry(jwk: Mapping[str, Any], *, allow_private: bool, allow_oct: bool) -> KeyEntry:
    jwt = require_jwt()
    algorithms = jwt.algorithms
    kty = jwk.get("kty")
    kid = jwk.get("kid") if isinstance(jwk.get("kid"), str) else None
    alg = jwk.get("alg") if isinstance(jwk.get("alg"), str) else None
    if kty == "oct":
        if not allow_oct:
            raise KeyMaterialError("symmetric (oct) keys are not accepted here")
        return KeyEntry(
            kid=kid, kty="oct", curve=None, alg=alg, key=b64url_bytes(str(jwk.get("k", "")))
        )
    if "d" in jwk and not allow_private:
        raise KeyMaterialError("a JWK contains private key material; supply the public key only")
    loaders = {
        "RSA": algorithms.RSAAlgorithm,
        "EC": algorithms.ECAlgorithm,
        "OKP": algorithms.OKPAlgorithm,
    }
    loader = loaders.get(str(kty))
    if loader is None:
        raise KeyMaterialError(f"unsupported JWK key type {kty!r}")
    try:
        key = loader.from_jwk(dict(jwk))
    except (jwt.exceptions.InvalidKeyError, ValueError, TypeError, KeyError) as exc:
        raise KeyMaterialError(f"invalid {kty} JWK: {exc}") from None
    return entry_for_key(key, kid, alg)


def b64url_bytes(text: str) -> bytes:
    """Decode base64url text, tolerating missing padding."""
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise KeyMaterialError("key value is not valid base64url") from None


def parse_jwks(text: str, *, allow_private: bool = False, allow_oct: bool = True) -> list[KeyEntry]:
    """Parse a JWKS document, or a single JWK, into key entries. ``use: enc`` keys are skipped."""
    try:
        document = json.loads(text)
    except ValueError:
        raise KeyMaterialError("key set is not valid JSON") from None
    if isinstance(document, dict) and "keys" in document:
        raw_keys = document["keys"]
    elif isinstance(document, dict) and "kty" in document:
        raw_keys = [document]
    else:
        raise KeyMaterialError("key set must be a JWKS object with a keys list, or a single JWK")
    if not isinstance(raw_keys, list):
        raise KeyMaterialError("the keys member of a JWKS must be a list")
    entries = [
        _jwk_to_entry(jwk, allow_private=allow_private, allow_oct=allow_oct)
        for jwk in raw_keys
        if isinstance(jwk, dict) and jwk.get("use") != "enc"
    ]
    if not entries:
        raise KeyMaterialError("key set contains no signature keys")
    return entries


def load_key_bytes(data: bytes, *, private: bool, password: bytes | None = None) -> Any:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    is_pem = b"-----BEGIN" in data
    if private:
        loader = (
            serialization.load_pem_private_key if is_pem else serialization.load_der_private_key
        )
        try:
            return loader(data, password=password)
        except TypeError as exc:
            raise KeyMaterialError(f"private key password problem: {exc}") from None
        except ValueError:
            raise KeyMaterialError("file is not a supported private key") from None
    if is_pem and b"PRIVATE KEY-----" in data:
        raise KeyMaterialError("file contains a private key; supply the public key or certificate")
    attempts: tuple[Any, ...] = (
        (serialization.load_pem_public_key, lambda d: d),
        (x509.load_pem_x509_certificate, lambda c: c.public_key()),
    )
    if not is_pem:
        attempts = (
            (serialization.load_der_public_key, lambda d: d),
            (x509.load_der_x509_certificate, lambda c: c.public_key()),
        )
    for load, extract in attempts:
        try:
            return extract(load(data))
        except (ValueError, TypeError):
            continue
    if not is_pem:
        try:
            serialization.load_der_private_key(data, password=None)
        except (ValueError, TypeError):
            pass
        else:
            raise KeyMaterialError(
                "file contains a private key; supply the public key or certificate"
            )
    raise KeyMaterialError("file is not a PEM or DER public key, certificate or JWK")


def keys_from_bytes(data: bytes) -> list[KeyEntry]:
    """Load public keys from PEM, DER, an X.509 certificate, a JWK or a JWKS."""
    require_jwt()
    stripped = data.lstrip()
    if stripped.startswith(b"{"):
        return parse_jwks(data.decode("utf-8", errors="replace"))
    key = load_key_bytes(data, private=False)
    return [entry_for_key(key)]


def load_public_keys(
    key_file: Path | None, jwks_file: Path | None, max_bytes: int
) -> list[KeyEntry]:
    """Load verification keys from a key or certificate file, or from a JWKS file."""
    path = key_file or jwks_file
    if path is None:
        raise KeyMaterialError("no key was supplied")
    data = read_limited(path, max_bytes, "key")
    if jwks_file is not None:
        require_jwt()
        return parse_jwks(data.decode("utf-8", errors="replace"))
    return keys_from_bytes(data)


def keys_from_text(public_key_pem: str | None, jwks_json: str | None) -> list[KeyEntry]:
    """Load public keys supplied inline. Symmetric and private keys are refused."""
    require_jwt()
    if (public_key_pem is None) == (jwks_json is None):
        raise KeyMaterialError("supply exactly one of public_key_pem and jwks_json")
    if jwks_json is not None:
        return parse_jwks(jwks_json, allow_oct=False)
    return [entry_for_key(load_key_bytes((public_key_pem or "").encode(), private=False))]


def decode_secret(raw: bytes, encoding: str) -> bytes:
    """Decode a secret held as text in ``encoding``."""
    if encoding == "utf8":
        return raw
    text = raw.decode("ascii", errors="replace").strip()
    try:
        if encoding == "hex":
            return bytes.fromhex(text)
        if encoding == "base64":
            return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
        if encoding == "base64url":
            return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise KeyMaterialError(f"HMAC secret is not valid {encoding}") from None
    raise KeyMaterialError(f"unknown secret encoding {encoding}")


def load_hmac_secret(
    env_var: str | None,
    secret_file: Path | None,
    env: Mapping[str, str],
    max_bytes: int,
    encoding: str = "utf8",
) -> KeyEntry | None:
    """Load an HMAC secret from an environment variable or a file, never from the command line."""
    if env_var is not None:
        value = env.get(env_var)
        if not value:
            raise KeyMaterialError(f"environment variable {env_var} is not set or is empty")
        raw = value.encode("utf-8")
    elif secret_file is not None:
        raw = read_limited(secret_file, max_bytes, "secret")
        if raw.endswith(b"\r\n"):
            raw = raw[:-2]
        elif raw.endswith(b"\n"):
            raw = raw[:-1]
    else:
        return None
    secret = decode_secret(raw, encoding)
    if not secret:
        raise KeyMaterialError("HMAC secret is empty")
    return KeyEntry(kid=None, kty="oct", curve=None, alg=None, key=secret)


def select_key(keys: Sequence[KeyEntry], header: Mapping[str, Any]) -> KeyEntry:
    """Pick the key whose ``kid`` matches the header, or the only key when there is no ``kid``."""
    kid = header.get("kid")
    if isinstance(kid, str):
        matches = [k for k in keys if k["kid"] == kid]
        if matches:
            return matches[0]
        if len(keys) == 1 and keys[0]["kid"] is None:
            return keys[0]
        raise KeyMaterialError(f"no loaded key has kid {kid!r}")
    if len(keys) == 1:
        return keys[0]
    raise KeyMaterialError(f"token has no kid and {len(keys)} keys are loaded; cannot choose one")


def algorithms_for_key(key: KeyEntry, allowed: Sequence[str]) -> list[str]:
    """Return the algorithms this key may verify, in allow list order. Never ``none``."""
    kty = key["kty"]
    if kty == "RSA":
        candidates: tuple[str, ...] = RSA_ALGORITHMS
    elif kty == "EC":
        alg = EC_CURVE_ALGORITHMS.get(key["curve"] or "")
        candidates = (alg,) if alg else ()
    elif kty == "OKP":
        candidates = ("EdDSA",)
    else:
        candidates = HMAC_ALGORITHMS
    if key["alg"] is not None:
        candidates = tuple(a for a in candidates if a == key["alg"])
    return [a for a in allowed if a in candidates and a.lower() != "none"]


def check_hmac_length(key: KeyEntry, alg: str) -> None:
    """Refuse an HMAC secret shorter than the hash output (RFC 7518 section 3.2)."""
    minimum = HMAC_MIN_BYTES.get(alg)
    if key["kty"] == "oct" and minimum is not None and len(key["key"]) < minimum:
        raise KeyMaterialError(
            f"HMAC secret is too short: {len(key['key'])} bytes, {alg} needs at least {minimum}"
        )


def _claim_checks(
    claims: Mapping[str, Any], *, audience: str | None, issuer: str | None, verify_exp: bool
) -> dict[str, str]:
    checks = dict.fromkeys(CHECK_NAMES, NOT_CHECKED)
    checks["signature"] = "ok"
    if verify_exp and "exp" in claims:
        checks["exp"] = "ok"
    for name in ("nbf", "iat"):
        if name in claims:
            checks[name] = "ok"
    if audience is not None:
        checks["aud"] = "ok"
    if issuer is not None:
        checks["iss"] = "ok"
    return checks


def _failed(exc: VerificationError) -> VerifyResult:
    """Describe a failed verification. Claims are only checked once the signature matched."""
    checks = dict.fromkeys(CHECK_NAMES, NOT_CHECKED)
    if exc.check != "signature":
        checks["signature"] = "ok"
    checks[exc.check] = f"failed: {exc}"
    return VerifyResult(verified=False, detail=str(exc), checks=checks)


def verify_token(
    token: str,
    key: KeyEntry,
    *,
    allowed_algorithms: Sequence[str],
    audience: str | None,
    issuer: str | None,
    leeway_seconds: int,
    require_exp: bool,
    enforce_minimum_key_length: bool,
    ignore_exp: bool = False,
) -> VerifyResult:
    """Verify signature and claims.

    A failed check comes back as a result with ``verified`` false and the reason, so
    callers can still show the token. Unusable keys raise :class:`KeyMaterialError`.
    """
    try:
        return _verify(
            token,
            key,
            allowed_algorithms=allowed_algorithms,
            audience=audience,
            issuer=issuer,
            leeway_seconds=leeway_seconds,
            require_exp=require_exp,
            enforce_minimum_key_length=enforce_minimum_key_length,
            ignore_exp=ignore_exp,
        )
    except VerificationError as exc:
        return _failed(exc)


def _verify(
    token: str,
    key: KeyEntry,
    *,
    allowed_algorithms: Sequence[str],
    audience: str | None,
    issuer: str | None,
    leeway_seconds: int,
    require_exp: bool,
    enforce_minimum_key_length: bool,
    ignore_exp: bool,
) -> VerifyResult:
    jwt = require_jwt()
    errors = jwt.exceptions
    try:
        header = jwt.get_unverified_header(token)
    except errors.DecodeError:
        raise VerificationError("token header cannot be read") from None
    alg = header.get("alg")
    permitted = algorithms_for_key(key, allowed_algorithms)
    if not isinstance(alg, str) or alg not in permitted:
        raise VerificationError(
            f"algorithm {alg} is not permitted for this key "
            f"(permitted: {', '.join(permitted) or 'none'})"
        )
    if enforce_minimum_key_length:
        check_hmac_length(key, alg)
    required = ["exp"] if require_exp and not ignore_exp else []
    options = {
        "require": required,
        "verify_exp": not ignore_exp,
        "verify_aud": audience is not None,
        "verify_iss": issuer is not None,
        "enforce_minimum_key_length": enforce_minimum_key_length,
    }
    try:
        claims = jwt.decode(
            token,
            key["key"],
            algorithms=[alg],
            options=options,
            audience=audience,
            issuer=issuer,
            leeway=leeway_seconds,
        )
    except errors.InvalidKeyError:
        if key["kty"] == "oct":
            raise KeyMaterialError(
                "HMAC secret is too short or unusable for this algorithm"
            ) from None
        raise KeyMaterialError(f"key cannot be used with {alg}") from None
    except errors.InvalidSignatureError:
        raise VerificationError("signature does not match") from None
    except errors.ExpiredSignatureError:
        raise VerificationError("token expired", check="exp") from None
    except errors.ImmatureSignatureError:
        raise VerificationError("token not yet valid", check="nbf") from None
    except errors.InvalidAudienceError:
        raise VerificationError("audience mismatch", check="aud") from None
    except errors.InvalidIssuerError:
        raise VerificationError("issuer mismatch", check="iss") from None
    except errors.MissingRequiredClaimError as exc:
        check = exc.claim if exc.claim in CHECK_NAMES else "signature"
        raise VerificationError(f"required claim {exc.claim} is missing", check=check) from None
    except errors.InvalidAlgorithmError:
        raise VerificationError(f"algorithm {alg} is not permitted for this key") from None
    except errors.InvalidIssuedAtError:
        raise VerificationError("iat claim is not a valid time", check="iat") from None
    except errors.DecodeError:
        raise VerificationError("token is malformed and cannot be verified") from None
    except errors.PyJWTError as exc:
        raise VerificationError(f"verification failed: {type(exc).__name__}") from None
    detail = alg if key["kid"] is None else f"{alg}, kid {key['kid']}"
    checks = _claim_checks(
        cast(dict[str, Any], claims), audience=audience, issuer=issuer, verify_exp=not ignore_exp
    )
    return VerifyResult(verified=True, detail=detail, checks=checks)
