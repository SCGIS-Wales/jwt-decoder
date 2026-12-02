"""ML-DSA signatures for JOSE (RFC 9964) on cryptography's FIPS 204 implementation.

joserfc has no ML-DSA support. This module adds the three algorithms to joserfc's
JWS registry and reads and writes the ``AKP`` (algorithm key pair) JWK type. No
primitive is written here: key generation, signing and verification are
cryptography's. RFC 9964 fixes the signing context to the empty string.
"""

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from typing import Any, Final, Literal, TypedDict

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa
from joserfc.errors import InvalidKeyTypeError, UnsupportedKeyAlgorithmError
from joserfc.jwa import JWSAlgModel
from joserfc.jws import JWSRegistry

from jwtscope.errors import KeyMaterialError

ML_DSA_ALGORITHMS: Final = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
AKP: Final = "AKP"
SEED_BYTES: Final = 32

_PUBLIC_TYPES: Final[dict[str, Any]] = {
    "ML-DSA-44": mldsa.MLDSA44PublicKey,
    "ML-DSA-65": mldsa.MLDSA65PublicKey,
    "ML-DSA-87": mldsa.MLDSA87PublicKey,
}
_PRIVATE_TYPES: Final[dict[str, Any]] = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}
_SECURITY: Final = {"ML-DSA-44": 2, "ML-DSA-65": 3, "ML-DSA-87": 5}


class AkpKey(TypedDict):
    """An ML-DSA key: the cryptography public key and, for signing, the private key."""

    kty: Literal["AKP"]
    alg: str
    public: Any
    private: Any


def _b64decode(text: object, member: str) -> bytes:
    if not isinstance(text, str):
        raise KeyMaterialError(f"AKP key member {member} must be base64url text")
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise KeyMaterialError(f"AKP key member {member} is not valid base64url") from None


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _check_alg(alg: object) -> str:
    if alg not in ML_DSA_ALGORITHMS:
        raise KeyMaterialError(
            f"AKP key has alg {alg!r}; supported: {', '.join(ML_DSA_ALGORITHMS)}"
        )
    return str(alg)


def _unsupported() -> KeyMaterialError:
    return KeyMaterialError("this cryptography build does not support ML-DSA")


def akp_from_jwk(jwk: Mapping[str, Any]) -> AkpKey:
    """Read an ``AKP`` JWK. A ``priv`` seed must be 32 bytes and match ``pub``."""
    alg = _check_alg(jwk.get("alg"))
    public_bytes = _b64decode(jwk.get("pub"), "pub")
    try:
        public = _PUBLIC_TYPES[alg].from_public_bytes(public_bytes)
    except UnsupportedAlgorithm:
        raise _unsupported() from None
    except ValueError:
        raise KeyMaterialError(f"AKP key member pub is not a valid {alg} public key") from None
    private = None
    if "priv" in jwk:
        seed = _b64decode(jwk.get("priv"), "priv")
        if len(seed) != SEED_BYTES:
            raise KeyMaterialError(
                f"AKP key member priv must be a {SEED_BYTES} byte seed, not {len(seed)} bytes"
            )
        private = _PRIVATE_TYPES[alg].from_seed_bytes(seed)
        if private.public_key().public_bytes_raw() != public_bytes:
            raise KeyMaterialError("AKP key members pub and priv do not belong together")
    return AkpKey(kty=AKP, alg=alg, public=public, private=private)


def mldsa_alg_of(native: Any) -> str | None:
    """Return the ML-DSA algorithm of a cryptography key object, or None for other keys."""
    for alg in ML_DSA_ALGORITHMS:
        if isinstance(native, _PUBLIC_TYPES[alg] | _PRIVATE_TYPES[alg]):
            return alg
    return None


def akp_from_cryptography(native: Any, alg: str | None = None) -> AkpKey:
    """Wrap a cryptography ML-DSA key loaded from PEM or DER."""
    found = mldsa_alg_of(native)
    if found is None:
        raise KeyMaterialError(f"unsupported key type {type(native).__name__}")
    if alg is not None and alg != found:
        raise KeyMaterialError(f"key is an {found} key, not {alg}")
    is_private = isinstance(native, _PRIVATE_TYPES[found])
    public = native.public_key() if is_private else native
    return AkpKey(kty=AKP, alg=found, public=public, private=native if is_private else None)


def akp_to_jwk(key: AkpKey, *, private: bool = False) -> dict[str, str]:
    """Return the ``AKP`` JWK members of ``key``; the seed only when asked for."""
    jwk = {"kty": AKP, "alg": key["alg"], "pub": _b64encode(key["public"].public_bytes_raw())}
    if private and key["private"] is not None:
        jwk["priv"] = _b64encode(key["private"].private_bytes_raw())
    return jwk


def thumbprint(key: AkpKey) -> str:
    """RFC 7638 thumbprint over ``alg``, ``kty`` and ``pub``, as RFC 9964 section 6 defines."""
    members = akp_to_jwk(key)
    text = json.dumps(
        {name: members[name] for name in ("alg", "kty", "pub")}, separators=(",", ":")
    )
    return _b64encode(hashlib.sha256(text.encode("utf-8")).digest())


def _is_akp(key: object) -> bool:
    return isinstance(key, dict) and key.get("kty") == AKP


class MLDSAAlgorithm(JWSAlgModel):
    """One ML-DSA parameter set as a joserfc JWS algorithm."""

    key_type = AKP

    def __init__(self, name: str) -> None:
        self.name = name
        self.description = f"{name} post quantum signature (FIPS 204)"
        self.algorithm_security = _SECURITY[name]

    def check_key(self, key: Any) -> None:
        if not _is_akp(key):
            raise InvalidKeyTypeError(f"Algorithm '{self.name}' requires an 'AKP' key")
        if key["alg"] != self.name:
            raise UnsupportedKeyAlgorithmError(f"This key is designed for algorithm '{key['alg']}'")

    def sign(self, msg: bytes, key: Any) -> bytes:
        if key["private"] is None:
            raise KeyMaterialError("signing needs a private key, but the AKP key is public")
        signature: bytes = key["private"].sign(msg)
        return signature

    def verify(self, msg: bytes, sig: bytes, key: Any) -> bool:
        try:
            key["public"].verify(sig, msg)
        except (InvalidSignature, ValueError):
            return False
        return True


ALGORITHM_MODELS: Final = tuple(MLDSAAlgorithm(name) for name in ML_DSA_ALGORITHMS)


def register_mldsa() -> None:
    """Add the ML-DSA algorithms to joserfc's JWS registry. Safe to call repeatedly."""
    for model in ALGORITHM_MODELS:
        if model.name not in JWSRegistry.algorithms:
            JWSRegistry.register(model)
