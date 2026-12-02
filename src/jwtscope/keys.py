"""Load, describe and select keys. Needs the ``crypto`` extra.

Every key becomes a :class:`KeyEntry`: what the key is (type, curve, size and
identifiers) next to the object that signs, verifies, encrypts or decrypts with it.
Key sets load resiliently: a member that cannot serve the purpose is skipped with a
warning, and loading fails only when nothing usable remains.
"""

import base64
import binascii
import hashlib
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final, Literal, TypedDict

from jwtscope.errors import KeyMaterialError, VerificationError
from jwtscope.inputs import read_file_bounded
from jwtscope.tokens import loads_json

INSTALL_HINT: Final = 'install the crypto extra: pip install "jwtscope[crypto]"'

Purpose = Literal["verify", "sign", "encrypt", "decrypt"]

RSA_SIGNING: Final = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")
HMAC_SIGNING: Final = ("HS256", "HS384", "HS512")
EC_SIGNING: Final = {"P-256": "ES256", "P-384": "ES384", "P-521": "ES512", "secp256k1": "ES256K"}
OKP_SIGNING: Final = {"Ed25519": ("EdDSA", "Ed25519"), "Ed448": ("EdDSA", "Ed448")}
RSA_KEY_MANAGEMENT: Final = ("RSA-OAEP", "RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512", "RSA1_5")
ECDH_KEY_MANAGEMENT: Final = ("ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW")
ECDH_CURVES: Final = ("P-256", "P-384", "P-521", "X25519", "X448")
AES_KEY_MANAGEMENT: Final = {
    16: ("A128KW", "A128GCMKW"),
    24: ("A192KW", "A192GCMKW"),
    32: ("A256KW", "A256GCMKW"),
}
PBES2_KEY_MANAGEMENT: Final = ("PBES2-HS256+A128KW", "PBES2-HS384+A192KW", "PBES2-HS512+A256KW")
CONTENT_KEY_BYTES: Final = {
    "A128GCM": 16,
    "A192GCM": 24,
    "A256GCM": 32,
    "A128CBC-HS256": 32,
    "A192CBC-HS384": 48,
    "A256CBC-HS512": 64,
}
WRAP_KEY_BYTES: Final = {alg: size for size, names in AES_KEY_MANAGEMENT.items() for alg in names}
HMAC_MIN_BYTES: Final = {"HS256": 32, "HS384": 48, "HS512": 64}
RSA_MIN_BITS: Final = 2048
SECRET_ENCODINGS: Final = ("utf8", "base64", "base64url", "hex")

_CURVES: Final = {
    "secp256r1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "secp256k1": "secp256k1",
}
_PEM_BLOCK: Final = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.DOTALL)
_PRIVATE_MEMBERS: Final = ("d", "p", "q", "dp", "dq", "qi", "oth", "priv")
_OPERATIONS: Final[dict[str, tuple[str, ...]]] = {
    "verify": ("verify",),
    "sign": ("sign",),
    "encrypt": ("encrypt", "wrapKey", "deriveKey"),
    "decrypt": ("decrypt", "unwrapKey", "deriveKey"),
}
_METADATA_MEMBERS: Final = ("use", "key_ops")
_REASONS_SHOWN: Final = 3
_WRONG_USE: Final = {"verify": "enc", "sign": "enc", "encrypt": "sig", "decrypt": "sig"}
_NEEDS_PRIVATE: Final = ("sign", "decrypt")
ALL_SIGNING: Final = (
    *RSA_SIGNING,
    *HMAC_SIGNING,
    *EC_SIGNING.values(),
    "EdDSA",
    "Ed25519",
    "Ed448",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
)
ALL_KEY_MANAGEMENT: Final = (
    *RSA_KEY_MANAGEMENT,
    *ECDH_KEY_MANAGEMENT,
    *PBES2_KEY_MANAGEMENT,
    "dir",
    *WRAP_KEY_BYTES,
)


class KeyEntry(TypedDict):
    """A usable key and the facts about it that selection and messages rely on."""

    kid: str | None
    kty: str
    curve: str | None
    alg: str | None
    use: str | None
    key_ops: list[str] | None
    x5t: str | None
    x5t_s256: str | None
    private: bool
    password: bool
    bits: int | None
    key: Any
    source: str


class KeySet(TypedDict):
    keys: list[KeyEntry]
    warnings: list[str]


def require_crypto() -> None:
    """Import the crypto extra or raise a :class:`KeyMaterialError` with the install hint."""
    try:
        import cryptography  # noqa: F401
        import joserfc  # noqa: F401
    except ImportError:
        raise KeyMaterialError(
            f"signing, verification and encryption support is not installed; {INSTALL_HINT}"
        ) from None


def b64url_decode(text: str, what: str) -> bytes:
    """Decode base64url text, tolerating missing padding."""
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise KeyMaterialError(f"{what} is not valid base64url") from None


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def certificate_thumbprints(der: bytes) -> tuple[str, str]:
    """Return the ``x5t`` (SHA-1) and ``x5t#S256`` thumbprints of a DER certificate."""
    sha1 = hashlib.sha1(der, usedforsecurity=False).digest()
    return b64url_encode(sha1), b64url_encode(hashlib.sha256(der).digest())


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _native_facts(native: Any) -> tuple[str, str | None, int | None, bool, Any]:
    """Return ``(kty, curve, bits, private, key)`` for a cryptography key object."""
    from cryptography.hazmat.primitives.asymmetric import (
        ec,
        ed448,
        ed25519,
        rsa,
        x448,
        x25519,
    )
    from joserfc.jwk import ECKey, OKPKey, RSAKey

    from jwtscope import mldsa

    if isinstance(native, rsa.RSAPrivateKey | rsa.RSAPublicKey):
        private = isinstance(native, rsa.RSAPrivateKey)
        return "RSA", None, native.key_size, private, RSAKey(native, native)
    if isinstance(native, ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey):
        curve = _CURVES.get(native.curve.name)
        if curve is None:
            raise KeyMaterialError(f"unsupported elliptic curve {native.curve.name}")
        private = isinstance(native, ec.EllipticCurvePrivateKey)
        return "EC", curve, native.curve.key_size, private, ECKey(native, native)
    okp: tuple[tuple[Any, Any, str, int], ...] = (
        (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey, "Ed25519", 256),
        (ed448.Ed448PrivateKey, ed448.Ed448PublicKey, "Ed448", 448),
        (x25519.X25519PrivateKey, x25519.X25519PublicKey, "X25519", 256),
        (x448.X448PrivateKey, x448.X448PublicKey, "X448", 448),
    )
    for private_type, public_type, curve, bits in okp:
        if isinstance(native, private_type | public_type):
            private = isinstance(native, private_type)
            return "OKP", curve, bits, private, OKPKey(native, native)
    if mldsa.mldsa_alg_of(native) is not None:
        akp = mldsa.akp_from_cryptography(native)
        return "AKP", None, None, akp["private"] is not None, akp
    raise KeyMaterialError(f"unsupported key type {type(native).__name__}")


def entry_from_native(
    native: Any,
    source: str,
    *,
    kid: str | None = None,
    alg: str | None = None,
    x5t: str | None = None,
    x5t_s256: str | None = None,
) -> KeyEntry:
    """Describe a cryptography key object loaded from PEM, DER or a certificate."""
    kty, curve, bits, private, key = _native_facts(native)
    if kty == "AKP":
        alg = key["alg"]
    return KeyEntry(
        kid=kid,
        kty=kty,
        curve=curve,
        alg=alg,
        use=None,
        key_ops=None,
        x5t=x5t,
        x5t_s256=x5t_s256,
        private=private,
        password=False,
        bits=bits,
        key=key,
        source=source,
    )


def symmetric_key(
    secret: bytes, source: str, *, password: bool = False, kid: str | None = None
) -> KeyEntry:
    """Wrap a shared secret (HMAC or AES key) or a PBES2 password."""
    from joserfc.jwk import OctKey

    return KeyEntry(
        kid=kid,
        kty="oct",
        curve=None,
        alg=None,
        use=None,
        key_ops=None,
        x5t=None,
        x5t_s256=None,
        private=True,
        password=password,
        bits=len(secret) * 8,
        key=OctKey(secret, secret),
        source=source,
    )


def _x5c_thumbprints(jwk: Mapping[str, Any]) -> tuple[str | None, str | None]:
    chain = jwk.get("x5c")
    if not (isinstance(chain, list) and chain and isinstance(chain[0], str)):
        return None, None
    try:
        der = base64.b64decode(chain[0], validate=True)
    except (binascii.Error, ValueError):
        return None, None
    return certificate_thumbprints(der)


def entry_from_jwk(jwk: Mapping[str, Any], source: str, *, allow_oct: bool = True) -> KeyEntry:
    """Read one JWK. Private members are kept; callers decide whether they are welcome."""
    kty = jwk.get("kty")
    from_chain = _x5c_thumbprints(jwk)
    facts: dict[str, Any] = {
        "kid": _text(jwk.get("kid")),
        "alg": _text(jwk.get("alg")),
        "use": _text(jwk.get("use")),
        "x5t": _text(jwk.get("x5t")) or from_chain[0],
        "x5t_s256": _text(jwk.get("x5t#S256")) or from_chain[1],
    }
    ops = jwk.get("key_ops")
    key_ops = [op for op in ops if isinstance(op, str)] if isinstance(ops, list) else None
    if kty == "AKP":
        from jwtscope import mldsa

        akp = mldsa.akp_from_jwk(jwk)
        return KeyEntry(
            kid=facts["kid"],
            kty="AKP",
            curve=None,
            alg=akp["alg"],
            use=facts["use"],
            key_ops=key_ops,
            x5t=facts["x5t"],
            x5t_s256=facts["x5t_s256"],
            private=akp["private"] is not None,
            password=False,
            bits=None,
            key=akp,
            source=source,
        )
    if kty == "oct":
        if not allow_oct:
            raise KeyMaterialError("symmetric (oct) keys are not accepted here")
        secret = b64url_decode(str(jwk.get("k", "")), "oct key member k")
        if not secret:
            raise KeyMaterialError("oct key member k is empty")
        entry = symmetric_key(secret, source, kid=facts["kid"])
        return {**entry, "alg": facts["alg"], "use": facts["use"], "key_ops": key_ops}
    if kty not in ("RSA", "EC", "OKP"):
        raise KeyMaterialError(f"unsupported key type {kty!r}")
    from joserfc.errors import JoseError
    from joserfc.jwk import JWKRegistry

    material = {k: v for k, v in jwk.items() if k not in _METADATA_MEMBERS}
    try:
        imported = JWKRegistry.import_key(material)
    except (JoseError, ValueError, TypeError, KeyError) as exc:
        raise KeyMaterialError(f"invalid {kty} key: {error_reason(exc)}") from None
    use = facts.pop("use")
    entry = entry_from_native(imported.raw_value, source, **facts)
    return {**entry, "use": use, "key_ops": key_ops, "key": imported}


def error_reason(exc: Exception) -> str:
    """A readable reason from a joserfc or cryptography error, without key material."""
    text = str(getattr(exc, "description", None) or exc).strip()
    return text or type(exc).__name__


def _unusable(entry: KeyEntry, purpose: Purpose) -> str | None:
    """Return why ``entry`` cannot serve ``purpose``, or None when it can."""
    if purpose in _NEEDS_PRIVATE and not entry["private"]:
        return "it is a public key"
    if entry["use"] == _WRONG_USE[purpose]:
        return f"it is marked use {entry['use']}"
    wanted = _OPERATIONS[purpose]
    if entry["key_ops"] is not None and not set(wanted) & set(entry["key_ops"]):
        return f"its key_ops do not include {' or '.join(wanted)}"
    if purpose in ("verify", "sign") and not signing_algorithms(entry, ALL_SIGNING):
        return f"{describe_type(entry)} keys cannot {purpose} signatures"
    if purpose in ("encrypt", "decrypt") and not key_management_algorithms(
        entry, ALL_KEY_MANAGEMENT
    ):
        return f"{describe_type(entry)} keys cannot {purpose} tokens"
    return None


def _no_usable_key(source: str, purpose: Purpose, warnings: Sequence[str]) -> KeyMaterialError:
    shown = "; ".join(warnings[:_REASONS_SHOWN])
    more = len(warnings) - _REASONS_SHOWN
    detail = f" ({shown}{f'; and {more} more' if more > 0 else ''})" if warnings else ""
    return KeyMaterialError(f"{source} holds no key that can {purpose} tokens{detail}")


def _refuse_private(purpose: Purpose, source: str) -> KeyMaterialError:
    return KeyMaterialError(
        f"{source} holds a private key; supply only the public key or certificate "
        f"to {purpose} tokens"
    )


def _label(index: int, entry: Mapping[str, Any] | None) -> str:
    kid = _text(entry.get("kid")) if entry is not None else None
    return f"key {index} (kid {kid})" if kid else f"key {index}"


def parse_key_text(text: str, source: str, purpose: Purpose, *, allow_oct: bool = True) -> KeySet:
    """Parse a JWKS document or a single JWK, skipping members that cannot serve ``purpose``."""
    require_crypto()
    try:
        document = loads_json(text)
    except ValueError:  # bad JSON, a number JSON cannot hold, or nesting too deep
        raise KeyMaterialError(f"{source} is not valid JSON") from None
    return parse_key_document(document, source, purpose, allow_oct=allow_oct)


def parse_key_document(
    document: Any, source: str, purpose: Purpose, *, allow_oct: bool = True
) -> KeySet:
    """Read the keys of a parsed JWKS or single JWK that can serve ``purpose``."""
    require_crypto()
    if isinstance(document, dict) and "keys" in document:
        members = document["keys"]
        if not isinstance(members, list):
            raise KeyMaterialError("the keys member of a JWKS must be a list")
    elif isinstance(document, dict) and "kty" in document:
        members = [document]
    else:
        raise KeyMaterialError("key set must be a JWKS object with a keys list, or a single JWK")
    keys: list[KeyEntry] = []
    warnings: list[str] = []
    for index, member in enumerate(members, start=1):
        if not isinstance(member, dict):
            warnings.append(f"skipped key {index} in {source}: it is not a JSON object")
            continue
        private = any(name in member for name in _PRIVATE_MEMBERS)
        if purpose in ("verify", "encrypt") and member.get("kty") != "oct" and private:
            raise _refuse_private(purpose, source)
        try:
            entry = entry_from_jwk(member, f"{source} {_label(index, member)}", allow_oct=allow_oct)
        except KeyMaterialError as exc:
            warnings.append(f"skipped {_label(index, member)} in {source}: {exc}")
            continue
        reason = _unusable(entry, purpose)
        if reason is not None:
            warnings.append(f"skipped {_label(index, member)} in {source}: {reason}")
            continue
        keys.append(entry)
    if not keys:
        raise _no_usable_key(source, purpose, warnings)
    return KeySet(keys=keys, warnings=warnings)


def _load_pem_block(
    kind: str, block: bytes, source: str, purpose: Purpose, password: bytes | None
) -> KeyEntry | None:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    if kind == "CERTIFICATE":
        certificate = x509.load_pem_x509_certificate(block)
        der = certificate.public_bytes(serialization.Encoding.DER)
        x5t, x5t_s256 = certificate_thumbprints(der)
        return entry_from_native(certificate.public_key(), source, x5t=x5t, x5t_s256=x5t_s256)
    if kind in ("PUBLIC KEY", "RSA PUBLIC KEY"):
        return entry_from_native(serialization.load_pem_public_key(block), source)
    if kind.endswith("PRIVATE KEY"):
        if purpose not in _NEEDS_PRIVATE:
            raise _refuse_private(purpose, source)
        return entry_from_native(_load_private(block, password, pem=True), source)
    return None


def _load_private(data: bytes, password: bytes | None, *, pem: bool) -> Any:
    from cryptography.hazmat.primitives import serialization

    loader = serialization.load_pem_private_key if pem else serialization.load_der_private_key
    try:
        return loader(data, password=password)
    except TypeError as exc:
        raise KeyMaterialError(f"private key password problem: {exc}") from None
    except ValueError:
        raise KeyMaterialError("file is not a supported private key") from None


def _load_der(data: bytes, source: str, purpose: Purpose, password: bytes | None) -> KeyEntry:
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization

    try:
        return entry_from_native(serialization.load_der_public_key(data), source)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        pass
    try:
        certificate = x509.load_der_x509_certificate(data)
    except ValueError:
        certificate = None
    if certificate is not None:
        x5t, x5t_s256 = certificate_thumbprints(data)
        return entry_from_native(certificate.public_key(), source, x5t=x5t, x5t_s256=x5t_s256)
    try:
        private = serialization.load_der_private_key(data, password=password)
    except TypeError as exc:
        if purpose in _NEEDS_PRIVATE:
            raise KeyMaterialError(f"private key password problem: {exc}") from None
        raise _refuse_private(purpose, source) from None
    except ValueError:
        raise KeyMaterialError(
            f"{source} is not a PEM or DER key, a certificate, or a JWK"
        ) from None
    if purpose not in _NEEDS_PRIVATE:
        raise _refuse_private(purpose, source)
    return entry_from_native(private, source)


def keys_from_der_or_pem(
    data: bytes, source: str, purpose: Purpose, *, password: bytes | None = None
) -> KeySet:
    """Load keys from PEM (one or more blocks, any line endings) or DER."""
    require_crypto()
    from cryptography.exceptions import UnsupportedAlgorithm

    normalised = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    blocks = list(_PEM_BLOCK.finditer(normalised))
    if not blocks:
        if b"-----BEGIN" in normalised:
            raise KeyMaterialError(f"{source} holds a damaged PEM block")
        entries = [_load_der(data, source, purpose, password)]
        warnings: list[str] = []
    else:
        entries = []
        warnings = []
        for number, match in enumerate(blocks, start=1):
            kind = match.group(1).decode("ascii")
            label = source if len(blocks) == 1 else f"{source} block {number}"
            try:
                entry = _load_pem_block(kind, match.group(0), label, purpose, password)
            except (ValueError, UnsupportedAlgorithm):
                raise KeyMaterialError(f"{label} is not a valid {kind.lower()}") from None
            if entry is None:
                warnings.append(f"skipped {label}: a {kind.lower()} is not a key")
                continue
            entries.append(entry)
    keys: list[KeyEntry] = []
    for entry in entries:
        reason = _unusable(entry, purpose)
        if reason is None:
            keys.append(entry)
        else:
            warnings.append(f"skipped {entry['source']}: {reason}")
    if not keys:
        if purpose in _NEEDS_PRIVATE and entries and not any(e["private"] for e in entries):
            raise KeyMaterialError(f"{purpose}ing needs a private key, but {source} is public")
        raise _no_usable_key(source, purpose, warnings)
    return KeySet(keys=keys, warnings=warnings)


def load_key_file(
    path: Path,
    max_bytes: int,
    purpose: Purpose,
    *,
    password: bytes | None = None,
    allow_oct: bool = True,
) -> KeySet:
    """Load keys from a PEM, DER or certificate file, a JWK or a JWKS."""
    require_crypto()
    data = read_file_bounded(path, max_bytes, "key", KeyMaterialError)
    source = path.name or str(path)
    if data.lstrip().startswith(b"{"):
        text = data.decode("utf-8-sig", errors="replace")
        return parse_key_text(text, source, purpose, allow_oct=allow_oct)
    return keys_from_der_or_pem(data, source, purpose, password=password)


def load_key_files(
    paths: Sequence[Path],
    max_bytes: int,
    purpose: Purpose,
    *,
    password: bytes | None = None,
    allow_oct: bool = True,
) -> KeySet:
    """Load and combine several key files, keeping their order."""
    keys: list[KeyEntry] = []
    warnings: list[str] = []
    for path in paths:
        loaded = load_key_file(path, max_bytes, purpose, password=password, allow_oct=allow_oct)
        keys.extend(loaded["keys"])
        warnings.extend(loaded["warnings"])
    if not keys:
        raise KeyMaterialError("no key was supplied")
    return KeySet(keys=keys, warnings=warnings)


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
            return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise KeyMaterialError(f"secret is not valid {encoding}") from None
    raise KeyMaterialError(f"unknown secret encoding {encoding}")


def load_secret(
    env_var: str | None,
    secret_file: Path | None,
    env: Mapping[str, str],
    max_bytes: int,
    encoding: str = "utf8",
) -> KeyEntry | None:
    """Load a shared secret from an environment variable or a file, never the command line."""
    if env_var is not None:
        value = env.get(env_var)
        if not value:
            raise KeyMaterialError(f"environment variable {env_var} is not set or is empty")
        raw = value.encode("utf-8")
        source = f"environment variable {env_var}"
    elif secret_file is not None:
        raw = read_file_bounded(secret_file, max_bytes, "secret", KeyMaterialError)
        if raw.endswith(b"\r\n"):
            raw = raw[:-2]
        elif raw.endswith(b"\n"):
            raw = raw[:-1]
        source = secret_file.name
    else:
        return None
    secret = decode_secret(raw, encoding)
    if not secret:
        raise KeyMaterialError("secret is empty")
    require_crypto()
    return symmetric_key(secret, source)


def password_key(env_var: str, env: Mapping[str, str]) -> KeyEntry:
    """Load a PBES2 password from an environment variable."""
    value = env.get(env_var)
    if not value:
        raise KeyMaterialError(f"environment variable {env_var} is not set or is empty")
    require_crypto()
    return symmetric_key(
        value.encode("utf-8"), f"password in environment variable {env_var}", password=True
    )


def _identifiers(
    header: Mapping[str, Any],
) -> tuple[str | None, str | None, str | None]:
    return _text(header.get("kid")), _text(header.get("x5t")), _text(header.get("x5t#S256"))


def _conflicts(entry: KeyEntry, kid: str | None, x5t: str | None, s256: str | None) -> bool:
    pairs = ((entry["kid"], kid), (entry["x5t"], x5t), (entry["x5t_s256"], s256))
    return any(mine is not None and theirs is not None and mine != theirs for mine, theirs in pairs)


def describe_ids(entry: KeyEntry) -> str:
    """Name a key by its identifiers, falling back to where it came from. An ``x5t`` equal
    to the ``kid``, as Microsoft Entra ID publishes them, is not repeated."""
    ids = [
        f"{name} {value}"
        for name, value in (
            ("kid", entry["kid"]),
            ("x5t", entry["x5t"] if entry["x5t"] != entry["kid"] else None),
            ("x5t#S256", entry["x5t_s256"]),
        )
        if value is not None
    ]
    return ", ".join(ids[:2]) if ids else f"no identifier ({entry['source']})"


MAX_LISTED_KEYS: Final = 5  # keys named in a "no key matches" message before "and N more"


def describe_key_list(keys: Sequence[KeyEntry]) -> str:
    """Name up to ``MAX_LISTED_KEYS`` keys, then say how many more there are."""
    named = "; ".join(describe_ids(k) for k in keys[:MAX_LISTED_KEYS])
    more = len(keys) - MAX_LISTED_KEYS
    return f"{named}; and {more} more" if more > 0 else named


def select_keys(keys: Sequence[KeyEntry], header: Mapping[str, Any]) -> list[KeyEntry]:
    """Choose the keys to try for a token, best match first.

    A ``kid`` match wins, then ``x5t``, then ``x5t#S256`` (AD FS 2012 R2 tokens carry
    only ``x5t``). Otherwise every key whose identifiers do not contradict the token is
    tried, which covers a single key file and keys that carry no identifiers. When every
    key contradicts the token, :class:`VerificationError` names what was loaded.
    """
    if not keys:
        raise KeyMaterialError("no key was supplied")
    kid, x5t, s256 = _identifiers(header)
    if kid is not None:
        found = [k for k in keys if k["kid"] == kid]
        found = found or [k for k in keys if k["kid"] is None and kid in (k["x5t"], k["x5t_s256"])]
        if found:
            return found
    if x5t is not None and (found := [k for k in keys if k["x5t"] == x5t]):
        return found
    if s256 is not None and (found := [k for k in keys if k["x5t_s256"] == s256]):
        return found
    remaining = [k for k in keys if not _conflicts(k, kid, x5t, s256)]
    if remaining:
        return remaining
    wanted = ", ".join(
        f"{name} {value}"
        for name, value in (("kid", kid), ("x5t", x5t), ("x5t#S256", s256))
        if value is not None
    )
    available = describe_key_list(keys)
    raise VerificationError(f"no loaded key matches the token's {wanted}; loaded: {available}")


def signing_algorithms(entry: KeyEntry, allowed: Sequence[str]) -> list[str]:
    """Return the signature algorithms this key may use, in allow list order. Never ``none``."""
    kty = entry["kty"]
    candidates: tuple[str, ...] = ()
    if kty == "RSA":
        candidates = RSA_SIGNING
    elif kty == "EC" and entry["curve"] in EC_SIGNING:
        candidates = (EC_SIGNING[entry["curve"] or ""],)
    elif kty == "OKP":
        candidates = OKP_SIGNING.get(entry["curve"] or "", ())
    elif kty == "oct" and not entry["password"]:
        candidates = HMAC_SIGNING
    elif kty == "AKP":
        candidates = (entry["key"]["alg"],)
    if entry["alg"] is not None:
        candidates = tuple(a for a in candidates if a == entry["alg"])
    return [a for a in allowed if a in candidates and a.lower() != "none"]


def key_management_algorithms(entry: KeyEntry, allowed: Sequence[str]) -> list[str]:
    """Return the JWE key management algorithms this key may use, in allow list order."""
    kty = entry["kty"]
    candidates: tuple[str, ...] = ()
    if kty == "RSA":
        candidates = RSA_KEY_MANAGEMENT
    elif kty in ("EC", "OKP") and entry["curve"] in ECDH_CURVES:
        candidates = ECDH_KEY_MANAGEMENT
    elif kty == "oct" and entry["password"]:
        candidates = PBES2_KEY_MANAGEMENT
    elif kty == "oct":
        candidates = ("dir", *AES_KEY_MANAGEMENT.get((entry["bits"] or 0) // 8, ()))
    pinned = entry["alg"]
    if pinned is not None:
        # A direct key names the content algorithm it serves (RFC 7520 section 5.6).
        wanted = "dir" if pinned in CONTENT_KEY_BYTES else pinned
        candidates = tuple(a for a in candidates if a == wanted)
    return [a for a in allowed if a in candidates]


def check_strength(
    entry: KeyEntry, alg: str, *, enc: str | None = None, enforce_minimum: bool = True
) -> None:
    """Refuse a key that is too weak for ``alg``, or of the wrong size, naming its size."""
    bits = entry["bits"] or 0
    if enforce_minimum and entry["kty"] == "RSA" and bits < RSA_MIN_BITS:
        raise KeyMaterialError(f"RSA key is {bits} bits; {alg} needs at least {RSA_MIN_BITS}")
    if entry["kty"] != "oct" or entry["password"]:
        return
    size = bits // 8
    minimum = HMAC_MIN_BYTES.get(alg)
    if enforce_minimum and minimum is not None and size < minimum:
        raise KeyMaterialError(f"HMAC secret is {size} bytes; {alg} needs at least {minimum}")
    exact = WRAP_KEY_BYTES.get(alg)
    if exact is not None and size != exact:
        raise KeyMaterialError(f"{alg} needs a {exact} byte key; this key is {size} bytes")
    if alg == "dir" and enc is not None and size != CONTENT_KEY_BYTES.get(enc, size):
        need = CONTENT_KEY_BYTES[enc]
        raise KeyMaterialError(f"dir with {enc} needs a {need} byte key; this key is {size} bytes")


def describe_type(entry: KeyEntry) -> str:
    """Name the kind of key: ``RSA 2048 bit``, ``EC P-256``, ``ML-DSA-65`` and so on."""
    kty = entry["kty"]
    if kty == "RSA":
        return f"RSA {entry['bits']} bit"
    if kty in ("EC", "OKP"):
        return f"{kty} {entry['curve']}"
    if kty == "AKP":
        return f"AKP {entry['key']['alg']}"
    if entry["password"]:
        return "password"
    return f"{entry['bits']} bit symmetric"


def describe(entry: KeyEntry) -> str:
    """Describe a key for messages, without any key material."""
    visibility = "" if entry["kty"] == "oct" else (" private" if entry["private"] else " public")
    ids = describe_ids(entry) if (entry["kid"] or entry["x5t"] or entry["x5t_s256"]) else ""
    where = f"from {entry['source']}"
    return f"{describe_type(entry)}{visibility} key" + (f", {ids}" if ids else "") + f", {where}"
