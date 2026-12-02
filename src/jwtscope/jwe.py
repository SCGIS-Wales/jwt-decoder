"""Encrypt and decrypt compact JWE on joserfc. Import only after the crypto extra is checked.

Encryption never uses RSA1_5 and never compresses (RFC 8725 section 3.6). Decryption
accepts RSA1_5 only when the configuration allows it, with a warning, and relies on
joserfc's limits: PBES2 counts of at most 300,000 and decompressed payloads of at most
250 KB. joserfc lacks RSA-OAEP-384 and RSA-OAEP-512; they are added here on
cryptography's OAEP padding.
"""

import re
import warnings
from collections.abc import Mapping, Sequence
from typing import Any, Final, TypedDict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from joserfc.errors import DecodeError, InvalidKeyLengthError, JoseError, MissingKeyError
from joserfc.jwa import JWEKeyEncryption
from joserfc.jwe import JWERegistry, Recipient, decrypt_compact, encrypt_compact

from jwtscope.errors import DecryptionError, KeyMaterialError
from jwtscope.keys import (
    KeyEntry,
    check_strength,
    describe_ids,
    error_reason,
    key_management_algorithms,
)

PBES2_COUNT: Final = 300_000
RSA1_5: Final = "RSA1_5"
RSA1_5_WARNING: Final = (
    "token uses RSA1_5 key encryption, which is deprecated and open to padding oracle attacks"
)
COMPRESSION: Final = "DEF"
NESTED_CONTENT_TYPES: Final = ("jwt", "application/jwt")
_COMPACT_JWS: Final = re.compile(r"^eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$")


class Decrypted(TypedDict):
    """The plaintext of a JWE, its protected header and the key that opened it."""

    plaintext: bytes
    header: dict[str, Any]
    key: KeyEntry
    warnings: list[str]


class RSAOAEPSHA2(JWEKeyEncryption):
    """RSA-OAEP-384 and RSA-OAEP-512 (RFC 7518 registry) on cryptography's OAEP."""

    key_size = 2048

    def __init__(self, bits: int) -> None:
        digest = {384: hashes.SHA384, 512: hashes.SHA512}[bits]
        self.key_types = ["RSA"]
        self.name = f"RSA-OAEP-{bits}"
        self.description = f"RSAES OAEP using SHA-{bits} and MGF1 with SHA-{bits}"
        self.padding = padding.OAEP(mgf=padding.MGF1(digest()), algorithm=digest(), label=None)

    def _key(self, recipient: Recipient[Any]) -> Any:
        key = recipient.recipient_key
        if key is None:
            raise MissingKeyError("an RSA key is required")
        self.check_key_type(key)
        return key

    def encrypt_cek(self, cek: bytes, recipient: Recipient[Any]) -> bytes:
        op_key = self._key(recipient).get_op_key("encrypt")
        if op_key.key_size < self.key_size:
            raise InvalidKeyLengthError(
                f"A key of size {self.key_size} bits or larger MUST be used"
            )
        encrypted: bytes = op_key.encrypt(cek, self.padding)
        return encrypted

    def decrypt_cek(self, recipient: Recipient[Any]) -> bytes:
        op_key = self._key(recipient).get_op_key("decrypt")
        try:
            cek: bytes = op_key.decrypt(recipient.encrypted_key, self.padding)
        except ValueError as error:
            raise DecodeError(str(error)) from error
        return cek


OAEP_SHA2_MODELS: Final = (RSAOAEPSHA2(384), RSAOAEPSHA2(512))


def register_rsa_oaep_sha2() -> None:
    """Add RSA-OAEP-384 and RSA-OAEP-512 to joserfc's JWE registry. Safe to repeat."""
    for model in OAEP_SHA2_MODELS:
        if model.name not in JWERegistry.algorithms["alg"]:
            JWERegistry.register(model)


def build_registry(names: Sequence[str], max_bytes: int) -> JWERegistry:
    """A joserfc JWE registry allowing exactly ``names`` (alg, enc and zip values)."""
    register_rsa_oaep_sha2()
    registry = JWERegistry(algorithms=list(names), strict_check_header=False)
    registry.max_protected_header_length = max_bytes
    registry.max_encrypted_key_length = max_bytes
    registry.max_ciphertext_length = max_bytes
    return registry


def is_nested(header: Mapping[str, Any], plaintext: bytes) -> bool:
    """Return True when the plaintext is itself a compact JWS (a nested JWT)."""
    cty = header.get("cty")
    if isinstance(cty, str) and cty.lower() in NESTED_CONTENT_TYPES:
        return True
    try:
        text = plaintext.decode("ascii").strip()
    except UnicodeDecodeError:
        return False
    return bool(_COMPACT_JWS.match(text))


def encrypt(
    plaintext: bytes,
    key: KeyEntry,
    *,
    alg: str,
    enc: str,
    header: Mapping[str, Any],
    allowed_algs: Sequence[str],
    allowed_encs: Sequence[str],
    max_bytes: int,
    pbes2_count: int = PBES2_COUNT,
) -> str:
    """Encrypt ``plaintext`` to ``key`` as a compact JWE. Never RSA1_5, never compressed."""
    if alg == RSA1_5:
        raise KeyMaterialError("RSA1_5 is never used to encrypt; use RSA-OAEP-256")
    if "zip" in header:
        raise KeyMaterialError("tokens are never compressed before encryption (RFC 8725)")
    permitted = key_management_algorithms(key, [a for a in allowed_algs if a != RSA1_5])
    if alg not in permitted:
        raise KeyMaterialError(
            f"key management algorithm {alg} is not compatible with this key "
            f"(compatible and allowed: {', '.join(permitted) or 'none'})"
        )
    if enc not in allowed_encs:
        raise KeyMaterialError(
            f"content encryption {enc} is not allowed (allowed: {', '.join(allowed_encs)})"
        )
    check_strength(key, alg, enc=enc)
    protected: dict[str, Any] = {"alg": alg, "enc": enc}
    protected.update({k: v for k, v in header.items() if k not in ("alg", "enc")})
    if alg.startswith("PBES2"):
        protected.setdefault("p2c", pbes2_count)
    if key["kid"] is not None:
        protected.setdefault("kid", key["kid"])
    registry = build_registry([alg, enc], max_bytes)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return encrypt_compact(protected, plaintext, key["key"], registry=registry)
        except (JoseError, ValueError, TypeError) as exc:
            raise KeyMaterialError(f"encryption failed: {error_reason(exc)}") from None


def decrypt(
    token: str,
    candidates: Sequence[KeyEntry],
    *,
    header: Mapping[str, Any],
    allowed_algs: Sequence[str],
    allowed_encs: Sequence[str],
    allow_rsa1_5: bool,
    max_bytes: int,
    enforce_minimum: bool = True,
) -> Decrypted:
    """Decrypt a compact JWE with the first candidate key that opens it."""
    alg, enc = header.get("alg"), header.get("enc")
    if not isinstance(alg, str) or not isinstance(enc, str):
        raise DecryptionError("token header lacks alg or enc, so it cannot be decrypted")
    notes: list[str] = []
    algs = [a for a in allowed_algs if a != RSA1_5]
    if alg == RSA1_5:
        if not allow_rsa1_5:
            raise DecryptionError(
                "token uses RSA1_5, which is switched off (jwe.allow_rsa1_5_decrypt)"
            )
        algs.append(RSA1_5)
        notes.append(RSA1_5_WARNING)
    if alg not in algs:
        raise DecryptionError(
            f"key management algorithm {alg} is not allowed (allowed: {', '.join(algs)})"
        )
    if enc not in allowed_encs:
        raise DecryptionError(
            f"content encryption {enc} is not allowed (allowed: {', '.join(allowed_encs)})"
        )
    usable = [e for e in candidates if alg in key_management_algorithms(e, algs)]
    if not usable:
        raise DecryptionError(f"none of the supplied keys can decrypt {alg}")
    names = [alg, enc] + ([COMPRESSION] if header.get("zip") == COMPRESSION else [])
    registry = build_registry(names, max_bytes)
    failures: list[str] = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for entry in usable:
            try:
                check_strength(entry, alg, enc=enc, enforce_minimum=enforce_minimum)
            except KeyMaterialError as exc:
                failures.append(str(exc))
                continue
            try:
                opened = decrypt_compact(token, entry["key"], registry=registry)
            except (JoseError, ValueError, TypeError, InvalidTag) as exc:
                failures.append(f"{describe_ids(entry)}: {error_reason(exc)}")
                continue
            return Decrypted(
                plaintext=opened.plaintext or b"",
                header=dict(opened.headers()),
                key=entry,
                warnings=notes,
            )
    if len(failures) == 1:
        raise DecryptionError(f"cannot decrypt the token: {failures[0]}")
    raise DecryptionError(f"cannot decrypt the token with any of the {len(failures)} keys tried")
