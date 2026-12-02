"""Published vectors (RFC 7520, RFC 8037, RFC 9964) and cross checks with PyJWT and jwcrypto."""

import json
from pathlib import Path
from typing import Any

import pytest

from jwtscope import jwe, jws, keys

from .conftest import (
    MAX,
    MLDSA_CASES,
    NAMED_EDDSA_CASES,
    SIGNING_CASES,
    header_of,
    jose_encrypt,
    jose_sign,
    key_entry,
    private_key,
    secret_entry,
)

VECTORS = Path(__file__).parent / "vectors"
COOKBOOK: dict[str, Any] = json.loads((VECTORS / "rfc7520.json").read_text(encoding="utf-8"))
RFC8037: dict[str, Any] = json.loads((VECTORS / "rfc8037.json").read_text(encoding="utf-8"))
PUBLIC_MEMBERS = ("kty", "kid", "crv", "x", "y", "n", "e")


def _public(jwk: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in jwk.items() if k in PUBLIC_MEMBERS}


def _cookbook_payload() -> bytes:
    return keys.b64url_decode(COOKBOOK["Payload_plaintext_b64_4"], "payload")


@pytest.mark.parametrize(
    ("vector", "key"),
    [
        ("JWS_compact_4_1_3", "RSA_Private_Key_3_4"),
        ("JWS_compact_4_2_3", "RSA_Private_Key_3_4"),
        ("JWS_compact_4_3_3", "EC_Private_Key_3_2"),
        ("JWS_compact_4_4_3", "Symmetric_Key_MAC_3_5"),
    ],
)
def test_rfc7520_signatures_verify(vector: str, key: str) -> None:
    jwk = COOKBOOK[key]
    material = jwk if jwk["kty"] == "oct" else _public(jwk)
    entry = keys.entry_from_jwk(material, "rfc7520")
    token = COOKBOOK[vector]
    match = jws.verify_signature(
        token, [entry], alg=header_of(token)["alg"], allowed=keys.ALL_SIGNING, max_bytes=MAX
    )
    assert match["payload"] == _cookbook_payload()


@pytest.mark.parametrize(
    ("vector", "key"),
    [
        ("JWE_compact_5_1_5", "RSA_key_5_1_1"),
        ("JWE_compact_5_2_5", "RSA_key_5_2_1"),
        ("JWE_compact_5_3_5", "Password_5_3_1"),
        ("JWE_compact_5_4_5", "EC_key_5_4_1"),
        ("JWE_compact_5_5_5", "EC_key_5_5_1"),
        ("JWE_compact_5_6_4", "AES_key_5_6_1"),
        ("JWE_compact_5_7_5", "AES_key_5_7_1"),
        ("JWE_compact_5_8_5", "AES_key_5_8_1"),
        ("JWE_compact_5_9_5", "AES_key_5_8_1"),
    ],
)
def test_rfc7520_encrypted_tokens_decrypt(vector: str, key: str) -> None:
    material = COOKBOOK[key]
    if isinstance(material, str):
        entry = secret_entry(material.encode("utf-8"), password=True)
        expected = COOKBOOK["Payload_plaintext_5_3_1"].encode("utf-8")
    else:
        entry = keys.entry_from_jwk(material, "rfc7520")
        expected = COOKBOOK["Payload_plaintext_5"].encode("utf-8")
    token = COOKBOOK[vector]
    opened = jwe.decrypt(
        token,
        [entry],
        header=header_of(token),
        allowed_algs=keys.ALL_KEY_MANAGEMENT,
        allowed_encs=list(keys.CONTENT_KEY_BYTES),
        allow_rsa1_5=True,
        max_bytes=MAX,
    )
    assert opened["plaintext"] == expected


def test_rfc8037_ed25519_signature_verifies() -> None:
    entry = keys.entry_from_jwk({k: v for k, v in RFC8037["A.1"].items() if k != "d"}, "rfc8037")
    match = jws.verify_signature(
        RFC8037["A.4"]["compact"], [entry], alg="EdDSA", allowed=["EdDSA"], max_bytes=MAX
    )
    assert match["payload"] == RFC8037["A.4"]["payload"].encode()


def test_rfc8037_private_key_reproduces_the_signature() -> None:
    entry = keys.entry_from_jwk(RFC8037["A.1"], "rfc8037")
    signed = jws.sign(
        RFC8037["A.4"]["payload"].encode(),
        entry,
        "EdDSA",
        header={},
        allowed=["EdDSA"],
        max_bytes=MAX,
    )
    assert signed == RFC8037["A.4"]["compact"]


@pytest.mark.parametrize(("family", "alg"), SIGNING_CASES, ids=str)
def test_pyjwt_and_jwtscope_verify_each_other(family: str, alg: str) -> None:
    import jwt

    native = private_key(family)
    theirs = jwt.encode({"sub": "x"}, native, algorithm=alg)
    match = jws.verify_signature(
        theirs, [key_entry(native.public_key())], alg=alg, allowed=[alg], max_bytes=MAX
    )
    assert json.loads(match["payload"]) == {"sub": "x"}
    ours = jose_sign({"sub": "y"}, key_entry(native), alg)
    assert jwt.decode(ours, native.public_key(), algorithms=[alg]) == {"sub": "y"}


@pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
def test_pyjwt_and_jwtscope_agree_on_hmac(alg: str) -> None:
    import jwt

    secret = b"s" * 64
    ours = jose_sign({"n": 1}, secret_entry(secret), alg)
    assert jwt.decode(ours, secret, algorithms=[alg]) == {"n": 1}


def _jwcrypto_key(native: Any) -> Any:
    from jwcrypto import jwk

    return jwk.JWK.from_pyca(native)


@pytest.mark.parametrize(("family", "alg"), NAMED_EDDSA_CASES + MLDSA_CASES, ids=str)
def test_jwcrypto_and_jwtscope_verify_each_other(family: str, alg: str) -> None:
    from jwcrypto import jws as jwcrypto_jws

    native = private_key(family)
    signer = jwcrypto_jws.JWS(b'{"sub":"x"}')
    signer.add_signature(_jwcrypto_key(native), alg=alg, protected=json.dumps({"alg": alg}))
    theirs = signer.serialize(compact=True)
    match = jws.verify_signature(
        theirs, [key_entry(native.public_key())], alg=alg, allowed=[alg], max_bytes=MAX
    )
    assert match["payload"] == b'{"sub":"x"}'
    ours = jose_sign({"sub": "y"}, key_entry(native), alg)
    checker = jwcrypto_jws.JWS()
    checker.deserialize(ours)
    checker.verify(_jwcrypto_key(native.public_key()), alg=alg)
    assert json.loads(checker.payload) == {"sub": "y"}


JWCRYPTO_PAIRS = [
    ("rsa", "RSA-OAEP", "A128CBC-HS256"),
    ("rsa", "RSA-OAEP-256", "A256GCM"),
    ("p256", "ECDH-ES", "A128GCM"),
    ("p384", "ECDH-ES+A192KW", "A192CBC-HS384"),
    ("x25519", "ECDH-ES+A256KW", "A256CBC-HS512"),
    ("oct16", "A128KW", "A192GCM"),
    ("oct32", "A256GCMKW", "A256GCM"),
    ("oct32", "dir", "A128CBC-HS256"),
    ("pw", "PBES2-HS512+A256KW", "A256GCM"),
]


def _pair_keys(family: str) -> tuple[Any, Any, Any]:
    """Return (jwtscope encryption entry, jwtscope decryption entry, jwcrypto key)."""
    from jwcrypto import jwk

    if family == "pw":
        entry = secret_entry(b"correct horse", password=True)
        return entry, entry, jwk.JWK.from_password("correct horse")
    if family.startswith("oct"):
        secret = b"k" * int(family[3:])
        entry = secret_entry(secret)
        return entry, entry, jwk.JWK(kty="oct", k=keys.b64url_encode(secret))
    native = private_key(family)
    return key_entry(native.public_key()), key_entry(native), _jwcrypto_key(native)


@pytest.mark.parametrize(("family", "alg", "enc"), JWCRYPTO_PAIRS, ids=str)
def test_jwcrypto_and_jwtscope_decrypt_each_other(family: str, alg: str, enc: str) -> None:
    from jwcrypto import jwe as jwcrypto_jwe

    to, opener, theirs_key = _pair_keys(family)
    ours = jose_encrypt(b"from jwtscope", to, alg, enc)
    reader = jwcrypto_jwe.JWE()
    reader.deserialize(ours, key=theirs_key)
    assert reader.payload == b"from jwtscope"
    protected = {"alg": alg, "enc": enc}
    if alg.startswith("PBES2"):
        protected["p2c"] = 1000  # type: ignore[assignment]
    writer = jwcrypto_jwe.JWE(b"from jwcrypto", json.dumps(protected))
    writer.add_recipient(theirs_key)
    theirs = writer.serialize(compact=True)
    opened = jwe.decrypt(
        theirs,
        [opener],
        header=header_of(theirs),
        allowed_algs=keys.ALL_KEY_MANAGEMENT,
        allowed_encs=list(keys.CONTENT_KEY_BYTES),
        allow_rsa1_5=False,
        max_bytes=MAX,
    )
    assert opened["plaintext"] == b"from jwcrypto"
