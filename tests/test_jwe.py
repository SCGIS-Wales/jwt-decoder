import json
import warnings
from typing import Any

import pytest

from jwtscope import jwe, keys
from jwtscope.errors import DecryptionError, KeyMaterialError

from .conftest import MAX, b64, header_of, jose_encrypt, key_entry, private_key, secret_entry

ENCS = list(keys.CONTENT_KEY_BYTES)
PLAINTEXT = b"eyJhbGciOiJSUzI1NiJ9.e30.c2ln"

# (key family, key management algorithm); "oct16" is a 16 byte shared key, "pw" a password
KEY_CASES = [
    ("rsa", "RSA-OAEP"),
    ("rsa", "RSA-OAEP-256"),
    ("rsa", "RSA-OAEP-384"),
    ("rsa", "RSA-OAEP-512"),
    ("p256", "ECDH-ES"),
    ("p256", "ECDH-ES+A128KW"),
    ("p256", "ECDH-ES+A192KW"),
    ("p256", "ECDH-ES+A256KW"),
    ("p384", "ECDH-ES+A256KW"),
    ("p521", "ECDH-ES"),
    ("x25519", "ECDH-ES"),
    ("x25519", "ECDH-ES+A128KW"),
    ("x448", "ECDH-ES+A256KW"),
    ("oct16", "A128KW"),
    ("oct24", "A192KW"),
    ("oct32", "A256KW"),
    ("oct16", "A128GCMKW"),
    ("oct24", "A192GCMKW"),
    ("oct32", "A256GCMKW"),
    ("pw", "PBES2-HS256+A128KW"),
    ("pw", "PBES2-HS384+A192KW"),
    ("pw", "PBES2-HS512+A256KW"),
]


def _keys(family: str) -> tuple[Any, Any]:
    """Return (encryption key, decryption key) entries for ``family``."""
    if family == "pw":
        entry = secret_entry(b"correct horse battery staple", password=True)
        return entry, entry
    if family.startswith("oct"):
        entry = secret_entry(b"k" * int(family[3:]))
        return entry, entry
    native = private_key(family)
    return key_entry(native.public_key(), kid="r1"), key_entry(native, kid="r1")


def _decrypt(token: str, candidates: list[Any], **options: Any) -> Any:
    settings: dict[str, Any] = {
        "header": header_of(token),
        "allowed_algs": keys.ALL_KEY_MANAGEMENT,
        "allowed_encs": ENCS,
        "allow_rsa1_5": False,
        "max_bytes": MAX,
        **options,
    }
    return jwe.decrypt(token, candidates, **settings)


@pytest.mark.parametrize("enc", ENCS)
@pytest.mark.parametrize(("family", "alg"), KEY_CASES, ids=str)
def test_every_key_and_content_algorithm_pair_round_trips(family: str, alg: str, enc: str) -> None:
    to, opener = _keys(family)
    token = jose_encrypt(PLAINTEXT, to, alg, enc, {"cty": "JWT"})
    header = header_of(token)
    assert (header["alg"], header["enc"], header["cty"]) == (alg, enc, "JWT")
    assert "zip" not in header
    opened = _decrypt(token, [opener])
    assert opened["plaintext"] == PLAINTEXT
    assert opened["warnings"] == []


@pytest.mark.parametrize("enc", ENCS)
def test_direct_encryption_uses_a_key_of_the_content_size(enc: str) -> None:
    entry = secret_entry(b"d" * keys.CONTENT_KEY_BYTES[enc])
    assert _decrypt(jose_encrypt(PLAINTEXT, entry, "dir", enc), [entry])["plaintext"] == PLAINTEXT


def test_pbes2_tokens_carry_the_configured_count() -> None:
    password = secret_entry(b"pw", password=True)
    token = jwe.encrypt(
        b"x",
        password,
        alg="PBES2-HS256+A128KW",
        enc="A128GCM",
        header={},
        allowed_algs=keys.ALL_KEY_MANAGEMENT,
        allowed_encs=ENCS,
        max_bytes=MAX,
    )
    assert header_of(token)["p2c"] == jwe.PBES2_COUNT


def test_pbes2_count_above_the_limit_is_refused() -> None:
    password = secret_entry(b"pw", password=True)
    token = jose_encrypt(b"x", password, "PBES2-HS256+A128KW", "A128GCM")
    header = {**header_of(token), "p2c": 300_001}
    forged = ".".join([b64(json.dumps(header).encode()), *token.split(".")[1:]])
    with pytest.raises(DecryptionError, match="cannot decrypt the token"):
        _decrypt(forged, [password])


def _rsa1_5_token(public: Any) -> str:
    from joserfc.jwe import JWERegistry, encrypt_compact

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return encrypt_compact(
            {"alg": "RSA1_5", "enc": "A128CBC-HS256"},
            PLAINTEXT,
            public["key"],
            registry=JWERegistry(algorithms=["RSA1_5", "A128CBC-HS256"]),
        )


def test_rsa1_5_is_decrypted_only_when_allowed_and_warned_about(rsa_private: Any) -> None:
    token = _rsa1_5_token(key_entry(rsa_private.public_key()))
    with pytest.raises(DecryptionError, match="switched off"):
        _decrypt(token, [key_entry(rsa_private)])
    opened = _decrypt(token, [key_entry(rsa_private)], allow_rsa1_5=True)
    assert opened["plaintext"] == PLAINTEXT
    assert opened["warnings"] == [jwe.RSA1_5_WARNING]


def test_rsa1_5_and_compression_are_never_produced(rsa_private: Any) -> None:
    public = key_entry(rsa_private.public_key())
    with pytest.raises(KeyMaterialError, match="RSA1_5 is never used to encrypt"):
        jose_encrypt(b"x", public, "RSA1_5")
    with pytest.raises(KeyMaterialError, match="never compressed"):
        jose_encrypt(b"x", public, "RSA-OAEP-256", header={"zip": "DEF"})


def test_compressed_token_is_decrypted() -> None:
    from joserfc.jwe import JWERegistry, encrypt_compact

    entry = secret_entry(b"k" * 16)
    token = encrypt_compact(
        {"alg": "A128KW", "enc": "A128GCM", "zip": "DEF"},
        b"a" * 2000,
        entry["key"],
        registry=JWERegistry(algorithms=["A128KW", "A128GCM", "DEF"]),
    )
    assert _decrypt(token, [entry])["plaintext"] == b"a" * 2000


def test_encryption_refusals(rsa_private: Any) -> None:
    public = key_entry(rsa_private.public_key())
    with pytest.raises(KeyMaterialError, match=r"A128KW is not compatible.*RSA-OAEP, "):
        jose_encrypt(b"x", public, "A128KW")
    with pytest.raises(KeyMaterialError, match="content encryption A1GCM is not allowed"):
        jose_encrypt(b"x", public, "RSA-OAEP", "A1GCM")
    with pytest.raises(KeyMaterialError, match="dir with A128GCM needs a 16 byte key"):
        jose_encrypt(b"x", secret_entry(b"k" * 32), "dir", "A128GCM")
    with pytest.raises(KeyMaterialError, match="RSA key is 1024 bits"):
        jose_encrypt(b"x", key_entry(private_key("rsa1024").public_key()), "RSA-OAEP")
    with pytest.raises(KeyMaterialError, match="encryption failed"):
        jose_encrypt(b"x", public, "RSA-OAEP", header={"crit": ["unknown"]})


def test_decryption_refusals(rsa_private: Any) -> None:
    public = key_entry(rsa_private.public_key())
    token = jose_encrypt(PLAINTEXT, public, "RSA-OAEP-256")
    with pytest.raises(DecryptionError, match="lacks alg or enc"):
        _decrypt(token, [key_entry(rsa_private)], header={"alg": "RSA-OAEP-256"})
    with pytest.raises(DecryptionError, match="RSA-OAEP-256 is not allowed"):
        _decrypt(token, [key_entry(rsa_private)], allowed_algs=["RSA-OAEP"])
    with pytest.raises(DecryptionError, match="A256GCM is not allowed"):
        _decrypt(token, [key_entry(rsa_private)], allowed_encs=["A128GCM"])
    with pytest.raises(DecryptionError, match="none of the supplied keys can decrypt RSA-OAEP-256"):
        _decrypt(token, [secret_entry(b"k" * 32)])


def test_wrong_and_weak_keys_explain_themselves(rsa_private: Any) -> None:
    token = jose_encrypt(PLAINTEXT, key_entry(rsa_private.public_key()), "RSA-OAEP-256")
    wrong = key_entry(private_key("rsa"), kid="old")
    with pytest.raises(DecryptionError, match=r"cannot decrypt the token: kid old: "):
        _decrypt(token, [wrong])
    with pytest.raises(DecryptionError, match="with any of the 2 keys tried"):
        _decrypt(token, [wrong, wrong])
    with pytest.raises(DecryptionError, match="RSA key is 1024 bits"):
        _decrypt(token, [key_entry(private_key("rsa1024"))])
    assert _decrypt(token, [wrong, key_entry(rsa_private)])["plaintext"] == PLAINTEXT


def test_oversized_tokens_are_refused(rsa_private: Any) -> None:
    token = jose_encrypt(b"x" * 4000, key_entry(rsa_private.public_key()), "RSA-OAEP-256")
    with pytest.raises(DecryptionError, match="cannot decrypt the token"):
        _decrypt(token, [key_entry(rsa_private)], max_bytes=1024)


@pytest.mark.parametrize(
    ("header", "plaintext", "nested"),
    [
        ({"cty": "JWT"}, b"anything", True),
        ({"cty": "application/jwt"}, b"anything", True),
        ({}, PLAINTEXT, True),
        ({}, b'{"sub": "a"}', False),
        ({}, b"\xff\xfe", False),
    ],
)
def test_nested_tokens_are_recognised(
    header: dict[str, str], plaintext: bytes, nested: bool
) -> None:
    assert jwe.is_nested(header, plaintext) is nested


def test_extra_rsa_oaep_models_register_once() -> None:
    from joserfc.jwe import JWERegistry

    jwe.register_rsa_oaep_sha2()
    jwe.register_rsa_oaep_sha2()
    assert {"RSA-OAEP-384", "RSA-OAEP-512"} <= set(JWERegistry.algorithms["alg"])


@pytest.mark.parametrize("alg", ["RSA-OAEP-384", "RSA-OAEP-512"])
def test_extra_rsa_oaep_models_refuse_the_wrong_key(rsa_private: Any, alg: str) -> None:
    token = jose_encrypt(PLAINTEXT, key_entry(rsa_private.public_key()), alg)
    with pytest.raises(DecryptionError, match="cannot decrypt the token"):
        _decrypt(token, [key_entry(private_key("rsa"))])
