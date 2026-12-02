import base64
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from jwtscope import keys
from jwtscope.errors import KeyMaterialError, VerificationError

from .conftest import (
    KeyFiles,
    b64,
    key_entry,
    private_key,
    secret_entry,
    self_signed_certificate,
    write_json,
    write_private,
    write_public,
)

LIMIT = 1 << 20


def _der(certificate: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return bytes(certificate.public_bytes(serialization.Encoding.DER))


def _pem(certificate: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return bytes(certificate.public_bytes(serialization.Encoding.PEM))


def _rsa_jwk(private: Any, **members: Any) -> dict[str, Any]:
    import jwt

    jwk: dict[str, Any] = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    jwk.pop("key_ops", None)
    jwk.update(members)
    return jwk


@pytest.mark.parametrize("form", ["public_pem", "public_der", "certificate_pem", "jwks"])
def test_every_public_form_loads(rsa_keys: KeyFiles, form: str) -> None:
    loaded = keys.load_key_file(getattr(rsa_keys, form), LIMIT, "verify")
    entry = loaded["keys"][0]
    assert (entry["kty"], entry["bits"], entry["private"]) == ("RSA", 2048, False)
    assert form != "certificate_pem" or entry["x5t"] is not None


def test_certificate_exports_load(rsa_private: Any, tmp_path: Path) -> None:
    """AD FS certificates arrive as DER, as PEM with CRLF, or two in one file (rollover)."""
    first = self_signed_certificate(rsa_private, "token signing")
    second = self_signed_certificate(private_key("rsa"), "next token signing")
    der = tmp_path / "signing.cer"
    der.write_bytes(_der(first))
    crlf = tmp_path / "signing-crlf.pem"
    crlf.write_bytes(_pem(first).replace(b"\n", b"\r\n"))
    both = tmp_path / "both.pem"
    both.write_bytes(_pem(first) + b"\n" + _pem(second))
    expected = keys.certificate_thumbprints(_der(first))
    for path in (der, crlf):
        entry = keys.load_key_file(path, LIMIT, "verify")["keys"][0]
        assert (entry["x5t"], entry["x5t_s256"]) == expected
    rollover = keys.load_key_file(both, LIMIT, "verify")["keys"]
    assert [k["x5t"] for k in rollover] == [
        expected[0],
        keys.certificate_thumbprints(_der(second))[0],
    ]
    assert [k["source"] for k in rollover] == ["both.pem block 1", "both.pem block 2"]


def test_entra_shaped_jwks_with_extra_members_loads(rsa_private: Any, tmp_path: Path) -> None:
    certificate = self_signed_certificate(rsa_private)
    x5c = base64.b64encode(_der(certificate)).decode()
    x5t, _ = keys.certificate_thumbprints(_der(certificate))
    entra = {
        "keys": [
            _rsa_jwk(
                rsa_private,
                kid="nOo3ZDrODXEK1jKWhXslHR_KXEg",
                use="sig",
                x5t=x5t,
                x5c=[x5c],
                issuer="https://login.microsoftonline.com/{tenantid}/v2.0",
                cloud_instance_name="microsoftonline.com",
            ),
            _rsa_jwk(rsa_private, kid="no-thumbprint", use="sig", x5c=[x5c]),
        ]
    }
    loaded = keys.parse_key_text(json.dumps(entra), "entra.json", "verify")
    assert loaded["warnings"] == []
    assert [k["kid"] for k in loaded["keys"]] == ["nOo3ZDrODXEK1jKWhXslHR_KXEg", "no-thumbprint"]
    assert [k["x5t"] for k in loaded["keys"]] == [x5t, x5t]
    assert write_json(tmp_path / "entra.json", entra).stat().st_size > 0


def test_unusable_members_are_skipped_with_warnings(rsa_private: Any) -> None:
    good = _rsa_jwk(rsa_private, kid="good")
    document = {
        "keys": [
            "not an object",
            {"kty": "XYZ", "kid": "odd"},
            _rsa_jwk(rsa_private, kid="enc", use="enc"),
            _rsa_jwk(rsa_private, kid="ops", key_ops=["encrypt"]),
            {"kty": "EC", "crv": "P-192", "x": "AA", "y": "AA", "kid": "curve"},
            good,
        ]
    }
    loaded = keys.parse_key_text(json.dumps(document), "set.json", "verify")
    assert [k["kid"] for k in loaded["keys"]] == ["good"]
    reasons = "\n".join(loaded["warnings"])
    assert "skipped key 1 in set.json: it is not a JSON object" in reasons
    assert "key 2 (kid odd)" in reasons and "unsupported key type 'XYZ'" in reasons
    assert "it is marked use enc" in reasons
    assert "its key_ops do not include verify" in reasons
    assert "key 5 (kid curve)" in reasons


def test_key_set_without_a_usable_key_gives_the_reasons(rsa_private: Any) -> None:
    document = {"keys": [_rsa_jwk(rsa_private, use="enc")]}
    with pytest.raises(KeyMaterialError, match=r"holds no key that can verify.*use enc\)$"):
        keys.parse_key_text(json.dumps(document), "set.json", "verify")
    many = {"keys": [_rsa_jwk(rsa_private, use="enc", kid=str(n)) for n in range(5)]}
    with pytest.raises(
        KeyMaterialError, match=r"kid 2\) in set.json: it is marked use enc; and 2 more"
    ):
        keys.parse_key_text(json.dumps(many), "set.json", "verify")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("not json", "not valid JSON"),
        ("[1]", "JWKS object with a keys list"),
        ('{"keys": 5}', "must be a list"),
        ('{"keys": []}', "holds no key"),
        ('{"keys": [{"kty": "RSA", "n": "!!"}]}', "holds no key"),
        ('{"kty": "oct", "k": ""}', "holds no key"),
    ],
)
def test_bad_key_text_is_refused(text: str, message: str) -> None:
    with pytest.raises(KeyMaterialError, match=message):
        keys.parse_key_text(text, "keys.json", "verify")


def test_private_material_is_refused_where_only_public_keys_belong(
    rsa_keys: KeyFiles, tmp_path: Path
) -> None:
    import jwt

    private_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_keys.private))
    jwk = write_json(tmp_path / "private.jwk", private_jwk)
    der = write_private(tmp_path / "private.der", rsa_keys.private, der=True)
    for path in (jwk, rsa_keys.private_pem, der):
        for purpose in ("verify", "encrypt"):
            with pytest.raises(KeyMaterialError, match=f"{path.name} holds a private key"):
                keys.load_key_file(path, LIMIT, purpose)  # type: ignore[arg-type]


def test_private_keys_load_for_signing_and_decryption(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization

    rsa = private_key("rsa")
    traditional = tmp_path / "rsa.pem"
    traditional.write_bytes(
        rsa.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    assert keys.load_key_file(traditional, LIMIT, "sign")["keys"][0]["private"] is True
    der = write_private(tmp_path / "ec.der", private_key("p256"), der=True)
    assert keys.load_key_file(der, LIMIT, "decrypt")["keys"][0]["curve"] == "P-256"
    locked = write_private(tmp_path / "locked.pem", rsa, b"pw")
    assert keys.load_key_file(locked, LIMIT, "sign", password=b"pw")["keys"][0]["bits"] == 2048
    with pytest.raises(KeyMaterialError, match="password"):
        keys.load_key_file(locked, LIMIT, "sign")
    locked_der = write_private(tmp_path / "locked.der", rsa, b"pw", der=True)
    with pytest.raises(KeyMaterialError, match="password"):
        keys.load_key_file(locked_der, LIMIT, "decrypt")
    with pytest.raises(KeyMaterialError, match="holds a private key"):
        keys.load_key_file(locked_der, LIMIT, "verify")


def test_public_keys_cannot_sign_or_decrypt(rsa_keys: KeyFiles) -> None:
    with pytest.raises(KeyMaterialError, match=r"signing needs a private key, but public\.pem"):
        keys.load_key_file(rsa_keys.public_pem, LIMIT, "sign")
    with pytest.raises(KeyMaterialError, match="decrypting needs a private key"):
        keys.load_key_file(rsa_keys.public_der, LIMIT, "decrypt")
    with pytest.raises(KeyMaterialError, match="it is a public key"):
        keys.load_key_file(rsa_keys.jwks, LIMIT, "sign")


def test_damaged_and_unknown_files_are_refused(tmp_path: Path) -> None:
    damaged = tmp_path / "damaged.pem"
    damaged.write_bytes(b"-----BEGIN PUBLIC KEY-----\nAAAA\n")
    with pytest.raises(KeyMaterialError, match="damaged PEM block"):
        keys.load_key_file(damaged, LIMIT, "verify")
    junk = tmp_path / "junk"
    junk.write_bytes(b"\x00\x01junk")
    with pytest.raises(KeyMaterialError, match="not a PEM or DER key"):
        keys.load_key_file(junk, LIMIT, "verify")
    invalid = tmp_path / "invalid.pem"
    invalid.write_bytes(b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")
    with pytest.raises(KeyMaterialError, match="is not a valid public key"):
        keys.load_key_file(invalid, LIMIT, "verify")


def test_pem_blocks_that_are_not_keys_are_skipped(rsa_keys: KeyFiles, tmp_path: Path) -> None:
    path = tmp_path / "mixed.pem"
    path.write_bytes(
        b"-----BEGIN NOTE-----\nAAAA\n-----END NOTE-----\n" + rsa_keys.public_pem.read_bytes()
    )
    loaded = keys.load_key_file(path, LIMIT, "verify")
    assert len(loaded["keys"]) == 1
    assert loaded["warnings"] == ["skipped mixed.pem block 1: a note is not a key"]


def test_files_with_keys_that_cannot_serve_the_purpose(tmp_path: Path) -> None:
    exchange = write_public(tmp_path / "x25519.pem", private_key("x25519"))
    with pytest.raises(KeyMaterialError, match="OKP X25519 keys cannot verify signatures"):
        keys.load_key_file(exchange, LIMIT, "verify")
    assert keys.load_key_file(exchange, LIMIT, "encrypt")["keys"][0]["curve"] == "X25519"
    signer = write_public(tmp_path / "ed.pem", private_key("ed25519"))
    with pytest.raises(KeyMaterialError, match="OKP Ed25519 keys cannot encrypt tokens"):
        keys.load_key_file(signer, LIMIT, "encrypt")


@pytest.mark.filterwarnings("ignore::cryptography.utils.CryptographyDeprecationWarning")
def test_unsupported_key_types_are_named(tmp_path: Path) -> None:
    from cryptography.hazmat.primitives.asymmetric import dsa, ec

    brainpool = write_public(tmp_path / "bp.pem", ec.generate_private_key(ec.BrainpoolP256R1()))
    with pytest.raises(KeyMaterialError, match="unsupported elliptic curve brainpoolP256r1"):
        keys.load_key_file(brainpool, LIMIT, "verify")
    old = write_public(tmp_path / "dsa.pem", dsa.generate_private_key(key_size=2048))
    with pytest.raises(KeyMaterialError, match="unsupported key type"):
        keys.load_key_file(old, LIMIT, "verify")


def test_oct_jwk_is_a_shared_key(tmp_path: Path) -> None:
    document = {"kty": "oct", "k": b64(b"k" * 32), "kid": "hmac", "alg": "HS256"}
    entry = keys.load_key_file(write_json(tmp_path / "oct.jwk", document), LIMIT, "verify")["keys"][
        0
    ]
    assert (entry["kty"], entry["bits"], entry["alg"], entry["kid"]) == (
        "oct",
        256,
        "HS256",
        "hmac",
    )
    with pytest.raises(KeyMaterialError, match="symmetric"):
        keys.entry_from_jwk(document, "x", allow_oct=False)
    with pytest.raises(KeyMaterialError, match="not valid base64url"):
        keys.entry_from_jwk({"kty": "oct", "k": "a"}, "x")


def test_key_files_combine_in_order(rsa_keys: KeyFiles, ec_keys: KeyFiles) -> None:
    loaded = keys.load_key_files([rsa_keys.public_pem, ec_keys.jwks], LIMIT, "verify")
    assert [k["kty"] for k in loaded["keys"]] == ["RSA", "EC"]
    assert any("use enc" in w for w in loaded["warnings"])
    with pytest.raises(KeyMaterialError, match="no key was supplied"):
        keys.load_key_files([], LIMIT, "verify")


def _entry(kid: str | None = None, x5t: str | None = None, s256: str | None = None) -> Any:
    return {**secret_entry(b"k" * 32), "kty": "RSA", "kid": kid, "x5t": x5t, "x5t_s256": s256}


def test_select_keys_prefers_kid_then_thumbprints() -> None:
    a, b = _entry(kid="a"), _entry(kid="b")
    by_x5t, by_s256 = _entry(x5t="T1"), _entry(s256="S1")
    plain = _entry()
    assert keys.select_keys([a, b], {"kid": "b"}) == [b]
    assert keys.select_keys([a, by_x5t], {"x5t": "T1"}) == [by_x5t]
    assert keys.select_keys([a, by_s256], {"x5t#S256": "S1"}) == [by_s256]
    assert keys.select_keys([a, by_x5t], {"kid": "T1"}) == [by_x5t]
    assert keys.select_keys([a, plain], {"kid": "zzz"}) == [plain]
    assert keys.select_keys([a, b], {}) == [a, b]
    with pytest.raises(VerificationError, match="no loaded key matches the token's kid c, x5t T9"):
        keys.select_keys([a, b], {"kid": "c", "x5t": "T9"})
    with pytest.raises(KeyMaterialError, match="no key was supplied"):
        keys.select_keys([], {})


def test_algorithms_follow_the_key_type(rsa_private: Any) -> None:
    rsa = key_entry(rsa_private)
    assert keys.signing_algorithms(rsa, ["RS256", "PS256", "ES256", "HS256", "none"]) == [
        "RS256",
        "PS256",
    ]
    assert keys.signing_algorithms({**rsa, "alg": "PS256"}, keys.ALL_SIGNING) == ["PS256"]
    assert keys.signing_algorithms(key_entry(private_key("k256")), keys.ALL_SIGNING) == ["ES256K"]
    assert keys.signing_algorithms(key_entry(private_key("ed448")), keys.ALL_SIGNING) == [
        "EdDSA",
        "Ed448",
    ]
    assert keys.signing_algorithms(secret_entry(b"k" * 32), keys.ALL_SIGNING) == [
        "HS256",
        "HS384",
        "HS512",
    ]
    assert keys.signing_algorithms(secret_entry(b"pw", password=True), keys.ALL_SIGNING) == []
    assert keys.key_management_algorithms(secret_entry(b"k" * 16), keys.ALL_KEY_MANAGEMENT) == [
        "dir",
        "A128KW",
        "A128GCMKW",
    ]
    assert keys.key_management_algorithms(
        secret_entry(b"pw", password=True), keys.ALL_KEY_MANAGEMENT
    ) == list(keys.PBES2_KEY_MANAGEMENT)
    assert keys.key_management_algorithms(key_entry(private_key("x448")), ["ECDH-ES"]) == [
        "ECDH-ES"
    ]
    assert keys.key_management_algorithms(key_entry(private_key("ed25519")), ["ECDH-ES"]) == []
    direct = {**secret_entry(b"k" * 16), "alg": "A128GCM"}
    assert keys.key_management_algorithms(direct, keys.ALL_KEY_MANAGEMENT) == ["dir"]


def test_strength_messages_name_the_measured_size() -> None:
    weak = key_entry(private_key("rsa1024"))
    with pytest.raises(KeyMaterialError, match="RSA key is 1024 bits; RS256 needs at least 2048"):
        keys.check_strength(weak, "RS256")
    keys.check_strength(weak, "RS256", enforce_minimum=False)
    with pytest.raises(KeyMaterialError, match="HMAC secret is 16 bytes; HS256 needs at least 32"):
        keys.check_strength(secret_entry(b"k" * 16), "HS256")
    with pytest.raises(KeyMaterialError, match="A128KW needs a 16 byte key; this key is 32 bytes"):
        keys.check_strength(secret_entry(b"k" * 32), "A128KW")
    with pytest.raises(
        KeyMaterialError, match="dir with A128GCM needs a 16 byte key; this key is 32 bytes"
    ):
        keys.check_strength(secret_entry(b"k" * 32), "dir", enc="A128GCM")
    keys.check_strength(secret_entry(b"pw", password=True), "PBES2-HS256+A128KW")


def test_descriptions_carry_no_key_material(rsa_private: Any) -> None:
    from jwtscope.mldsa import akp_from_cryptography

    assert keys.describe(key_entry(rsa_private.public_key(), kid="k1", source="a.pem")) == (
        "RSA 2048 bit public key, kid k1, from a.pem"
    )
    assert keys.describe(key_entry(private_key("p256"))) == "EC P-256 private key, from test"
    assert keys.describe(secret_entry(b"k" * 32)) == "256 bit symmetric key, from test secret"
    assert keys.describe_type(secret_entry(b"pw", password=True)) == "password"
    mldsa = key_entry(private_key("mldsa44").public_key())
    assert keys.describe_type(mldsa) == "AKP ML-DSA-44"
    assert akp_from_cryptography(mldsa["key"]["public"])["alg"] == "ML-DSA-44"
    assert keys.describe_ids(_entry(x5t="T", s256="S")) == "x5t T, x5t#S256 S"


def test_an_x5t_equal_to_the_kid_is_named_once() -> None:
    assert keys.describe_ids(_entry(kid="K", x5t="K")) == "kid K"
    assert keys.describe_ids(_entry(kid="K", x5t="T")) == "kid K, x5t T"


def test_long_key_lists_are_shortened() -> None:
    entries = [_entry(kid=f"k{i}") for i in range(7)]
    assert keys.describe_key_list(entries) == "kid k0; kid k1; kid k2; kid k3; kid k4; and 2 more"
    assert keys.describe_key_list(entries[:5]) == "kid k0; kid k1; kid k2; kid k3; kid k4"


@pytest.mark.parametrize(
    ("encoding", "stored", "expected"),
    [
        ("utf8", b"k" * 32 + b"\n", b"k" * 32),
        ("utf8", b"k" * 32 + b"\r\n", b"k" * 32),
        ("hex", (b"\x01" * 32).hex().encode(), b"\x01" * 32),
        ("base64", base64.b64encode(b"\x01" * 32), b"\x01" * 32),
        ("base64url", b64(b"\xfb" * 32).encode(), b"\xfb" * 32),
    ],
)
def test_secret_files_and_encodings(
    encoding: str, stored: bytes, expected: bytes, tmp_path: Path
) -> None:
    path = tmp_path / "secret"
    path.write_bytes(stored)
    entry = keys.load_secret(None, path, {}, 100, encoding)
    assert entry is not None and entry["key"].raw_value == expected


def test_secret_edge_cases(tmp_path: Path) -> None:
    assert keys.load_secret(None, None, {}, 10) is None
    with pytest.raises(KeyMaterialError, match="not set or is empty"):
        keys.load_secret("UNSET_42", None, {}, 10)
    assert keys.load_secret("S", None, {"S": "value"}, 10)["source"] == "environment variable S"  # type: ignore[index]
    path = tmp_path / "s"
    path.write_bytes(b"\n")
    with pytest.raises(KeyMaterialError, match="empty"):
        keys.load_secret(None, path, {}, 100)
    with pytest.raises(KeyMaterialError, match="not valid hex"):
        keys.decode_secret(b"zz", "hex")
    with pytest.raises(KeyMaterialError, match="unknown secret encoding"):
        keys.decode_secret(b"zz", "rot13")
    password = keys.password_key("PW", {"PW": "correct horse"})
    assert password["password"] and password["source"] == "password in environment variable PW"
    with pytest.raises(KeyMaterialError, match="PW is not set"):
        keys.password_key("PW", {})


def test_missing_crypto_extra_gives_the_install_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "joserfc", None)
    with pytest.raises(KeyMaterialError, match=r'pip install "jwtscope\[crypto\]"'):
        keys.require_crypto()


def test_helpers() -> None:
    with pytest.raises(KeyMaterialError, match="x is not valid base64url"):
        keys.b64url_decode("a", "x")
    assert keys.b64url_encode(b"\xfb\xff") == "-_8"
    assert keys.error_reason(ValueError("")) == "ValueError"
