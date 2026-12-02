import json
from pathlib import Path
from typing import Any

import pytest
from joserfc.errors import InvalidKeyTypeError, UnsupportedKeyAlgorithmError
from joserfc.jws import JWSRegistry

from jwtscope import jws, keys, mldsa
from jwtscope.errors import KeyMaterialError, VerificationError

from .conftest import MAX, MLDSA_CASES, b64, jose_sign, key_entry, private_key, write_private

VECTORS: dict[str, dict[str, str]] = json.loads(
    (Path(__file__).parent / "vectors" / "rfc9964.json").read_text(encoding="utf-8")
)
ZERO_SEED = bytes(32)


def _public_jwk(alg: str) -> dict[str, str]:
    raw = bytes.fromhex(VECTORS[alg]["raw_public_key"])
    return {"kty": "AKP", "alg": alg, "pub": b64(raw)}


@pytest.mark.parametrize("alg", sorted(VECTORS))
def test_rfc9964_signatures_verify(alg: str) -> None:
    entry = keys.entry_from_jwk(_public_jwk(alg), "rfc9964")
    token = VECTORS[alg]["jws"]
    match = jws.verify_signature(token, [entry], alg=alg, allowed=keys.ALL_SIGNING, max_bytes=MAX)
    assert match["alg"] == alg
    assert match["header"]["kid"] == VECTORS[alg]["kid"]


@pytest.mark.parametrize("alg", sorted(VECTORS))
def test_rfc9964_thumbprint_and_seed(alg: str) -> None:
    public = mldsa.akp_from_jwk(_public_jwk(alg))
    assert mldsa.thumbprint(public) == VECTORS[alg]["kid"]
    seeded = mldsa.akp_from_jwk({**_public_jwk(alg), "priv": b64(ZERO_SEED)})
    assert seeded["private"] is not None
    assert mldsa.akp_to_jwk(seeded, private=True)["priv"] == b64(ZERO_SEED)
    assert "priv" not in mldsa.akp_to_jwk(seeded)


@pytest.mark.parametrize(("family", "alg"), MLDSA_CASES)
def test_jwk_round_trip_signs_and_verifies(family: str, alg: str) -> None:
    native = private_key(family)
    private_jwk = mldsa.akp_to_jwk(mldsa.akp_from_cryptography(native), private=True)
    signer = keys.entry_from_jwk(private_jwk, "jwk")
    verifier = keys.entry_from_jwk({k: v for k, v in private_jwk.items() if k != "priv"}, "jwk")
    token = jose_sign({"sub": "pq"}, signer, alg)
    assert (
        jws.verify_signature(token, [verifier], alg=alg, allowed=keys.ALL_SIGNING, max_bytes=MAX)[
            "payload"
        ]
        == b'{"sub": "pq"}'
    )


@pytest.mark.parametrize(("family", "alg"), MLDSA_CASES)
def test_pem_and_der_keys_load(family: str, alg: str, tmp_path: Path) -> None:
    native = private_key(family)
    pem = write_private(tmp_path / "pq.pem", native)
    entry = keys.load_key_file(pem, MAX, "sign")["keys"][0]
    assert (entry["kty"], entry["alg"], entry["private"]) == ("AKP", alg, True)
    assert keys.signing_algorithms(entry, keys.ALL_SIGNING) == [alg]


@pytest.mark.parametrize(
    ("jwk", "message"),
    [
        ({"kty": "AKP", "alg": "ML-DSA-99", "pub": "AA"}, "supported: ML-DSA-44"),
        ({"kty": "AKP", "alg": "ML-DSA-44"}, "member pub must be base64url text"),
        ({"kty": "AKP", "alg": "ML-DSA-44", "pub": "!"}, "member pub is not valid base64url"),
        ({"kty": "AKP", "alg": "ML-DSA-44", "pub": "AAAA"}, "not a valid ML-DSA-44 public key"),
    ],
)
def test_bad_akp_keys_are_refused(jwk: dict[str, str], message: str) -> None:
    with pytest.raises(KeyMaterialError, match=message):
        mldsa.akp_from_jwk(jwk)


def test_akp_private_seed_must_fit() -> None:
    public = _public_jwk("ML-DSA-44")
    with pytest.raises(KeyMaterialError, match="must be a 32 byte seed, not 16 bytes"):
        mldsa.akp_from_jwk({**public, "priv": b64(bytes(16))})
    with pytest.raises(KeyMaterialError, match="do not belong together"):
        mldsa.akp_from_jwk({**public, "priv": b64(b"\x01" * 32)})


def test_cryptography_keys_are_wrapped() -> None:
    native = private_key("mldsa65")
    assert mldsa.mldsa_alg_of(native) == "ML-DSA-65"
    assert mldsa.mldsa_alg_of(private_key("p256")) is None
    with pytest.raises(KeyMaterialError, match="is an ML-DSA-65 key, not ML-DSA-44"):
        mldsa.akp_from_cryptography(native, "ML-DSA-44")
    with pytest.raises(KeyMaterialError, match="unsupported key type"):
        mldsa.akp_from_cryptography(private_key("p256"))


def test_algorithm_model_checks_its_key() -> None:
    model = mldsa.ALGORITHM_MODELS[0]
    public = mldsa.akp_from_jwk(_public_jwk("ML-DSA-44"))
    with pytest.raises(InvalidKeyTypeError):
        model.check_key({"kty": "RSA"})
    with pytest.raises(UnsupportedKeyAlgorithmError):
        model.check_key({**public, "alg": "ML-DSA-65"})
    with pytest.raises(KeyMaterialError, match="AKP key is public"):
        model.sign(b"x", public)
    assert model.verify(b"x", b"not a signature", public) is False


def test_wrong_signature_and_weak_registry_use() -> None:
    signer = key_entry(private_key("mldsa44"))
    other = key_entry(private_key("mldsa44").public_key())
    token = jose_sign({"a": 1}, signer, "ML-DSA-44")
    with pytest.raises(VerificationError, match="signature does not match"):
        jws.verify_signature(token, [other], alg="ML-DSA-44", allowed=["ML-DSA-44"], max_bytes=MAX)
    with pytest.raises(VerificationError, match="not permitted for this key"):
        jws.verify_signature(token, [other], alg="ML-DSA-65", allowed=["ML-DSA-65"], max_bytes=MAX)


def test_registration_is_idempotent() -> None:
    mldsa.register_mldsa()
    mldsa.register_mldsa()
    assert all(name in JWSRegistry.algorithms for name in mldsa.ML_DSA_ALGORITHMS)


def test_akp_entry_describes_itself(tmp_path: Path) -> None:
    native: Any = private_key("mldsa87")
    entry = keys.entry_from_native(native.public_key(), "pq.pem", kid="pq")
    assert keys.describe(entry) == "AKP ML-DSA-87 public key, kid pq, from pq.pem"
