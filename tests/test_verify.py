import json
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from jwtscope.cli import main
from jwtscope.constants import EXIT_INPUT_ERROR, EXIT_OK, EXIT_USAGE, EXIT_VERIFY_FAILED
from jwtscope.errors import KeyMaterialError, VerificationError
from jwtscope.verify import (
    KeyEntry,
    algorithms_for_key,
    decode_secret,
    keys_from_text,
    load_hmac_secret,
    load_public_keys,
    parse_jwks,
    select_key,
    verify_token,
)

from .conftest import FUTURE, KeyFiles, _write_keys, hmac_forge, make_token, sign


def _private_key(family: str) -> Any:
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

    return {
        "rsa": lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "p256": lambda: ec.generate_private_key(ec.SECP256R1()),
        "p384": lambda: ec.generate_private_key(ec.SECP384R1()),
        "p521": lambda: ec.generate_private_key(ec.SECP521R1()),
        "k256": lambda: ec.generate_private_key(ec.SECP256K1()),
        "ed25519": ed25519.Ed25519PrivateKey.generate,
        "ed448": ed448.Ed448PrivateKey.generate,
    }[family]()


ASYMMETRIC_CASES = [
    ("rsa", "RS256"),
    ("rsa", "RS384"),
    ("rsa", "RS512"),
    ("rsa", "PS256"),
    ("rsa", "PS384"),
    ("rsa", "PS512"),
    ("p256", "ES256"),
    ("p384", "ES384"),
    ("p521", "ES512"),
    ("k256", "ES256K"),
    ("ed25519", "EdDSA"),
    ("ed448", "EdDSA"),
]


@pytest.mark.parametrize(("family", "alg"), ASYMMETRIC_CASES)
@pytest.mark.parametrize("form", ["public_pem", "public_der", "certificate_pem", "jwks"])
def test_every_asymmetric_algorithm_verifies(
    family: str, alg: str, form: str, tmp_path: Path
) -> None:
    private = _private_key(family)
    files = _write_keys(tmp_path, private, "kx", alg)
    token = sign({"sub": "a", "exp": FUTURE}, private, alg, kid="kx")
    option = "--jwks" if form == "jwks" else "--key"
    assert main(["verify", token, option, str(getattr(files, form))]) == EXIT_OK


@pytest.mark.parametrize(("alg", "size"), [("HS256", 32), ("HS384", 48), ("HS512", 64)])
def test_every_hmac_algorithm_verifies(
    alg: str, size: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "s" * size
    monkeypatch.setenv("JWT_SECRET", secret)
    token = sign({"exp": FUTURE}, secret, alg)
    assert main(["verify", token, "--secret-env", "JWT_SECRET"]) == EXIT_OK


def test_rs256_token_verifies_with_pem_public_key(rsa_keys: KeyFiles) -> None:
    token = sign({"sub": "a", "exp": FUTURE}, rsa_keys.private, "RS256")
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_OK


def test_token_verifies_with_x509_certificate(rsa_keys: KeyFiles) -> None:
    token = sign({"sub": "a", "exp": FUTURE}, rsa_keys.private, "PS256")
    assert main(["verify", token, "--key", str(rsa_keys.certificate_pem)]) == EXIT_OK


def test_jwks_key_is_selected_by_kid(ec_keys: KeyFiles) -> None:
    token = sign({"sub": "a", "exp": FUTURE}, ec_keys.private, "ES256", kid="k2")
    assert main(["verify", token, "--jwks", str(ec_keys.jwks)]) == EXIT_OK


def test_single_jwk_file_as_key(ed25519_keys: KeyFiles, tmp_path: Path) -> None:
    jwk = json.loads(ed25519_keys.jwks.read_text())["keys"][1]
    path = tmp_path / "one.jwk"
    path.write_text(json.dumps(jwk))
    token = sign({"exp": FUTURE}, ed25519_keys.private, "EdDSA", kid="k3")
    assert main(["verify", token, "--key", str(path)]) == EXIT_OK


def test_algorithm_confusion_is_rejected(
    rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    forged = hmac_forge({"sub": "admin", "exp": FUTURE}, secret=rsa_keys.public_pem.read_bytes())
    assert main(["verify", forged, "--key", str(rsa_keys.public_pem)]) == EXIT_VERIFY_FAILED
    assert "not permitted for this key" in capsys.readouterr().err


def test_unsigned_token_is_rejected(rsa_keys: KeyFiles) -> None:
    token = make_token({"alg": "none"}, {"sub": "a", "exp": FUTURE}, signature="")
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_VERIFY_FAILED


def test_wrong_key_fails_but_still_shows_claims(
    rsa_keys: KeyFiles, other_rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    token = sign({"sub": "visible", "exp": FUTURE}, other_rsa_keys.private, "RS256")
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_VERIFY_FAILED
    captured = capsys.readouterr()
    assert "visible" in captured.out
    assert "signature does not match" in captured.err


def test_expiry_has_no_hidden_leeway(rsa_keys: KeyFiles) -> None:
    token = sign({"exp": int(time.time()) - 5}, rsa_keys.private, "RS256")
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_VERIFY_FAILED
    assert main(["verify", token, "--key", str(rsa_keys.public_pem), "--leeway", "30"]) == EXIT_OK


def test_not_yet_valid_is_rejected(rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]) -> None:
    token = sign({"nbf": FUTURE, "exp": FUTURE + 60}, rsa_keys.private, "RS256")
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_VERIFY_FAILED
    assert "not yet valid" in capsys.readouterr().err


def test_audience_is_checked_only_when_requested(
    rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    token = sign({"aud": "api://a", "exp": FUTURE}, rsa_keys.private, "RS256")
    key = str(rsa_keys.public_pem)
    assert main(["verify", token, "--key", key, "--aud", "api://b"]) == EXIT_VERIFY_FAILED
    capsys.readouterr()
    assert main(["verify", token, "--key", key, "--json"]) == EXIT_OK
    signature = json.loads(capsys.readouterr().out)["signature"]
    assert signature["verified"] is True
    assert signature["checks"]["aud"] == "not checked"
    assert signature["checks"]["signature"] == "ok"
    assert main(["verify", token, "--key", key, "--aud", "api://a", "--json"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["signature"]["checks"]["aud"] == "ok"


def test_issuer_is_checked(rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]) -> None:
    token = sign({"iss": "https://a", "exp": FUTURE}, rsa_keys.private, "RS256")
    key = str(rsa_keys.public_pem)
    assert main(["verify", token, "--key", key, "--iss", "https://b"]) == EXIT_VERIFY_FAILED
    assert "issuer mismatch" in capsys.readouterr().err
    assert main(["verify", token, "--key", key, "--iss", "https://a"]) == EXIT_OK


def test_verified_text_banner(rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]) -> None:
    token = sign({"exp": FUTURE}, rsa_keys.private, "RS256", kid="k1")
    assert main(["verify", token, "--jwks", str(rsa_keys.jwks), "--no-colour"]) == EXIT_OK
    assert "signature VERIFIED (RS256, kid k1)" in capsys.readouterr().out


def test_hmac_secret_comes_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JWT_SECRET", "s" * 32)
    token = sign({"exp": FUTURE}, "s" * 32, "HS256")
    assert main(["verify", token, "--secret-env", "JWT_SECRET"]) == EXIT_OK


@pytest.mark.parametrize(
    ("encoding", "stored"),
    [
        ("utf8", b"k" * 32 + b"\n"),
        ("hex", (b"\x01" * 32).hex().encode()),
        ("base64", b"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
        ("base64url", b"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"),
    ],
)
def test_hmac_secret_file_encodings(encoding: str, stored: bytes, tmp_path: Path) -> None:
    raw = b"k" * 32 if encoding == "utf8" else b"\x01" * 32
    path = tmp_path / "secret"
    path.write_bytes(stored)
    token = hmac_forge({"exp": FUTURE}, raw)
    argv = ["verify", token, "--secret-file", str(path), "--secret-encoding", encoding]
    assert main(argv) == EXIT_OK


def test_short_hmac_secret_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("JWT_SECRET", "tiny5")
    token = hmac_forge({"exp": FUTURE}, secret=b"tiny5")
    assert main(["verify", token, "--secret-env", "JWT_SECRET"]) == EXIT_INPUT_ERROR
    err = capsys.readouterr().err
    assert "HMAC secret is too short" in err
    assert "tiny5" not in err


def test_missing_secret_variable(token: str) -> None:
    assert main(["verify", token, "--secret-env", "NOT_SET_ANYWHERE_42"]) == EXIT_INPUT_ERROR


def test_there_is_no_secret_option(token: str) -> None:
    assert main(["verify", token, "--secret", "x"]) == EXIT_USAGE


def test_exactly_one_key_source_is_required(token: str, rsa_keys: KeyFiles) -> None:
    assert main(["verify", token]) == EXIT_USAGE
    key = str(rsa_keys.public_pem)
    assert main(["verify", token, "--key", key, "--jwks", key]) == EXIT_USAGE


def test_private_key_is_refused(
    rsa_keys: KeyFiles, token: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["verify", token, "--key", str(rsa_keys.private_pem)]) == EXIT_INPUT_ERROR
    assert "public key" in capsys.readouterr().err


def test_private_der_key_is_refused(rsa_keys: KeyFiles, tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization

    path = tmp_path / "private.der"
    path.write_bytes(
        rsa_keys.private.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    with pytest.raises(KeyMaterialError, match="private key"):
        load_public_keys(path, None, 1 << 20)


def test_garbage_key_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "junk"
    path.write_bytes(b"\x00\x01junk")
    with pytest.raises(KeyMaterialError, match="not a PEM or DER"):
        load_public_keys(path, None, 1 << 20)


def test_missing_extra_gives_install_hint(
    monkeypatch: pytest.MonkeyPatch,
    token: str,
    rsa_keys: KeyFiles,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setitem(sys.modules, "jwt", None)
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_INPUT_ERROR
    assert 'pip install "jwtscope[verify]"' in capsys.readouterr().err


def test_jwks_without_matching_kid(rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]) -> None:
    token = sign({"exp": FUTURE}, rsa_keys.private, "RS256", kid="nope")
    assert main(["verify", token, "--jwks", str(rsa_keys.jwks)]) == EXIT_INPUT_ERROR
    assert "nope" in capsys.readouterr().err


def test_key_file_above_limit(rsa_keys: KeyFiles, tmp_path: Path, token: str) -> None:
    config = tmp_path / "c.yaml"
    config.write_text("limits:\n  max_key_file_bytes: 10\n")
    argv = ["verify", token, "--config", str(config), "--key", str(rsa_keys.public_pem)]
    assert main(argv) == EXIT_INPUT_ERROR


def test_unreadable_key_file(tmp_path: Path, token: str) -> None:
    assert main(["verify", token, "--key", str(tmp_path / "absent.pem")]) == EXIT_INPUT_ERROR


def test_ignore_exp_on_token_without_exp(rsa_keys: KeyFiles) -> None:
    token = sign({"sub": "a"}, rsa_keys.private, "RS256")
    key = str(rsa_keys.public_pem)
    assert main(["verify", token, "--key", key]) == EXIT_VERIFY_FAILED
    assert main(["verify", token, "--key", key, "--ignore-exp"]) == EXIT_OK


def test_ignore_exp_accepts_expired_token(rsa_keys: KeyFiles) -> None:
    token = sign({"exp": int(time.time()) - 3600}, rsa_keys.private, "RS256")
    assert main(["verify", token, "--key", str(rsa_keys.public_pem), "--ignore-exp"]) == EXIT_OK


def test_alg_option_narrows_the_allow_list(rsa_keys: KeyFiles) -> None:
    token = sign({"exp": FUTURE}, rsa_keys.private, "PS256")
    key = str(rsa_keys.public_pem)
    assert main(["verify", token, "--key", key, "--alg", "RS256"]) == EXIT_VERIFY_FAILED
    assert main(["verify", token, "--key", key, "--alg", "ps256"]) == EXIT_OK


def test_alg_option_outside_configuration(rsa_keys: KeyFiles, tmp_path: Path, token: str) -> None:
    config = tmp_path / "c.yaml"
    config.write_text("verify:\n  allowed_algorithms: [RS256]\n")
    key = str(rsa_keys.public_pem)
    argv = ["verify", token, "--config", str(config), "--key", key, "--alg", "ES256"]
    assert main(argv) == EXIT_USAGE


def test_jwe_cannot_be_verified(rsa_keys: KeyFiles) -> None:
    head = make_token({"alg": "RSA-OAEP", "enc": "A256GCM"}, {}).split(".")[0]
    argv = ["verify", f"{head}.a.b.c.d", "--key", str(rsa_keys.public_pem)]
    assert main(argv) == EXIT_VERIFY_FAILED


def test_algorithms_for_key_mapping() -> None:
    allowed = ["RS256", "PS256", "ES256", "ES256K", "ES384", "ES512", "EdDSA", "HS256", "none"]
    rsa = KeyEntry(kid=None, kty="RSA", curve=None, alg=None, key=None)
    assert algorithms_for_key(rsa, allowed) == ["RS256", "PS256"]
    pinned = KeyEntry(kid=None, kty="RSA", curve=None, alg="PS256", key=None)
    assert algorithms_for_key(pinned, allowed) == ["PS256"]
    k256 = KeyEntry(kid=None, kty="EC", curve="secp256k1", alg=None, key=None)
    assert algorithms_for_key(k256, allowed) == ["ES256K"]
    unknown = KeyEntry(kid=None, kty="EC", curve="brainpool", alg=None, key=None)
    assert algorithms_for_key(unknown, allowed) == []
    okp = KeyEntry(kid=None, kty="OKP", curve="Ed448", alg=None, key=None)
    assert algorithms_for_key(okp, allowed) == ["EdDSA"]
    oct_key = KeyEntry(kid=None, kty="oct", curve=None, alg=None, key=b"")
    assert algorithms_for_key(oct_key, allowed) == ["HS256"]


def test_select_key_rules() -> None:
    a = KeyEntry(kid="a", kty="RSA", curve=None, alg=None, key=None)
    b = KeyEntry(kid="b", kty="RSA", curve=None, alg=None, key=None)
    anon = KeyEntry(kid=None, kty="RSA", curve=None, alg=None, key=None)
    assert select_key([a, b], {"kid": "b"}) is b
    assert select_key([anon], {"kid": "x"}) is anon
    assert select_key([a], {}) is a
    with pytest.raises(KeyMaterialError, match="cannot choose"):
        select_key([a, b], {})


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[1]",
        '{"keys": 5}',
        '{"keys": []}',
        '{"keys": [{"kty": "XYZ"}]}',
        '{"keys": [{"kty": "RSA", "n": "!!"}]}',
    ],
)
def test_bad_jwks_is_refused(text: str) -> None:
    with pytest.raises(KeyMaterialError):
        parse_jwks(text)


def test_private_jwk_is_refused_for_verification(rsa_keys: KeyFiles) -> None:
    import jwt

    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_keys.private))
    with pytest.raises(KeyMaterialError, match="private"):
        parse_jwks(json.dumps(jwk))


def test_keys_from_text(rsa_keys: KeyFiles) -> None:
    assert keys_from_text(rsa_keys.public_pem.read_text(), None)[0]["kty"] == "RSA"
    assert keys_from_text(None, rsa_keys.jwks.read_text())[0]["kid"] == "k1"
    with pytest.raises(KeyMaterialError):
        keys_from_text(None, None)
    with pytest.raises(KeyMaterialError, match="oct"):
        keys_from_text(None, json.dumps({"keys": [{"kty": "oct", "k": "c2VjcmV0"}]}))


def test_secret_loading_edge_cases(tmp_path: Path) -> None:
    assert load_hmac_secret(None, None, {}, 10) is None
    path = tmp_path / "s"
    path.write_bytes(b"abc\r\n")
    entry = load_hmac_secret(None, path, {}, 100)
    assert entry is not None and entry["key"] == b"abc"
    path.write_bytes(b"\n")
    with pytest.raises(KeyMaterialError, match="empty"):
        load_hmac_secret(None, path, {}, 100)
    with pytest.raises(KeyMaterialError, match="hex"):
        decode_secret(b"zz", "hex")
    with pytest.raises(KeyMaterialError, match="unknown"):
        decode_secret(b"zz", "rot13")


def test_verify_token_maps_errors(rsa_keys: KeyFiles) -> None:
    key = load_public_keys(rsa_keys.public_pem, None, 1 << 20)[0]
    common: dict[str, Any] = {
        "allowed_algorithms": ["RS256"],
        "audience": None,
        "issuer": None,
        "leeway_seconds": 0,
        "require_exp": True,
        "enforce_minimum_key_length": True,
    }
    unreadable = verify_token("!!.!!.!!", key, **common)
    assert unreadable["verified"] is False
    assert unreadable["checks"]["signature"] == "failed: token header cannot be read"
    bad_iat = sign({"exp": FUTURE, "iat": "x"}, rsa_keys.private, "RS256")
    result = verify_token(bad_iat, key, **common)
    assert result["detail"] == "iat claim is not a valid time"
    assert result["checks"]["signature"] == "ok"
    assert result["checks"]["iat"] == "failed: iat claim is not a valid time"
    head, body, _ = sign({"exp": FUTURE}, rsa_keys.private, "RS256").split(".")
    assert verify_token(f"{head}.{body}.@@@", key, **common)["verified"] is False


def test_verification_error_names_the_failed_check() -> None:
    assert VerificationError("token expired", check="exp").check == "exp"
    assert VerificationError("signature does not match").check == "signature"


@pytest.mark.parametrize(
    ("payload", "options", "check", "reason"),
    [
        ({"exp": 1}, {}, "exp", "token expired"),
        ({"exp": FUTURE, "nbf": FUTURE}, {}, "nbf", "token not yet valid"),
        ({"exp": FUTURE, "aud": "a"}, {"audience": "b"}, "aud", "audience mismatch"),
        ({"exp": FUTURE}, {"audience": "b"}, "aud", "required claim aud is missing"),
        ({"exp": FUTURE, "iss": "a"}, {"issuer": "b"}, "iss", "issuer mismatch"),
        ({"sub": "x"}, {}, "exp", "required claim exp is missing"),
    ],
)
def test_failed_claims_come_back_as_data(
    rsa_keys: KeyFiles, payload: dict[str, Any], options: dict[str, Any], check: str, reason: str
) -> None:
    key = load_public_keys(rsa_keys.public_pem, None, 1 << 20)[0]
    common: dict[str, Any] = {
        "allowed_algorithms": ["RS256"],
        "audience": None,
        "issuer": None,
        "leeway_seconds": 0,
        "require_exp": True,
        "enforce_minimum_key_length": True,
    }
    result = verify_token(sign(payload, rsa_keys.private, "RS256"), key, **{**common, **options})
    assert result == {
        "verified": False,
        "detail": reason,
        "checks": {
            **dict.fromkeys(("signature", "exp", "nbf", "iat", "aud", "iss"), "not checked"),
            "signature": "ok",
            check: f"failed: {reason}",
        },
    }


def test_wrong_signature_comes_back_as_data(rsa_keys: KeyFiles, other_rsa_keys: KeyFiles) -> None:
    key = load_public_keys(rsa_keys.public_pem, None, 1 << 20)[0]
    token = sign({"exp": FUTURE}, other_rsa_keys.private, "RS256")
    result = verify_token(
        token,
        key,
        allowed_algorithms=["RS256"],
        audience=None,
        issuer=None,
        leeway_seconds=0,
        require_exp=True,
        enforce_minimum_key_length=True,
    )
    assert result["verified"] is False
    assert result["checks"]["signature"] == "failed: signature does not match"
    assert result["checks"]["exp"] == "not checked"


def test_failed_verification_json_carries_the_reason(
    rsa_keys: KeyFiles, other_rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    token = sign({"sub": "alice", "exp": FUTURE}, other_rsa_keys.private, "RS256")
    argv = ["verify", "--json", token, "--key", str(rsa_keys.public_pem)]
    assert main(argv) == EXIT_VERIFY_FAILED
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report["claims"]["sub"] == "alice"
    assert report["signature"]["state"] == "failed"
    assert report["signature"]["verified"] is False
    assert report["signature"]["detail"] == "signature does not match"
    assert report["signature"]["checks"]["signature"] == "failed: signature does not match"
    assert "verification failed: signature does not match" in captured.err


def test_failed_verification_text_banner(
    rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    token = sign({"sub": "alice", "exp": 1}, rsa_keys.private, "RS256")
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_VERIFY_FAILED
    out = capsys.readouterr().out
    assert "verification FAILED: token expired" in out
    assert "failed: token expired" in out
