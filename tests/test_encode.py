import io
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from jwtscope.cli import main
from jwtscope.config import Config
from jwtscope.constants import EXIT_INPUT_ERROR, EXIT_OK, EXIT_USAGE
from jwtscope.encode import (
    build_claims,
    claims_bytes,
    load_payload,
    parse_assignment,
    parse_duration,
    pick_algorithm,
    produce_token,
)
from jwtscope.errors import KeyMaterialError, TokenInputError

from .conftest import (
    HMAC_CASES,
    MLDSA_CASES,
    NAMED_EDDSA_CASES,
    SIGNING_CASES,
    KeyFiles,
    _write_keys,
    b64,
    header_of,
    key_entry,
    private_key,
    write_json,
    write_private,
    write_public,
)


def run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> str:
    assert main(argv) == EXIT_OK
    return capsys.readouterr().out.strip()


@pytest.mark.parametrize(("family", "alg"), SIGNING_CASES, ids=str)
def test_encode_then_verify_every_asymmetric_algorithm(
    family: str, alg: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = _write_keys(tmp_path, private_key(family), "kx", alg)
    token = run(
        ["encode", "--key", str(files.private_pem), "--alg", alg, "--sub", "alice", "--kid", "kx"],
        capsys,
    )
    assert main(["verify", token, "--jwks", str(files.jwks), "--json"]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["header"]["alg"] == alg
    assert report["claims"]["sub"] == "alice"


@pytest.mark.parametrize(("family", "alg"), NAMED_EDDSA_CASES + MLDSA_CASES, ids=str)
def test_encode_then_verify_named_eddsa_and_ml_dsa(
    family: str, alg: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    native = private_key(family)
    private = write_private(tmp_path / "private.pem", native)
    public = write_public(tmp_path / "public.pem", native)
    token = run(["encode", "--key", str(private), "--alg", alg, "--sub", "pq"], capsys)
    assert header_of(token)["alg"] == alg
    assert main(["verify", token, "--key", str(public)]) == EXIT_OK


@pytest.mark.parametrize(("alg", "size"), HMAC_CASES)
def test_encode_then_verify_every_hmac_algorithm(
    alg: str, size: int, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SECRET", "z" * size)
    token = run(["encode", "--secret-env", "SECRET", "--alg", alg], capsys)
    assert main(["verify", token, "--secret-env", "SECRET"]) == EXIT_OK


def test_default_algorithm_follows_the_key(
    ec_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    token = run(["encode", "--key", str(ec_keys.private_pem)], capsys)
    assert main(["--json", token]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["header"]["alg"] == "ES256"
    assert report["status"]["state"] == "active"
    assert 3590 <= report["status"]["seconds_to_expiry"] <= 3600


def test_claims_headers_and_times(rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]) -> None:
    token = run(
        [
            "encode",
            "--key",
            str(rsa_keys.private_pem),
            "--payload",
            '{"scope": "a b"}',
            "--claim",
            'roles:=["admin"]',
            "--claim",
            "dept=finance",
            "--claim",
            "ver=1.0",
            "--claim",
            "extn.costCentre:=4711",
            "--header",
            "x5t=abc",
            "--iss",
            "https://issuer",
            "--aud",
            "api://one",
            "--aud",
            "api://two",
            "--jti",
            "id-1",
            "--typ",
            "at+jwt",
            "--exp",
            "2h",
            "--nbf",
            "0",
            "--no-iat",
        ],
        capsys,
    )
    assert main(["--json", token]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["header"]["typ"] == "at+jwt"
    assert report["header"]["x5t"] == "abc"
    claims = report["claims"]
    assert claims["roles"] == ["admin"]
    assert claims["dept"] == "finance"
    assert claims["ver"] == "1.0"
    assert claims["extn.costCentre"] == 4711
    assert claims["aud"] == ["api://one", "api://two"]
    assert claims["scope"] == "a b"
    assert "iat" not in claims
    assert claims["exp"] - claims["nbf"] == 7200


def test_no_exp_and_payload_from_stdin(
    rsa_keys: KeyFiles, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO('{"sub": "piped"}'))
    token = run(
        ["encode", "--key", str(rsa_keys.private_pem), "--payload", "-", "--no-exp"], capsys
    )
    assert main(["--json", token]) == EXIT_OK
    claims = json.loads(capsys.readouterr().out)["claims"]
    assert claims["sub"] == "piped"
    assert "exp" not in claims


def test_payload_from_file(
    rsa_keys: KeyFiles, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "p.json"
    path.write_text('{"sub": "filed"}')
    token = run(["encode", "--key", str(rsa_keys.private_pem), "--payload", f"@{path}"], capsys)
    assert main(["--json", token]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["claims"]["sub"] == "filed"


def test_private_jwk_signing_key(
    rsa_keys: KeyFiles, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import jwt

    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(rsa_keys.private))
    jwk["kid"] = "k1"
    path = tmp_path / "private.jwk"
    path.write_text(json.dumps(jwk))
    token = run(["encode", "--key", str(path), "--alg", "PS512"], capsys)
    assert main(["verify", token, "--jwks", str(rsa_keys.jwks)]) == EXIT_OK


def test_oct_jwk_signing_key(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "oct.jwk"
    path.write_text(json.dumps({"kty": "oct", "k": "A" * 43, "kid": "h"}))
    token = run(["encode", "--key", str(path)], capsys)
    assert main(["--json", token]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["header"] == {
        "alg": "HS256",
        "kid": "h",
        "typ": "JWT",
    }


def test_public_keys_cannot_sign(rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["encode", "--key", str(rsa_keys.jwks)]) == EXIT_INPUT_ERROR
    assert "it is a public key" in capsys.readouterr().err
    assert main(["encode", "--key", str(rsa_keys.public_pem)]) == EXIT_INPUT_ERROR
    assert "signing needs a private key, but public.pem is public" in capsys.readouterr().err


def test_signing_key_file_must_hold_one_key(tmp_path: Path) -> None:
    import jwt

    members = [json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key("rsa"))) for _ in range(2)]
    path = write_json(tmp_path / "two.json", {"keys": members})
    assert main(["encode", "--key", str(path)]) == EXIT_INPUT_ERROR


def test_encrypted_private_key_with_password(
    rsa_keys: KeyFiles,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from cryptography.hazmat.primitives import serialization

    path = tmp_path / "enc.pem"
    path.write_bytes(
        rsa_keys.private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(b"pw"),
        )
    )
    assert main(["encode", "--key", str(path)]) == EXIT_INPUT_ERROR
    capsys.readouterr()
    monkeypatch.setenv("KEY_PW", "pw")
    run(["encode", "--key", str(path), "--key-password-env", "KEY_PW"], capsys)
    assert (
        main(["encode", "--key", str(path), "--key-password-env", "NOPE_UNSET"]) == EXIT_INPUT_ERROR
    )


def test_incompatible_algorithm_is_refused(
    rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        main(["encode", "--key", str(rsa_keys.private_pem), "--alg", "ES256"]) == EXIT_INPUT_ERROR
    )
    assert "not compatible" in capsys.readouterr().err


def test_none_cannot_be_requested(rsa_keys: KeyFiles) -> None:
    assert main(["encode", "--key", str(rsa_keys.private_pem), "--alg", "none"]) == EXIT_USAGE


def test_short_secret_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SECRET", "short")
    assert main(["encode", "--secret-env", "SECRET"]) == EXIT_INPUT_ERROR
    err = capsys.readouterr().err
    assert "HMAC secret is 5 bytes; HS256 needs at least 32" in err
    assert "SECRET=short" not in err


def test_usage_errors(rsa_keys: KeyFiles) -> None:
    assert main(["encode"]) == EXIT_USAGE
    key = str(rsa_keys.private_pem)
    assert main(["encode", "--key", key, "--secret-env", "X"]) == EXIT_USAGE
    assert main(["encode", "--key", key, "--exp", "1h", "--no-exp"]) == EXIT_USAGE
    assert main(["encode", "--key", key, "--exp", "soon"]) == EXIT_INPUT_ERROR
    assert main(["encode", "--key", key, "--claim", "novalue"]) == EXIT_INPUT_ERROR
    assert main(["encode", "--key", key, "--payload", "[1]"]) == EXIT_INPUT_ERROR
    assert main(["encode", "--key", key, "--payload", "{bad"]) == EXIT_INPUT_ERROR
    assert main(["encode", "--key", key, "--payload", "@/no/such/file"]) == EXIT_INPUT_ERROR


@pytest.mark.parametrize(
    ("text", "seconds"),
    [
        ("90", 90),
        ("90s", 90),
        ("15m", 900),
        ("15min", 900),
        ("2h", 7200),
        ("7d", 604800),
        ("1w", 604800),
        ("-5m", -300),
    ],
)
def test_parse_duration(text: str, seconds: int) -> None:
    assert parse_duration(text) == seconds


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("n=5", ("n", "5")),
        ("n:=5", ("n", 5)),
        ("ver=1.0", ("ver", "1.0")),
        ("ok:=true", ("ok", True)),
        ("gone:=null", ("gone", None)),
        ('roles:=["a","b"]', ("roles", ["a", "b"])),
        ('cnf:={"jkt":"x"}', ("cnf", {"jkt": "x"})),
        ("s=hello=world", ("s", "hello=world")),
        ("empty=", ("empty", "")),
        ("extn.dept=Sales", ("extn.dept", "Sales")),
        ("https://example.com/roles:=[1]", ("https://example.com/roles", [1])),
    ],
)
def test_parse_assignment_types(text: str, expected: tuple[str, object]) -> None:
    assert parse_assignment(text) == expected


@pytest.mark.parametrize("text", ["=x", ":=1", "novalue", "n:=", "n:=NaN", "n:=[1,"])
def test_parse_assignment_refuses(text: str) -> None:
    with pytest.raises(TokenInputError):
        parse_assignment(text)


def test_helpers() -> None:
    assert load_payload(None) == {}
    now = datetime(2026, 1, 1, tzinfo=UTC)
    claims = build_claims(
        {"exp": 1}, [], now=now, lifetime_seconds=60, not_before_seconds=None, issued_at=True
    )
    assert claims["exp"] == 1
    assert claims["iat"] == int(now.timestamp())


def test_default_algorithms_follow_the_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for family, expected in (("ed25519", "EdDSA"), ("mldsa65", "ML-DSA-65"), ("p384", "ES384")):
        path = write_private(tmp_path / f"{family}.pem", private_key(family))
        assert header_of(run(["encode", "--key", str(path)], capsys))["alg"] == expected
    assert pick_algorithm([], "RS256") == "RS256"
    assert pick_algorithm(["ES256"], "RS256") == "ES256"


def test_claims_that_json_cannot_carry_are_refused(rsa_keys: KeyFiles) -> None:
    argv = ["encode", "--key", str(rsa_keys.private_pem), "--payload", '{"n": NaN}']
    assert main(argv) == EXIT_INPUT_ERROR
    with pytest.raises(TokenInputError, match="NaN or Infinity"):
        claims_bytes({"n": float("inf")})
    assert claims_bytes({"name": "Zoë"}) == '{"name":"Zoë"}'.encode()


def test_produce_token_never_signs_with_none(rsa_private: Any, cfg: Config) -> None:
    with pytest.raises(KeyMaterialError, match="alg none"):
        produce_token({}, key_entry(rsa_private), "none", headers={}, cfg=cfg)


# ---- encrypted tokens ----


@pytest.fixture
def recipient_files(tmp_path: Path) -> tuple[Path, Path]:
    native = private_key("rsa")
    certificate = tmp_path / "recipient.cer"
    from cryptography.hazmat.primitives import serialization

    from .conftest import self_signed_certificate

    certificate.write_bytes(
        self_signed_certificate(native).public_bytes(serialization.Encoding.DER)
    )
    return certificate, write_private(tmp_path / "recipient.pem", native)


def test_signed_then_encrypted_to_a_certificate(
    rsa_keys: KeyFiles, recipient_files: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    certificate, private = recipient_files
    token = run(
        [
            "encode",
            "--key",
            str(rsa_keys.private_pem),
            "--kid",
            "k1",
            "--sub",
            "nested",
            "--encrypt-to",
            str(certificate),
        ],
        capsys,
    )
    header = header_of(token)
    assert (header["alg"], header["enc"], header["cty"]) == ("RSA-OAEP-256", "A256GCM", "JWT")
    assert token.count(".") == 4
    argv = ["verify", token, "--jwks", str(rsa_keys.jwks), "--decrypt-key", str(private)]
    assert main([*argv, "--json"]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["claims"]["sub"] == "nested"
    assert report["signature"]["verified"] is True


@pytest.mark.parametrize(
    ("family", "key_alg", "enc"),
    [
        ("p256", None, None),
        ("x25519", "ECDH-ES+A128KW", "A128CBC-HS256"),
        ("rsa", "rsa-oaep-512", "a192gcm"),
    ],
)
def test_encryption_algorithms_can_be_chosen(
    family: str,
    key_alg: str | None,
    enc: str | None,
    rsa_keys: KeyFiles,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    native = private_key(family)
    public = write_public(tmp_path / "to.pem", native)
    private = write_private(tmp_path / "from.pem", native)
    argv = ["encode", "--key", str(rsa_keys.private_pem), "--encrypt-to", str(public)]
    argv += ["--key-alg", key_alg] if key_alg else []
    argv += ["--enc", enc] if enc else []
    token = run(argv, capsys)
    header = header_of(token)
    assert header["alg"] == (key_alg.upper() if key_alg else "ECDH-ES")
    assert header["enc"] == (enc.upper() if enc else "A256GCM")
    assert main(["decrypt", token, "--key", str(private)]) == EXIT_OK


def test_encrypted_to_a_shared_key_or_password(
    rsa_keys: KeyFiles,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    shared = write_json(tmp_path / "shared.jwk", {"kty": "oct", "k": b64(b"k" * 32)})
    signing = str(rsa_keys.private_pem)
    token = run(["encode", "--key", signing, "--encrypt-to", str(shared)], capsys)
    assert header_of(token)["alg"] == "A256KW"
    assert main(["decrypt", token, "--key", str(shared)]) == EXIT_OK
    capsys.readouterr()
    monkeypatch.setenv("JWE_PASSWORD", "correct horse battery staple")
    token = run(["encode", "--key", signing, "--encrypt-password-env", "JWE_PASSWORD"], capsys)
    header = header_of(token)
    assert (header["alg"], header["p2c"]) == ("PBES2-HS256+A128KW", 300_000)
    assert main(["decrypt", token, "--password-env", "JWE_PASSWORD"]) == EXIT_OK


def test_encryption_usage_errors(
    rsa_keys: KeyFiles, recipient_files: tuple[Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    certificate, private = recipient_files
    key = str(rsa_keys.private_pem)
    both = ["--encrypt-to", str(certificate), "--encrypt-password-env", "X"]
    assert main(["encode", "--key", key, *both]) == EXIT_USAGE
    assert main(["encode", "--key", key, "--key-alg", "RSA-OAEP"]) == EXIT_USAGE
    assert main(["encode", "--key", key, "--enc", "A128GCM"]) == EXIT_USAGE
    assert main(["encode", "--key", key, "--encrypt-to", str(private)]) == EXIT_INPUT_ERROR
    assert "recipient.pem holds a private key" in capsys.readouterr().err
    argv = ["encode", "--key", key, "--encrypt-to", str(certificate), "--key-alg", "A128KW"]
    assert main(argv) == EXIT_INPUT_ERROR
    assert "A128KW is not compatible with this key" in capsys.readouterr().err
    assert main(["encode", "--key", key, "--key-alg", "RSA1_5", "--encrypt-to", "x"]) == EXIT_USAGE
