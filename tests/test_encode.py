import io
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from jwtscope.cli import main
from jwtscope.constants import EXIT_INPUT_ERROR, EXIT_OK, EXIT_USAGE
from jwtscope.encode import build_claims, load_payload, parse_assignment, parse_duration
from jwtscope.errors import KeyMaterialError, TokenInputError

from .conftest import KeyFiles, _write_keys
from .test_verify import ASYMMETRIC_CASES, _private_key


def run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> str:
    assert main(argv) == EXIT_OK
    return capsys.readouterr().out.strip()


@pytest.mark.parametrize(("family", "alg"), ASYMMETRIC_CASES)
def test_encode_then_verify_every_asymmetric_algorithm(
    family: str, alg: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    files = _write_keys(tmp_path, _private_key(family), "kx", alg)
    token = run(
        ["encode", "--key", str(files.private_pem), "--alg", alg, "--sub", "alice", "--kid", "kx"],
        capsys,
    )
    assert main(["verify", token, "--jwks", str(files.jwks), "--json"]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["header"]["alg"] == alg
    assert report["claims"]["sub"] == "alice"


@pytest.mark.parametrize(("alg", "size"), [("HS256", 32), ("HS384", 48), ("HS512", 64)])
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
            'roles=["admin"]',
            "--claim",
            "dept=finance",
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


def test_public_jwk_cannot_sign(rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["encode", "--key", str(rsa_keys.jwks)]) == EXIT_INPUT_ERROR


def test_public_pem_cannot_sign(rsa_keys: KeyFiles) -> None:
    assert main(["encode", "--key", str(rsa_keys.public_pem)]) == EXIT_INPUT_ERROR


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
    assert "too short" in err
    assert "short" in err  # the word, never the secret value position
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


def test_helpers() -> None:
    assert parse_assignment("n=5") == ("n", 5)
    assert parse_assignment("s=hello") == ("s", "hello")
    assert load_payload(None) == {}
    with pytest.raises(TokenInputError):
        parse_assignment("=x")
    now = datetime(2026, 1, 1, tzinfo=UTC)
    claims = build_claims(
        {"exp": 1}, [], now=now, lifetime_seconds=60, not_before_seconds=None, issued_at=True
    )
    assert claims["exp"] == 1
    assert claims["iat"] == int(now.timestamp())


def test_sign_token_rejects_none_directly(rsa_keys: KeyFiles) -> None:
    from jwtscope.encode import sign_token
    from jwtscope.verify import entry_for_key

    with pytest.raises(KeyMaterialError, match="unsigned"):
        sign_token(
            {},
            entry_for_key(rsa_keys.private),
            "none",
            allowed_algorithms=["RS256"],
            headers={},
            enforce_minimum_key_length=True,
        )
