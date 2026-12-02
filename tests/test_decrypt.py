import json
from pathlib import Path
from typing import Any

import pytest

from jwtscope.cli import main
from jwtscope.constants import (
    EXIT_BAD_TOKEN,
    EXIT_INPUT_ERROR,
    EXIT_OK,
    EXIT_USAGE,
    EXIT_VERIFY_FAILED,
)

from .conftest import (
    FUTURE,
    b64,
    jose_encrypt,
    jose_sign,
    key_entry,
    private_key,
    secret_entry,
    sign,
    write_json,
    write_private,
)

CLAIMS = {"sub": "inner-subject", "exp": FUTURE}


@pytest.fixture(scope="module")
def recipient() -> Any:
    return private_key("rsa")


@pytest.fixture
def recipient_pem(recipient: Any, tmp_path: Path) -> Path:
    return write_private(tmp_path / "recipient.pem", recipient)


def _nested(recipient: Any, alg: str = "RSA-OAEP-256", enc: str = "A256GCM") -> str:
    inner = jose_sign(CLAIMS, key_entry(private_key("p256")), "ES256", {"kid": "signer"})
    return jose_encrypt(inner.encode(), key_entry(recipient.public_key(), kid="enc-1"), alg, enc)


def _json(argv: list[str], capsys: pytest.CaptureFixture[str]) -> Any:
    assert main([*argv, "--json"]) == EXIT_OK
    return json.loads(capsys.readouterr().out)


def test_nested_token_is_decrypted_and_described(
    recipient: Any, recipient_pem: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = _nested(recipient)
    report = _json(["decrypt", token, "--key", str(recipient_pem)], capsys)
    assert report["schema_version"] == 2
    assert report["header"]["kid"] == "enc-1"
    assert report["encryption"] == {
        "decrypted": True,
        "alg": "RSA-OAEP-256",
        "enc": "A256GCM",
        "kid": "enc-1",
        "detail": "decrypted with RSA 2048 bit private key, from recipient.pem",
    }
    assert report["inner"]["header"] == {"alg": "ES256", "kid": "signer"}
    assert report["claims"] == CLAIMS
    assert report["status"]["state"] == "active"
    assert report["signature"]["state"] == "not_checked"
    assert not any("payload is encrypted" in w for w in report["warnings"])


def test_text_report_shows_both_layers(
    recipient: Any, recipient_pem: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["decrypt", _nested(recipient), "--key", str(recipient_pem), "--no-colour"]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == (
        "JWE  RSA-OAEP-256 A256GCM  decrypted, inner signature NOT verified"
    )
    for heading in ("Header", "Encryption", "Inner header", "Claims", "Status"):
        assert f"\n{heading}\n" in f"\n{out}"
    assert "inner-subject" in out


def test_unsigned_content_is_shown_with_a_warning(
    recipient: Any, recipient_pem: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = jose_encrypt(json.dumps(CLAIMS).encode(), key_entry(recipient.public_key()), "RSA-OAEP")
    report = _json(["decrypt", token, "--key", str(recipient_pem)], capsys)
    assert report["inner"] is None
    assert report["claims"] == CLAIMS
    assert report["signature"]["detail"] == "token is encrypted but not signed"
    assert any("encrypted but not signed" in w for w in report["warnings"])
    assert main(["decrypt", token, "--key", str(recipient_pem), "--no-colour"]) == EXIT_OK
    assert "decrypted, NOT signed" in capsys.readouterr().out


def test_shared_keys_and_passwords(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    inner = jose_sign(CLAIMS, secret_entry(b"h" * 32), "HS256").encode()
    secret = b"d" * 32
    direct = jose_encrypt(inner, secret_entry(secret), "dir", "A256GCM")
    monkeypatch.setenv("JWE_KEY", secret.hex())
    argv = ["decrypt", direct, "--secret-env", "JWE_KEY", "--secret-encoding", "hex"]
    assert _json(argv, capsys)["claims"] == CLAIMS
    secret_file = tmp_path / "jwe.key"
    secret_file.write_bytes(secret)
    assert _json(["decrypt", direct, "--secret-file", str(secret_file)], capsys)["claims"] == CLAIMS
    wrapped = jose_encrypt(inner, secret_entry(b"w" * 16), "A128KW", "A128GCM")
    jwk = write_json(tmp_path / "wrap.jwk", {"kty": "oct", "k": b64(b"w" * 16)})
    assert _json(["decrypt", wrapped, "--jwks", str(jwk)], capsys)["claims"] == CLAIMS
    monkeypatch.setenv("JWE_PASSWORD", "hunter2 hunter2")
    protected = jose_encrypt(
        inner, secret_entry(b"hunter2 hunter2", password=True), "PBES2-HS384+A192KW"
    )
    report = _json(["decrypt", protected, "--password-env", "JWE_PASSWORD"], capsys)
    assert report["encryption"]["detail"] == (
        "decrypted with password key, from password in environment variable JWE_PASSWORD"
    )


def test_password_protected_private_key(
    recipient: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    locked = write_private(tmp_path / "locked.pem", recipient, b"pw")
    token = _nested(recipient)
    assert main(["decrypt", token, "--key", str(locked)]) == EXIT_INPUT_ERROR
    assert "password" in capsys.readouterr().err
    monkeypatch.setenv("KEY_PW", "pw")
    assert main(["decrypt", token, "--key", str(locked), "--key-password-env", "KEY_PW"]) == 0


def test_rsa1_5_can_be_switched_off(
    recipient: Any, recipient_pem: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from .test_jwe import _rsa1_5_token

    token = _rsa1_5_token(key_entry(recipient.public_key()))
    report = _json(["decrypt", token, "--key", str(recipient_pem)], capsys)
    assert any("RSA1_5" in w and "padding oracle" in w for w in report["warnings"])
    config = tmp_path / "c.yaml"
    config.write_text("jwe:\n  allow_rsa1_5_decrypt: false\n")
    argv = ["decrypt", token, "--key", str(recipient_pem), "--config", str(config)]
    assert main(argv) == EXIT_VERIFY_FAILED
    assert "switched off (jwe.allow_rsa1_5_decrypt)" in capsys.readouterr().err


def test_refusals(
    recipient: Any, recipient_pem: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = _nested(recipient)
    assert main(["decrypt", token]) == EXIT_USAGE
    assert main(["decrypt", token, "--secret-env", "A", "--secret-file", "b"]) == EXIT_USAGE
    other = write_private(tmp_path / "other.pem", private_key("rsa"))
    assert main(["decrypt", token, "--key", str(other)]) == EXIT_VERIFY_FAILED
    assert "cannot decrypt the token" in capsys.readouterr().err
    signed = sign({"exp": FUTURE}, recipient, "RS256")
    assert main(["decrypt", signed, "--key", str(recipient_pem)]) == EXIT_BAD_TOKEN
    assert "token is not encrypted" in capsys.readouterr().err


def test_contents_that_are_not_a_single_signed_token(
    recipient: Any, recipient_pem: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    public = key_entry(recipient.public_key())
    twice = jose_encrypt(_nested(recipient).encode(), public, "RSA-OAEP-256", header={"cty": "JWT"})
    assert main(["decrypt", twice, "--key", str(recipient_pem)]) == EXIT_BAD_TOKEN
    assert "itself encrypted" in capsys.readouterr().err
    broken = jose_encrypt(b"not a token", public, "RSA-OAEP-256", header={"cty": "JWT"})
    assert main(["decrypt", broken, "--key", str(recipient_pem)]) == EXIT_BAD_TOKEN
    text = jose_encrypt(b"plain words", public, "RSA-OAEP-256")
    report = _json(["decrypt", text, "--key", str(recipient_pem)], capsys)
    assert report["payload_text"] == "plain words"
