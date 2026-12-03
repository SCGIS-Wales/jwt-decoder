import json
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from jwtscope.cli import main
from jwtscope.config import Config
from jwtscope.constants import EXIT_INPUT_ERROR, EXIT_OK, EXIT_USAGE, EXIT_VERIFY_FAILED
from jwtscope.errors import ConfigError, KeyMaterialError, VerificationError
from jwtscope.keys import load_key_file
from jwtscope.profiles import load_profiles
from jwtscope.verify import (
    CHECK_NAMES,
    ClaimRequirement,
    _claims_of,
    claim_requirements,
    failed_result,
    options_from_config,
    same_json,
    tenant_issuers,
    validate_claims,
    verify_token,
)

from .conftest import (
    FUTURE,
    HMAC_CASES,
    MLDSA_CASES,
    NAMED_EDDSA_CASES,
    SIGNING_CASES,
    KeyFiles,
    _write_keys,
    header_of,
    hmac_forge,
    jose_encrypt,
    jose_sign,
    key_entry,
    make_token,
    private_key,
    self_signed_certificate,
    sign,
    write_private,
    write_public,
)

NOW = datetime.fromtimestamp(1_800_000_000, UTC)
STAMP = int(NOW.timestamp())


def _options(cfg: Config, **choices: Any) -> Any:
    return options_from_config(cfg, **choices)


def _checks(claims: dict[str, Any], cfg: Config, **choices: Any) -> dict[str, str]:
    return validate_claims(claims, _options(cfg, **choices), NOW)


# ---- claim checks ----


def test_float_exp_ok_and_millisecond_exp_explained(cfg: Config) -> None:
    assert _checks({"exp": STAMP + 60.5}, cfg)["exp"] == "ok"
    millis = _checks({"exp": (STAMP + 60) * 1000}, cfg)["exp"]
    assert millis == (
        f"failed: exp is {(STAMP + 60) * 1000}, which looks like milliseconds; "
        "JWT times are seconds"
    )


def test_issuer_trailing_slash_reason(cfg: Config) -> None:
    checks = _checks(
        {"exp": STAMP + 60, "iss": "https://sts.windows.net/tid/"},
        cfg,
        issuers=["https://sts.windows.net/tid"],
    )
    assert checks["iss"] == (
        "failed: issuer differs only by a trailing slash: token has "
        "'https://sts.windows.net/tid/', expected 'https://sts.windows.net/tid'"
    )


@pytest.mark.parametrize(
    ("claims", "choices", "check", "result"),
    [
        (
            {"exp": STAMP},
            {"leeway_seconds": 0},
            "exp",
            "failed: token expired at 2027-01-15T08:00:00+00:00",
        ),
        ({"exp": STAMP - 61}, {}, "exp", "failed: token expired at 2027-01-15T07:58:59+00:00"),
        ({"exp": STAMP - 30}, {}, "exp", "ok"),
        ({"exp": STAMP - 5}, {"leeway_seconds": 10}, "exp", "ok"),
        ({"exp": "soon"}, {}, "exp", "failed: exp is not a number"),
        ({}, {}, "exp", "failed: required claim exp is missing"),
        ({}, {"ignore_exp": True}, "exp", "not checked"),
        (
            {"exp": 1, "nbf": STAMP + 1},
            {"leeway_seconds": 0},
            "nbf",
            "failed: token not yet valid; valid from 2027-01-15T08:00:01+00:00",
        ),
        (
            {"nbf": STAMP + 61},
            {},
            "nbf",
            "failed: token not yet valid; valid from 2027-01-15T08:01:01+00:00",
        ),
        ({"nbf": STAMP + 30}, {}, "nbf", "ok"),
        ({"nbf": STAMP}, {}, "nbf", "ok"),
        ({"nbf": True}, {}, "nbf", "failed: nbf is not a number"),
        (
            {"iat": STAMP + 60},
            {"leeway_seconds": 0},
            "iat",
            "failed: token was issued in the future, at 2027-01-15T08:01:00+00:00",
        ),
        (
            {"iat": STAMP + 61},
            {},
            "iat",
            "failed: token was issued in the future, at 2027-01-15T08:01:01+00:00",
        ),
        ({"iat": STAMP + 24}, {}, "iat", "ok"),
        ({"iat": STAMP + 5}, {"leeway_seconds": 10}, "iat", "ok"),
        ({"iat": [1]}, {}, "iat", "failed: iat is not a number"),
        ({"aud": ["a", "b"]}, {"audiences": ["b"]}, "aud", "ok"),
        (
            {"aud": "a"},
            {"audiences": ["x", "y"]},
            "aud",
            "failed: audience mismatch: token is for 'a', expected 'x' or 'y'",
        ),
        ({"aud": 5}, {"audiences": ["a"]}, "aud", "failed: aud is not text or a list of text"),
        ({}, {"audiences": ["a"]}, "aud", "failed: required claim aud is missing"),
        ({"aud": "a"}, {}, "aud", "not checked"),
        ({"iss": "a"}, {"issuers": ["b", "a"]}, "iss", "ok"),
        ({"iss": 1}, {"issuers": ["a"]}, "iss", "failed: iss is not text"),
        ({}, {"issuers": ["a"]}, "iss", "failed: required claim iss is missing"),
        (
            {"iss": "a"},
            {"issuers": ["b"]},
            "iss",
            "failed: issuer mismatch: token has 'a', expected 'b'",
        ),
    ],
)
def test_claim_checks(
    cfg: Config, claims: dict[str, Any], choices: dict[str, Any], check: str, result: str
) -> None:
    assert _checks(claims, cfg, **choices)[check] == result


@pytest.mark.parametrize(
    ("requirement", "claims", "result"),
    [
        (ClaimRequirement(name="roles", mode="present", value=None), {"roles": []}, "ok"),
        (
            ClaimRequirement(name="roles", mode="present", value=None),
            {},
            "failed: claim roles is missing",
        ),
        (ClaimRequirement(name="scp", mode="equals", value="read"), {"scp": "read write"}, "ok"),
        (ClaimRequirement(name="roles", mode="equals", value="Admin"), {"roles": ["Admin"]}, "ok"),
        (
            ClaimRequirement(name="tid", mode="equals", value="x"),
            {"tid": "y"},
            "failed: claim tid does not contain 'x'",
        ),
        (
            ClaimRequirement(name="n", mode="equals", value="5"),
            {"n": 5},
            "failed: claim n does not contain '5'",
        ),
        (ClaimRequirement(name="n", mode="json", value=5), {"n": 5}, "ok"),
        (ClaimRequirement(name="n", mode="json", value=1), {"n": True}, "failed: claim n is not 1"),
    ],
)
def test_required_claims(
    cfg: Config, requirement: ClaimRequirement, claims: dict[str, Any], result: str
) -> None:
    checks = _checks({"exp": STAMP + 60, **claims}, cfg, required_claims=[requirement])
    assert checks[f"claim {requirement['name']}"] == result


def test_options_follow_the_configuration(cfg: Config) -> None:
    options = _options(cfg, algorithms=["PS256", "RS256"], audiences=["a", "a", "b"])
    assert options["allowed_algorithms"] == ["RS256", "PS256"]
    assert options["audiences"] == ["a", "b"]
    assert options["leeway_seconds"] == 60
    with pytest.raises(KeyMaterialError, match="none of the requested algorithms"):
        _options(cfg, algorithms=["XX"])
    with pytest.raises(KeyMaterialError, match="leeway must be zero or more"):
        _options(cfg, leeway_seconds=-1)


# ---- verify_token ----


def _verify(token: str, keys_: list[Any], cfg: Config, **choices: Any) -> Any:
    return verify_token(
        token,
        keys_,
        _options(cfg, **choices),
        NOW,
        header=header_of(token),
        max_bytes=65536,
    )


def test_verified_result_names_the_key(rsa_private: Any, cfg: Config) -> None:
    claims = {"exp": STAMP + 60}
    by_kid = jose_sign(claims, key_entry(rsa_private), "RS256", {"kid": "k1"})
    result = _verify(by_kid, [key_entry(rsa_private.public_key(), kid="k1")], cfg)
    assert (result["verified"], result["detail"], result["alg"], result["kid"]) == (
        True,
        "RS256, kid k1",
        "RS256",
        "k1",
    )
    assert result["checks"] == {
        **dict.fromkeys(CHECK_NAMES, "not checked"),
        "signature": "ok",
        "exp": "ok",
    }
    certificate_key = {**key_entry(rsa_private.public_key()), "x5t": "T1"}
    by_x5t = jose_sign(claims, key_entry(rsa_private), "RS256", {"x5t": "T1"})
    assert _verify(by_x5t, [certificate_key], cfg)["detail"] == "RS256, x5t T1"
    bare = jose_sign(claims, key_entry(rsa_private), "RS256")
    assert _verify(bare, [key_entry(rsa_private.public_key())], cfg)["detail"] == "RS256"


def test_failures_come_back_as_data(rsa_private: Any, cfg: Config) -> None:
    public = key_entry(rsa_private.public_key())
    expired = _verify(jose_sign({"exp": 1}, key_entry(rsa_private), "RS256"), [public], cfg)
    assert expired["verified"] is False
    assert expired["detail"] == "token expired at 1970-01-01T00:00:01+00:00"
    assert expired["checks"]["signature"] == "ok" and expired["alg"] == "RS256"
    wrong = _verify(
        jose_sign({"exp": FUTURE}, key_entry(private_key("rsa")), "RS256"), [public], cfg
    )
    assert wrong == failed_result("signature does not match")
    unmatched = _verify(
        jose_sign({}, key_entry(rsa_private), "RS256", {"kid": "nope"}),
        [key_entry(rsa_private.public_key(), kid="k1")],
        cfg,
    )
    assert unmatched["detail"] == "no loaded key matches the token's kid nope; loaded: kid k1"
    no_exp = _verify(jose_sign({}, key_entry(rsa_private), "RS256"), [public], cfg)
    assert no_exp["checks"]["exp"] == "failed: required claim exp is missing"


def test_failed_result_marks_only_the_signature() -> None:
    result = failed_result("why")
    assert result["checks"]["signature"] == "failed: why"
    assert {result["checks"][name] for name in CHECK_NAMES[1:]} == {"not checked"}


def test_verification_error_names_the_failed_check() -> None:
    assert VerificationError("token expired", check="exp").check == "exp"
    assert VerificationError("signature does not match").check == "signature"


# ---- the verify command ----


@pytest.mark.parametrize(("family", "alg"), SIGNING_CASES, ids=str)
@pytest.mark.parametrize("form", ["public_pem", "public_der", "certificate_pem", "jwks"])
def test_every_asymmetric_algorithm_verifies(
    family: str, alg: str, form: str, tmp_path: Path
) -> None:
    native = private_key(family)
    files = _write_keys(tmp_path, native, "kx", alg)
    token = sign({"sub": "a", "exp": FUTURE}, native, alg, kid="kx")
    option = "--jwks" if form == "jwks" else "--key"
    assert main(["verify", token, option, str(getattr(files, form))]) == EXIT_OK


@pytest.mark.parametrize(("family", "alg"), NAMED_EDDSA_CASES + MLDSA_CASES, ids=str)
def test_named_eddsa_and_ml_dsa_verify(
    family: str, alg: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    native = private_key(family)
    public = write_public(tmp_path / "public.pem", native)
    token = jose_sign({"exp": FUTURE}, key_entry(native), alg)
    assert main(["verify", token, "--key", str(public), "--no-colour"]) == EXIT_OK
    assert f"signature VERIFIED ({alg})" in capsys.readouterr().out


@pytest.mark.parametrize(("alg", "size"), HMAC_CASES)
def test_every_hmac_algorithm_verifies(
    alg: str, size: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "s" * size
    monkeypatch.setenv("JWT_SECRET", secret)
    token = sign({"exp": FUTURE}, secret, alg)
    assert main(["verify", token, "--secret-env", "JWT_SECRET"]) == EXIT_OK


def test_adfs_rollover_with_two_certificates(
    rsa_private: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from cryptography.hazmat.primitives import serialization

    from jwtscope.keys import certificate_thumbprints

    old_cert = tmp_path / "old.cer"
    old_cert.write_bytes(
        self_signed_certificate(private_key("rsa")).public_bytes(serialization.Encoding.DER)
    )
    current = self_signed_certificate(rsa_private)
    new_cert = tmp_path / "new.pem"
    new_cert.write_bytes(current.public_bytes(serialization.Encoding.PEM))
    x5t, _ = certificate_thumbprints(current.public_bytes(serialization.Encoding.DER))
    token = jose_sign({"exp": FUTURE}, key_entry(rsa_private), "RS256", {"x5t": x5t})
    argv = ["verify", token, "--key", str(old_cert), "--key", str(new_cert), "--no-colour"]
    assert main(argv) == EXIT_OK
    assert f"signature VERIFIED (RS256, x5t {x5t})" in capsys.readouterr().out


def test_algorithm_confusion_is_rejected(
    rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    forged = hmac_forge({"sub": "admin", "exp": FUTURE}, secret=rsa_keys.public_pem.read_bytes())
    assert main(["verify", forged, "--key", str(rsa_keys.public_pem)]) == EXIT_VERIFY_FAILED
    assert "algorithm HS256 is not permitted for this key" in capsys.readouterr().err


def test_unsigned_token_is_rejected(rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]) -> None:
    token = make_token({"alg": "none"}, {"sub": "a", "exp": FUTURE}, signature="")
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_VERIFY_FAILED
    assert "alg none" in capsys.readouterr().err


def test_wrong_key_fails_but_still_shows_claims(
    rsa_keys: KeyFiles, other_rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    token = sign({"sub": "visible", "exp": FUTURE}, other_rsa_keys.private, "RS256")
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_VERIFY_FAILED
    captured = capsys.readouterr()
    assert "visible" in captured.out
    assert "verification failed: signature does not match" in captured.err


def test_expiry_allows_only_the_configured_leeway(rsa_keys: KeyFiles) -> None:
    key = str(rsa_keys.public_pem)
    recent = sign({"exp": int(time.time()) - 5}, rsa_keys.private, "RS256")
    assert main(["verify", recent, "--key", key]) == EXIT_OK
    assert main(["verify", recent, "--key", key, "--leeway", "0"]) == EXIT_VERIFY_FAILED
    old = sign({"exp": int(time.time()) - 120}, rsa_keys.private, "RS256")
    assert main(["verify", old, "--key", key]) == EXIT_VERIFY_FAILED
    assert main(["verify", old, "--key", key, "--leeway", "300"]) == EXIT_OK


def test_leeway_option_also_judges_the_status(
    rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    ahead = int(time.time()) + 90
    token = sign({"iat": ahead, "nbf": ahead, "exp": ahead + 600}, rsa_keys.private, "RS256")
    key = str(rsa_keys.public_pem)
    assert main(["verify", token, "--key", key, "--leeway", "120", "--json"]) == EXIT_OK
    status = json.loads(capsys.readouterr().out)["status"]
    assert status["state"] == "active"
    assert status["leeway_seconds"] == 120
    assert 0 < status["clock_ahead_seconds"] <= 90


def test_audiences_and_issuers_are_repeatable(
    rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    token = sign({"aud": "api://a", "iss": "https://b", "exp": FUTURE}, rsa_keys.private, "RS256")
    key = str(rsa_keys.public_pem)
    assert main(["verify", token, "--key", key, "--aud", "api://x"]) == EXIT_VERIFY_FAILED
    assert "audience mismatch" in capsys.readouterr().err
    argv = ["verify", token, "--key", key, "--aud", "api://x", "--aud", "api://a"]
    assert main([*argv, "--iss", "https://a", "--iss", "https://b", "--json"]) == EXIT_OK
    checks = json.loads(capsys.readouterr().out)["signature"]["checks"]
    assert (checks["aud"], checks["iss"]) == ("ok", "ok")


def test_verified_text_banner(rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]) -> None:
    token = sign({"exp": FUTURE}, rsa_keys.private, "RS256", kid="k1")
    assert main(["verify", token, "--jwks", str(rsa_keys.jwks), "--no-colour"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "signature VERIFIED (RS256, kid k1)" in out
    assert "skipped key 1 (kid x)" in out


def test_short_hmac_secret_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("JWT_SECRET", "tiny5")
    token = hmac_forge({"exp": FUTURE}, secret=b"tiny5")
    assert main(["verify", token, "--secret-env", "JWT_SECRET"]) == EXIT_INPUT_ERROR
    err = capsys.readouterr().err
    assert "HMAC secret is 5 bytes; HS256 needs at least 32" in err
    assert "tiny5" not in err


def test_key_options_are_checked_before_the_token_is_read(rsa_keys: KeyFiles, token: str) -> None:
    assert main(["verify", token]) == EXIT_USAGE
    assert main(["verify", "--secret-env", "A", "--secret-file", "b"]) == EXIT_USAGE
    assert main(["verify", token, "--secret", "x"]) == EXIT_USAGE
    assert main(["verify", "--key", "/no/such/key.pem"]) == EXIT_INPUT_ERROR
    assert main(["verify", token, "--secret-env", "NOT_SET_ANYWHERE_42"]) == EXIT_INPUT_ERROR


def test_key_and_secret_can_be_combined(
    rsa_keys: KeyFiles, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("JWT_SECRET", "s" * 32)
    token = sign({"exp": FUTURE}, "s" * 32, "HS256")
    argv = ["verify", token, "--key", str(rsa_keys.public_pem), "--secret-env", "JWT_SECRET"]
    assert main(argv) == EXIT_OK


def test_private_key_is_refused(
    rsa_keys: KeyFiles, token: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["verify", token, "--key", str(rsa_keys.private_pem)]) == EXIT_INPUT_ERROR
    assert "private.pem holds a private key" in capsys.readouterr().err


def test_missing_extra_gives_install_hint(
    monkeypatch: pytest.MonkeyPatch,
    token: str,
    rsa_keys: KeyFiles,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setitem(sys.modules, "joserfc", None)
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_INPUT_ERROR
    assert 'pip install "jwtscope[crypto]"' in capsys.readouterr().err


def test_jwks_without_matching_kid(rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]) -> None:
    token = sign({"exp": FUTURE}, rsa_keys.private, "RS256", kid="nope")
    assert main(["verify", token, "--jwks", str(rsa_keys.jwks)]) == EXIT_VERIFY_FAILED
    captured = capsys.readouterr()
    assert "no loaded key matches the token's kid nope; loaded: kid k1" in captured.err
    assert "Claims" in captured.out


def test_key_file_above_limit(rsa_keys: KeyFiles, tmp_path: Path, token: str) -> None:
    config = tmp_path / "c.yaml"
    config.write_text("limits:\n  max_key_file_bytes: 10\n")
    argv = ["verify", token, "--config", str(config), "--key", str(rsa_keys.public_pem)]
    assert main(argv) == EXIT_INPUT_ERROR


def test_ignore_exp(rsa_keys: KeyFiles) -> None:
    key = str(rsa_keys.public_pem)
    missing = sign({"sub": "a"}, rsa_keys.private, "RS256")
    assert main(["verify", missing, "--key", key]) == EXIT_VERIFY_FAILED
    assert main(["verify", missing, "--key", key, "--ignore-exp"]) == EXIT_OK
    expired = sign({"exp": int(time.time()) - 3600}, rsa_keys.private, "RS256")
    assert main(["verify", expired, "--key", key, "--ignore-exp"]) == EXIT_OK


def test_alg_option_narrows_the_allow_list(rsa_keys: KeyFiles, tmp_path: Path) -> None:
    token = sign({"exp": FUTURE}, rsa_keys.private, "PS256")
    key = str(rsa_keys.public_pem)
    assert main(["verify", token, "--key", key, "--alg", "RS256"]) == EXIT_VERIFY_FAILED
    assert main(["verify", token, "--key", key, "--alg", "ps256"]) == EXIT_OK
    config = tmp_path / "c.yaml"
    config.write_text("verify:\n  allowed_algorithms: [RS256]\n")
    argv = ["verify", token, "--config", str(config), "--key", key, "--alg", "ES256"]
    assert main(argv) == EXIT_USAGE


def test_failed_verification_json_carries_the_reason(
    rsa_keys: KeyFiles, other_rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    token = sign({"sub": "alice", "exp": FUTURE}, other_rsa_keys.private, "RS256")
    argv = ["verify", "--json", token, "--key", str(rsa_keys.public_pem)]
    assert main(argv) == EXIT_VERIFY_FAILED
    report = json.loads(capsys.readouterr().out)
    assert report["claims"]["sub"] == "alice"
    assert report["signature"]["state"] == "failed"
    assert report["signature"]["detail"] == "signature does not match"
    assert report["signature"]["checks"]["signature"] == "failed: signature does not match"


def test_failed_verification_text_banner(
    rsa_keys: KeyFiles, capsys: pytest.CaptureFixture[str]
) -> None:
    token = sign({"sub": "alice", "exp": 1}, rsa_keys.private, "RS256")
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_VERIFY_FAILED
    out = capsys.readouterr().out
    assert "verification FAILED: token expired at 1970-01-01T00:00:01+00:00" in out


# ---- encrypted tokens ----


@pytest.fixture
def recipient(tmp_path: Path) -> tuple[Any, Path]:
    native = private_key("rsa")
    return native, write_private(tmp_path / "recipient.pem", native)


def _nested(signer: Any, recipient_native: Any, claims: dict[str, Any]) -> str:
    inner = jose_sign(claims, key_entry(signer), "RS256", {"kid": "k1", "typ": "JWT"})
    return jose_encrypt(
        inner.encode(),
        key_entry(recipient_native.public_key()),
        "RSA-OAEP-256",
        "A256GCM",
        {"cty": "JWT"},
    )


def test_encrypted_token_is_decrypted_then_verified(
    rsa_keys: KeyFiles, recipient: tuple[Any, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    native, path = recipient
    token = _nested(rsa_keys.private, native, {"sub": "inner", "exp": FUTURE})
    argv = ["verify", token, "--jwks", str(rsa_keys.jwks), "--decrypt-key", str(path)]
    assert main([*argv, "--json"]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["kind"] == "jwe"
    assert report["header"]["alg"] == "RSA-OAEP-256"
    assert report["inner"]["header"]["kid"] == "k1"
    assert report["claims"]["sub"] == "inner"
    assert report["encryption"]["decrypted"] is True
    assert report["signature"]["verified"] is True
    assert main([*argv, "--no-colour"]) == EXIT_OK
    assert "decrypted, signature VERIFIED (RS256, kid k1)" in capsys.readouterr().out


def test_encrypted_token_with_a_bad_inner_signature_fails(
    other_rsa_keys: KeyFiles,
    rsa_keys: KeyFiles,
    recipient: tuple[Any, Path],
    capsys: pytest.CaptureFixture[str],
) -> None:
    native, path = recipient
    token = _nested(other_rsa_keys.private, native, {"exp": FUTURE})
    argv = ["verify", token, "--key", str(rsa_keys.public_pem), "--decrypt-key", str(path)]
    assert main(argv) == EXIT_VERIFY_FAILED
    assert "signature does not match" in capsys.readouterr().err


def test_encrypted_but_unsigned_token_never_verifies(
    rsa_keys: KeyFiles, recipient: tuple[Any, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    native, path = recipient
    token = jose_encrypt(
        b'{"sub": "anyone", "exp": 9999999999}', key_entry(native.public_key()), "RSA-OAEP-256"
    )
    argv = ["verify", token, "--key", str(rsa_keys.public_pem), "--decrypt-key", str(path)]
    assert main(argv) == EXIT_VERIFY_FAILED
    captured = capsys.readouterr()
    assert "encrypted but not signed" in captured.err
    assert "anyone" in captured.out


def test_encrypted_token_needs_a_decryption_key(
    rsa_keys: KeyFiles, recipient: tuple[Any, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    native, _ = recipient
    token = _nested(rsa_keys.private, native, {"exp": FUTURE})
    assert main(["verify", token, "--key", str(rsa_keys.public_pem)]) == EXIT_VERIFY_FAILED
    assert "add --decrypt-key" in capsys.readouterr().err


def test_decryption_options_on_a_signed_token_are_noted(
    rsa_keys: KeyFiles,
    recipient: tuple[Any, Path],
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, path = recipient
    monkeypatch.setenv("PBES2_PASSWORD", "pw")
    token = sign({"exp": FUTURE}, rsa_keys.private, "RS256")
    argv = ["verify", token, "--key", str(rsa_keys.public_pem), "--decrypt-key", str(path)]
    assert main([*argv, "--decrypt-password-env", "PBES2_PASSWORD", "--json"]) == EXIT_OK
    warnings = json.loads(capsys.readouterr().out)["warnings"]
    assert "token is not encrypted; the decryption options were not needed" in warnings


def test_loaded_verification_key_list(rsa_keys: KeyFiles) -> None:
    loaded = load_key_file(rsa_keys.jwks, 1 << 20, "verify")
    assert [k["kid"] for k in loaded["keys"]] == ["k1"]


# ---- JSON equality, tenants and claim requirements ----


@pytest.mark.parametrize(
    ("left", "right", "same"),
    [
        (1, 1.0, True),
        (True, True, True),
        (True, 1, False),
        (0, False, False),
        ("1", 1, False),
        (None, None, True),
        ([1, [True]], [1.0, [True]], True),
        ([1, 2], [1], False),
        ([1], [True], False),
        ({"a": [1]}, {"a": [1.0]}, True),
        ({"a": 1}, {"b": 1}, False),
        ({"a": 1}, {"a": True}, False),
        ({"a": 1}, [1], False),
    ],
)
def test_same_json(left: Any, right: Any, same: bool) -> None:
    assert same_json(left, right) is same
    assert same_json(right, left) is same


def test_tenant_issuers_cover_every_entra_issuer_once() -> None:
    tenant = "72F988BF-86F1-41AF-91AB-2D7CD011DB47"
    issuers = tenant_issuers([tenant, tenant.lower()], load_profiles())
    lower = tenant.lower()
    assert f"https://login.microsoftonline.com/{lower}/v2.0" in issuers
    assert f"https://sts.windows.net/{lower}/" in issuers
    assert len(issuers) == len(set(issuers))
    assert tenant_issuers([], load_profiles()) == []
    with pytest.raises(ValueError, match=re.escape("'contoso.com' is not a tenant ID")):
        tenant_issuers(["contoso.com"], load_profiles())


def test_claim_requirements_join_configuration_options_and_expected_values(cfg: Config) -> None:
    configured: Config = {**cfg, "verify": {**cfg["verify"], "required_claims": ["tid"]}}
    found = claim_requirements(configured, ["scp=read"], {"acct": 0})
    assert found == [
        ClaimRequirement(name="tid", mode="present", value=None),
        ClaimRequirement(name="scp", mode="equals", value="read"),
        ClaimRequirement(name="acct", mode="json", value=0),
    ]
    assert claim_requirements(cfg) == []
    with pytest.raises(ConfigError, match="has no claim name"):
        claim_requirements(cfg, ["=x"])


def test_a_claim_with_several_requirements_keeps_its_first_failure(cfg: Config) -> None:
    requirements = [
        ClaimRequirement(name="scp", mode="equals", value="write"),
        ClaimRequirement(name="scp", mode="equals", value="read"),
    ]
    checks = _checks({"exp": STAMP + 60, "scp": "read"}, cfg, required_claims=requirements)
    assert checks["claim scp"] == "failed: claim scp does not contain 'write'"
    passing = list(reversed(requirements))
    checks = _checks({"exp": STAMP + 60, "scp": "read"}, cfg, required_claims=passing)
    assert checks["claim scp"] == "failed: claim scp does not contain 'write'"


def test_time_beyond_any_date_fails_with_a_reason(cfg: Config) -> None:
    assert _checks({"exp": 10**400}, cfg)["exp"] == "failed: exp is out of range for a date"
    assert _checks({"exp": 1e300}, cfg)["exp"] == "failed: exp is out of range for a date"


@pytest.mark.parametrize(
    ("payload", "claims"),
    [
        (b'{"a": 1}', {"a": 1}),
        (b"[1]", None),
        (b"not json", None),
        (b"\xff\xfe", None),
        (b'{"n": NaN}', None),
        (b"[" * 100_000, None),
    ],
)
def test_claims_of_a_verified_payload(payload: bytes, claims: dict[str, Any] | None) -> None:
    assert _claims_of(payload) == claims


def test_bad_claim_requirement_is_a_usage_error(
    rsa_keys: KeyFiles, token: str, capsys: pytest.CaptureFixture[str]
) -> None:
    key = str(rsa_keys.public_pem)
    assert main(["verify", token, "--key", key, "--require-claim", "=x"]) == EXIT_USAGE
    assert "has no claim name before the =" in capsys.readouterr().err
    assert main(["verify", token, "--key", key, "--tenant", "contoso.com"]) == EXIT_USAGE
    assert "is not a tenant ID" in capsys.readouterr().err
