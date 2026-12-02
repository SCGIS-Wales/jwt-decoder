"""Microsoft Entra ID and AD FS tokens, decoded against stored expected output and verified
end to end with keys made for the test."""

import json
from datetime import UTC
from pathlib import Path
from typing import Any

import pytest

from jwtscope.cli import main
from jwtscope.config import Config
from jwtscope.constants import EXIT_OK, EXIT_USAGE, EXIT_VERIFY_FAILED
from jwtscope.render import render_json, render_text
from jwtscope.report import build_report
from jwtscope.tokens import parse_token

from . import idp
from .conftest import NOW, NOW_EPOCH, key_entry, write_json, write_public

CASES = {
    "entra_v2_app": (idp.entra_header(), idp.entra_v2_app(NOW_EPOCH)),
    "entra_v1_overage": (
        idp.entra_header(),
        idp.with_group_overage(idp.entra_v1_delegated(NOW_EPOCH)),
    ),
    "graph": (idp.graph_header(), idp.graph_claims(NOW_EPOCH)),
    "adfs_2012r2": (idp.adfs_2012r2_header(), idp.adfs_2012r2(NOW_EPOCH)),
    "adfs_2016": (idp.adfs_2016_header(), idp.adfs_2016(NOW_EPOCH)),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_decoded_output_matches_golden(name: str, cfg: Config, golden: Any) -> None:
    header, claims = CASES[name]
    report = build_report(parse_token(idp.compact(header, claims), 65536), cfg, NOW, UTC)
    golden(f"{name}.txt", render_text(report, colour=False, width=100) + "\n")
    golden(f"{name}.json", render_json(report) + "\n")


@pytest.fixture(scope="module")
def entra_key() -> Any:
    from cryptography.hazmat.primitives.asymmetric import rsa

    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def entra_keys_file(entra_key: Any, tmp_path: Path) -> Path:
    jwk = idp.rsa_public_jwk(entra_key.public_key())
    return write_json(tmp_path / "keys.json", idp.entra_jwks(jwk))


def _live(claims: dict[str, Any]) -> dict[str, Any]:
    import time

    now = int(time.time())
    return {**claims, "iat": now - 60, "nbf": now - 60, "exp": now + 3540}


def test_entra_token_verifies_with_tenant_and_audience(
    entra_key: Any, entra_keys_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = idp.rs256(idp.entra_header(), _live(idp.entra_v2_app(NOW_EPOCH)), entra_key)
    argv = ["verify", "--json", token, "--jwks", str(entra_keys_file), "--aud", idp.API]
    assert main([*argv, "--tenant", idp.TENANT.upper()]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["signature"]["verified"] is True
    assert report["signature"]["checks"]["iss"] == "ok"
    assert not any("every tenant" in w for w in report["warnings"])


def test_entra_token_without_issuer_check_warns_about_shared_keys(
    entra_key: Any, entra_keys_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = idp.rs256(idp.entra_header(), _live(idp.entra_v1_delegated(NOW_EPOCH)), entra_key)
    assert main(["verify", token, "--jwks", str(entra_keys_file), "--aud", idp.API]) == EXIT_OK
    out = capsys.readouterr().out
    assert "signature VERIFIED" in out
    assert "every tenant with the same keys" in out
    assert "--tenant <your tenant id>" in out


def test_entra_token_from_another_tenant_fails_the_tenant_check(
    entra_key: Any, entra_keys_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = idp.rs256(idp.entra_header(), _live(idp.entra_v2_app(NOW_EPOCH)), entra_key)
    argv = ["verify", token, "--jwks", str(entra_keys_file), "--tenant", idp.OTHER_TENANT]
    assert main(argv) == EXIT_VERIFY_FAILED
    assert "issuer mismatch" in capsys.readouterr().err


def test_tenant_must_be_a_tenant_id(
    entra_keys_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    argv = ["verify", "x.y.z", "--jwks", str(entra_keys_file), "--tenant", "contoso.com"]
    assert main(argv) == EXIT_USAGE
    assert "not a domain name" in capsys.readouterr().err


def test_graph_token_failure_is_explained(
    entra_key: Any, entra_keys_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    token = idp.graph_token(idp.graph_header(), _live(idp.graph_claims(NOW_EPOCH)), entra_key)
    assert main(["verify", token, "--jwks", str(entra_keys_file)]) == EXIT_VERIFY_FAILED
    captured = capsys.readouterr()
    assert "verification FAILED" in captured.out
    assert "this failure is expected" in captured.out


def test_graph_signature_holds_over_the_hashed_nonce(entra_key: Any, cfg: Config) -> None:
    import hashlib
    from datetime import datetime

    from jwtscope.verify import options_from_config, verify_token

    header = idp.graph_header()
    token = idp.graph_token(header, _live(idp.graph_claims(NOW_EPOCH)), entra_key)
    _head, body, signature = token.split(".")
    hashed = {
        "alg": "RS256",
        **header,
        "nonce": hashlib.sha256(header["nonce"].encode()).hexdigest(),
    }
    rebuilt = f"{idp.b64(json.dumps(hashed).encode())}.{body}.{signature}"
    entry = key_entry(entra_key.public_key(), kid="entra-key-1")
    options = options_from_config(cfg)
    result = verify_token(
        rebuilt, [entry], options, datetime.now(UTC), header=hashed, max_bytes=65536
    )
    assert result["checks"]["signature"] == "ok"


@pytest.fixture(scope="module")
def adfs_keys() -> tuple[Any, Any, Any, Any]:
    from cryptography.hazmat.primitives.asymmetric import rsa

    from .conftest import self_signed_certificate

    old = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    new = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return (
        old,
        self_signed_certificate(old, "adfs old"),
        new,
        self_signed_certificate(new, "adfs new"),
    )


def _thumbprint(certificate: Any) -> str:
    from cryptography.hazmat.primitives import hashes

    return idp.b64(certificate.fingerprint(hashes.SHA1()))  # noqa: S303 (x5t is SHA-1 by definition)


def _write_certificate(path: Path, certificate: Any) -> Path:
    from cryptography.hazmat.primitives.serialization import Encoding

    path.write_bytes(certificate.public_bytes(Encoding.DER))
    return path


def test_adfs_2012r2_verifies_by_x5t_during_rollover(
    adfs_keys: tuple[Any, Any, Any, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _old_key, old_cert, new_key, new_cert = adfs_keys
    claims = _live(idp.adfs_2012r2(NOW_EPOCH))
    del claims["nbf"]
    token = idp.rs256(idp.adfs_2012r2_header(_thumbprint(new_cert)), claims, new_key)
    old_file = _write_certificate(tmp_path / "old.cer", old_cert)
    new_file = _write_certificate(tmp_path / "new.cer", new_cert)
    audience = f"microsoft:identityserver:{idp.RELYING_PARTY}"
    argv = ["verify", "--json", token, "--key", str(old_file), "--key", str(new_file)]
    assert main([*argv, "--aud", audience, "--iss", idp.ADFS_TRUST]) == EXIT_OK
    report = json.loads(capsys.readouterr().out)
    assert report["signature"]["verified"] is True
    assert report["profile"]["id"] == "adfs-2012r2"
    assert report["times"]["auth_time"]["note"] == "ISO 8601 text, not a NumericDate"


def test_adfs_2016_verifies_with_its_key_set_and_claim_requirements(
    adfs_keys: tuple[Any, Any, Any, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, _, key, certificate = adfs_keys
    thumbprint = _thumbprint(certificate)
    token = idp.rs256(idp.adfs_2016_header(thumbprint), _live(idp.adfs_2016(NOW_EPOCH)), key)
    keys = write_json(
        tmp_path / "adfs.json",
        {"keys": [{**idp.rsa_public_jwk(key.public_key()), "kid": thumbprint}]},
    )
    argv = ["verify", token, "--jwks", str(keys), "--iss", idp.ADFS_TRUST]
    required = ["--require-claim", "scp=user_impersonation", "--require-claim", "apptype"]
    assert main([*argv, *required, "--get", "upn", "--get", "header.kid"]) == EXIT_OK
    assert capsys.readouterr().out.splitlines() == ["alice@contoso.com", thumbprint]
    failing = ["--require-claim", "scp=Orders.Write", "--get", "upn"]
    assert main([*argv, *failing]) == EXIT_VERIFY_FAILED
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "claim scp does not contain 'Orders.Write'" in captured.err


def test_public_pem_key_file_still_works(entra_key: Any, tmp_path: Path) -> None:
    token = idp.rs256(idp.entra_header(), _live(idp.entra_v2_app(NOW_EPOCH)), entra_key)
    pem = write_public(tmp_path / "key.pem", entra_key.public_key())
    assert main(["verify", token, "--key", str(pem), "--tenant", idp.TENANT]) == EXIT_OK
