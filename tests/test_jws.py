from typing import Any

import pytest

from jwtscope import jws, keys
from jwtscope.errors import KeyMaterialError, VerificationError

from .conftest import (
    HMAC_CASES,
    MAX,
    MLDSA_CASES,
    NAMED_EDDSA_CASES,
    SIGNING_CASES,
    b64,
    header_of,
    jose_sign,
    key_entry,
    private_key,
    secret_entry,
)

ALL = keys.ALL_SIGNING


def _verify(token: str, candidates: list[Any], alg: object = None, **options: Any) -> Any:
    chosen = header_of(token).get("alg") if alg is None else alg
    settings: dict[str, Any] = {"allowed": ALL, "max_bytes": MAX, **options}
    return jws.verify_signature(token, candidates, alg=chosen, **settings)


@pytest.mark.parametrize(
    ("family", "alg"), SIGNING_CASES + NAMED_EDDSA_CASES + MLDSA_CASES, ids=str
)
def test_every_asymmetric_algorithm_round_trips(family: str, alg: str) -> None:
    native = private_key(family)
    token = jose_sign({"sub": "alice"}, key_entry(native, kid="k"), alg, {"typ": "JWT"})
    match = _verify(token, [key_entry(native.public_key(), kid="k")])
    assert (match["alg"], match["header"], match["payload"]) == (
        alg,
        {"alg": alg, "typ": "JWT"},
        b'{"sub": "alice"}',
    )


@pytest.mark.parametrize(("alg", "size"), HMAC_CASES)
def test_every_hmac_algorithm_round_trips(alg: str, size: int) -> None:
    secret = secret_entry(b"s" * size)
    assert _verify(jose_sign({"a": 1}, secret, alg), [secret])["alg"] == alg


def test_signing_refusals(rsa_private: Any) -> None:
    signer = key_entry(rsa_private)
    with pytest.raises(KeyMaterialError, match="alg none"):
        jose_sign({}, signer, "none")
    with pytest.raises(KeyMaterialError, match=r"ES256 is not compatible.*RS256, RS384"):
        jose_sign({}, signer, "ES256")
    with pytest.raises(KeyMaterialError, match="this key is public"):
        jose_sign({}, key_entry(rsa_private.public_key()), "RS256")
    with pytest.raises(KeyMaterialError, match="RSA key is 1024 bits"):
        jose_sign({}, key_entry(private_key("rsa1024")), "RS256")
    with pytest.raises(KeyMaterialError, match="HMAC secret is 5 bytes; HS256 needs at least 32"):
        jose_sign({}, secret_entry(b"short"), "HS256")
    with pytest.raises(KeyMaterialError, match="signing failed"):
        jose_sign({}, signer, "RS256", {"crit": ["unknown"]})


def test_weak_keys_can_be_allowed_explicitly() -> None:
    weak = private_key("rsa1024")
    body = b"{}"
    token = jws.sign(
        body, key_entry(weak), "RS256", header={}, allowed=ALL, max_bytes=MAX, enforce_minimum=False
    )
    with pytest.raises(KeyMaterialError, match="RSA key is 1024 bits"):
        _verify(token, [key_entry(weak.public_key())])
    assert _verify(token, [key_entry(weak.public_key())], enforce_minimum=False)["payload"] == body


def test_algorithm_confusion_is_refused(rsa_private: Any) -> None:
    public = key_entry(rsa_private.public_key())
    forged = jose_sign({"sub": "admin"}, secret_entry(b"x" * 32), "HS256")
    with pytest.raises(
        VerificationError, match=r"algorithm HS256 is not permitted for this key \(permitted: RS256"
    ):
        _verify(forged, [public])


def test_verification_refusals(rsa_private: Any) -> None:
    signer, public = key_entry(rsa_private), key_entry(rsa_private.public_key())
    token = jose_sign({"a": 1}, signer, "RS256")
    with pytest.raises(VerificationError, match="has no alg"):
        _verify(token, [public], alg=5)
    with pytest.raises(VerificationError, match="alg none"):
        _verify(token, [public], alg="none")
    with pytest.raises(VerificationError, match="permitted: none"):
        _verify(token, [public], allowed=["ES256"])
    head, body, _ = token.split(".")
    with pytest.raises(VerificationError, match="signature does not match"):
        _verify(f"{head}.{body}.{b64(b'x' * 256)}", [public])
    with pytest.raises(VerificationError, match="token cannot be verified"):
        _verify(f"{head}.{body}.@@@", [public])
    with pytest.raises(VerificationError, match="token cannot be verified"):
        _verify("not.a.token", [public], alg="RS256")


def test_every_candidate_key_is_tried(rsa_private: Any) -> None:
    wrong = key_entry(private_key("rsa").public_key(), kid="old")
    right = key_entry(rsa_private.public_key(), kid="new")
    token = jose_sign({"a": 1}, key_entry(rsa_private), "RS256")
    assert _verify(token, [wrong, right])["key"]["kid"] == "new"
    with pytest.raises(VerificationError, match=r"signature does not match \(tried 2 keys\)"):
        _verify(token, [wrong, wrong])
    weak = key_entry(private_key("rsa1024").public_key())
    with pytest.raises(VerificationError, match=r"signature does not match$"):
        _verify(token, [weak, wrong])


def test_key_pinned_to_another_algorithm_is_not_used(rsa_private: Any) -> None:
    pinned = {**key_entry(rsa_private.public_key()), "alg": "PS256"}
    token = jose_sign({"a": 1}, key_entry(rsa_private), "RS256")
    with pytest.raises(VerificationError, match=r"permitted: PS256"):
        _verify(token, [pinned])


def test_key_that_refuses_the_operation_is_reported(rsa_private: Any) -> None:
    from joserfc.jwk import RSAKey

    token = jose_sign({"a": 1}, key_entry(rsa_private), "RS256")
    sign_only = RSAKey.import_key(rsa_private.public_key(), parameters={"key_ops": ["sign"]})
    refusing = {**key_entry(rsa_private.public_key()), "key": sign_only}
    with pytest.raises(VerificationError, match="key cannot be used with RS256"):
        _verify(token, [refusing])


def test_provider_header_members_pass_but_crit_is_enforced(rsa_private: Any) -> None:
    signer, public = key_entry(rsa_private), key_entry(rsa_private.public_key())
    graph_like = jose_sign({"a": 1}, signer, "RS256", {"nonce": "abc", "x5t": "T", "typ": "JWT"})
    assert _verify(graph_like, [public])["header"]["nonce"] == "abc"
    head = b64(b'{"alg":"RS256","crit":["exp"],"exp":1}')
    body = b64(b"{}")
    with pytest.raises(VerificationError, match="token cannot be verified"):
        _verify(f"{head}.{body}.{b64(b'sig')}", [public])


def test_size_limits_follow_the_configuration(rsa_private: Any) -> None:
    token = jose_sign({"pad": "x" * 600}, key_entry(rsa_private), "RS256")
    with pytest.raises(VerificationError, match="token cannot be verified"):
        _verify(token, [key_entry(rsa_private.public_key())], max_bytes=512)


def test_registry_never_holds_none() -> None:
    with pytest.raises(KeyMaterialError, match="no signature algorithm is permitted"):
        jws.build_registry(["none"], MAX)
    registry = jws.build_registry(["RS256", "none"], 100)
    assert registry.max_signature_length == jws.SIGNATURE_FLOOR_BYTES
